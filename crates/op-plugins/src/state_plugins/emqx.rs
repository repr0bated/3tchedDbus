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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5e88ef345253e0e0bc85f5c25c1b4d0e31a5797f27de7a97ac0c1e205606ce3","unstructured":"no"} */ /// EMQX's MCP Bridge is intentionally not installed. The only external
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c924424e77a285781f0683400c6c44cb3927283d4923c70ef3d140f065272533","unstructured":"yes"} */ pub id: String,
    pub r#type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c2f4bf982d72532ce35ac3963b535f05e04faddc81bb39dc24bf5db79f7d14f6","unstructured":"yes"} */ pub bind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3c397d573a3807128f8dcd20cd540e45a923d4143a6c3080f3de0d32c466b310","unstructured":"no"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2de1770120c6ebd6bb1aa95b0307119fa45e87d627551ec06254e66eb70fb23d","unstructured":"no"} */ pub current_connections: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7784c981361bc78b36486e3b4b3d547c17beca4b4544732df59dbae845e11e5c","unstructured":"no"} */ pub max_connections: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ed2bc7aa160aca70cd5df4ec384fa7d7de00909592bf98f1f9116d0e4c8d89e","unstructured":"no"} */ pub is_loopback_or_uds: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2111bc45e7782ad5cc57d654d81389fef18e82860365c113b56673ab40cacd32","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c24fd2b52a707141161a752f64aa5344b928442dc6dd0c82aa9e58ec65022564","unstructured":"yes"} */ pub url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6af90001097f529736d40b84772b38c4a4d6706a29d25feca128ba0463bfcace","unstructured":"no"} */ pub enable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e859284bbe5cb783a0dad09cd9a35f7bc11214f0e9d4c91ec7f5b28b78615615","unstructured":"yes"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e33378266f874d66b4bd990840a4f46955ae63316c8659c0ba4f125d39bc2b47","unstructured":"yes"} */ pub hooks: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0bbb09906def7feccb94d6ad11d27fd03ec779ff1e3ccfcfa90edf6da8e0fe4","unstructured":"no"} */ pub is_local: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e558318dcc84b8a512ccac401f69341a4b3ee43702c5c30f58ebdd93545dd06","unstructured":"no"} */ pub transport_authenticated: bool,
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":760,"context":"identity_access","decisions":{"direct_pii":[840,2290],"linkable_pii":[840,2290],"restricted":[820,2430]},"ip":[30,980],"pii":[340,650]},"rubric":"field-context-v5-semantic-choice","secret":"yes","semantic_role":"credential","source_fingerprint":"aebe29bdc965fde380a98bf1fa25a9437922fdefaea4bce181a88b4716eabf1f","unstructured":"yes"} */ /// Private-view owner key; the topic is derived from it, never chosen.
    pub owner_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"284c23723de3d39a468bbb662f9d0e3e4188fdf2485c4a62bd4463ddc573c2ab","unstructured":"no"} */ /// Scope revision that was committed to SHM before this wake.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a89825e7e68ad954482874cb2048a301ed2be8ee087bd89ee8e41cecc30bebad","unstructured":"unresolved"} */ /// Set id: `[A-Za-z0-9_.-]`, at most 128 bytes.
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_49","chunk_sha256":"07fdc98461e6826746d660691193ccf06124a8bb4dadb2a3c45757c1def3f99e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":210,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5358fd134e8a6793de785e04b5f200df131f4d70676cae63362377e0142bca26","unstructured":"yes"} */ pub title: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"arbitrary_content","ip":[60,940],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1993b411b5e066582385a7dc01b4d47379c7638ea18eb4fb871a401f4ae63600","unstructured":"yes"} */ #[serde(default)]
    pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"931525d3684f106c7a12443225b0f0498f5aaf8897c15c2d3af87a8092c9fb36","unstructured":"yes"} */ /// MCP tool names in this set.
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishToolsetsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"12cf8300f1190103141f186ca20031626bad8485c1dac5b71c641b032682a258","unstructured":"yes"} */ /// Content hash of the captured view the sets were derived from.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_455","chunk_sha256":"42c308f3fee94ae44c23a2c9ce2a16bcf70412c8227263147498d10d14266277","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"acb3e6b452c951aed30678848c5b1338498b188e3585b7df196426136bdcf6b9","unstructured":"yes"} */ /// MQTT client id to disconnect (a revoked sled's doorbell connection).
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
"group#a5e88ef345253e0e0bc85f5c25c1b4d0e31a5797f27de7a97ac0c1e205606ce3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5e88ef345253e0e0bc85f5c25c1b4d0e31a5797f27de7a97ac0c1e205606ce3","unstructured":"no","targets":["state#/fields/mcp_gateway_installed"]},
"group#c924424e77a285781f0683400c6c44cb3927283d4923c70ef3d140f065272533":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c924424e77a285781f0683400c6c44cb3927283d4923c70ef3d140f065272533","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/id"]},
"group#c2f4bf982d72532ce35ac3963b535f05e04faddc81bb39dc24bf5db79f7d14f6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c2f4bf982d72532ce35ac3963b535f05e04faddc81bb39dc24bf5db79f7d14f6","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/bind"]},
"group#3c397d573a3807128f8dcd20cd540e45a923d4143a6c3080f3de0d32c466b310":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3c397d573a3807128f8dcd20cd540e45a923d4143a6c3080f3de0d32c466b310","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/running"]},
"group#2de1770120c6ebd6bb1aa95b0307119fa45e87d627551ec06254e66eb70fb23d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2de1770120c6ebd6bb1aa95b0307119fa45e87d627551ec06254e66eb70fb23d","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/current_connections"]},
"group#7784c981361bc78b36486e3b4b3d547c17beca4b4544732df59dbae845e11e5c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7784c981361bc78b36486e3b4b3d547c17beca4b4544732df59dbae845e11e5c","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/max_connections"]},
"group#9ed2bc7aa160aca70cd5df4ec384fa7d7de00909592bf98f1f9116d0e4c8d89e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ed2bc7aa160aca70cd5df4ec384fa7d7de00909592bf98f1f9116d0e4c8d89e","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/is_loopback_or_uds"]},
"group#2111bc45e7782ad5cc57d654d81389fef18e82860365c113b56673ab40cacd32":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2111bc45e7782ad5cc57d654d81389fef18e82860365c113b56673ab40cacd32","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/name","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/name"]},
"group#c24fd2b52a707141161a752f64aa5344b928442dc6dd0c82aa9e58ec65022564":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c24fd2b52a707141161a752f64aa5344b928442dc6dd0c82aa9e58ec65022564","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/url","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/url"]},
"group#6af90001097f529736d40b84772b38c4a4d6706a29d25feca128ba0463bfcace":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6af90001097f529736d40b84772b38c4a4d6706a29d25feca128ba0463bfcace","unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/enable","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/enable"]},
"group#e859284bbe5cb783a0dad09cd9a35f7bc11214f0e9d4c91ec7f5b28b78615615":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e859284bbe5cb783a0dad09cd9a35f7bc11214f0e9d4c91ec7f5b28b78615615","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/status","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/status"]},
"group#e33378266f874d66b4bd990840a4f46955ae63316c8659c0ba4f125d39bc2b47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e33378266f874d66b4bd990840a4f46955ae63316c8659c0ba4f125d39bc2b47","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/hooks","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/hooks"]},
"group#d0bbb09906def7feccb94d6ad11d27fd03ec779ff1e3ccfcfa90edf6da8e0fe4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0bbb09906def7feccb94d6ad11d27fd03ec779ff1e3ccfcfa90edf6da8e0fe4","unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/is_local","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/is_local"]},
"group#1e558318dcc84b8a512ccac401f69341a4b3ee43702c5c30f58ebdd93545dd06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e558318dcc84b8a512ccac401f69341a4b3ee43702c5c30f58ebdd93545dd06","unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/transport_authenticated","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/transport_authenticated"]},
"group#aebe29bdc965fde380a98bf1fa25a9437922fdefaea4bce181a88b4716eabf1f":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":760,"context":"identity_access","decisions":{"direct_pii":[840,2290],"linkable_pii":[840,2290],"restricted":[820,2430]},"ip":[30,980],"pii":[340,650]},"rubric":"field-context-v5-semantic-choice","secret":"yes","semantic_role":"credential","source_fingerprint":"aebe29bdc965fde380a98bf1fa25a9437922fdefaea4bce181a88b4716eabf1f","unstructured":"yes","targets":["method_input:publish_wake#/methods/publish_wake/args/properties/owner_key"]},
"group#284c23723de3d39a468bbb662f9d0e3e4188fdf2485c4a62bd4463ddc573c2ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"284c23723de3d39a468bbb662f9d0e3e4188fdf2485c4a62bd4463ddc573c2ab","unstructured":"no","targets":["method_input:publish_wake#/methods/publish_wake/args/properties/seq"]},
"group#a89825e7e68ad954482874cb2048a301ed2be8ee087bd89ee8e41cecc30bebad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a89825e7e68ad954482874cb2048a301ed2be8ee087bd89ee8e41cecc30bebad","unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/id"]},
"group#5358fd134e8a6793de785e04b5f200df131f4d70676cae63362377e0142bca26":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_49","chunk_sha256":"07fdc98461e6826746d660691193ccf06124a8bb4dadb2a3c45757c1def3f99e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":210,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5358fd134e8a6793de785e04b5f200df131f4d70676cae63362377e0142bca26","unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/title"]},
"group#1993b411b5e066582385a7dc01b4d47379c7638ea18eb4fb871a401f4ae63600":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"arbitrary_content","ip":[60,940],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1993b411b5e066582385a7dc01b4d47379c7638ea18eb4fb871a401f4ae63600","unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/description"]},
"group#931525d3684f106c7a12443225b0f0498f5aaf8897c15c2d3af87a8092c9fb36":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"931525d3684f106c7a12443225b0f0498f5aaf8897c15c2d3af87a8092c9fb36","unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/tools"]},
"group#12cf8300f1190103141f186ca20031626bad8485c1dac5b71c641b032682a258":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"12cf8300f1190103141f186ca20031626bad8485c1dac5b71c641b032682a258","unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/view_id"]},
"group#acb3e6b452c951aed30678848c5b1338498b188e3585b7df196426136bdcf6b9":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_455","chunk_sha256":"42c308f3fee94ae44c23a2c9ce2a16bcf70412c8227263147498d10d14266277","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"acb3e6b452c951aed30678848c5b1338498b188e3585b7df196426136bdcf6b9","unstructured":"yes","targets":["method_input:kick_client#/methods/kick_client/args/properties/client_id"]},
"group#7d242f2003884ae05cd7f32c300831dbad4b3f53c4e6c3b11295c8b6a2f8c45a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7d242f2003884ae05cd7f32c300831dbad4b3f53c4e6c3b11295c8b6a2f8c45a","unstructured":"yes","targets":["state#/fields/api_base"]},
"group#8c6b7b4f74a4b5c56a532318332967ec114911854bffeed360d7659bec186f87":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c6b7b4f74a4b5c56a532318332967ec114911854bffeed360d7659bec186f87","unstructured":"yes","targets":["state#/fields/broker_version"]},
"group#6f8d7b330ef3402e5d212696df308c93c9b5fe41fc1224e6912b26d6ea96f571":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6f8d7b330ef3402e5d212696df308c93c9b5fe41fc1224e6912b26d6ea96f571","unstructured":"yes","targets":["state#/fields/config_dir"]},
"group#4c58ea9c26a3622db2f1c29ecb7d140fe352eb88bf690e877a2b398d898e6fcd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c58ea9c26a3622db2f1c29ecb7d140fe352eb88bf690e877a2b398d898e6fcd","unstructured":"yes","targets":["state#/fields/dashboard_url"]},
"group#d5f34d5403ea2f9b3d45ebfa9023741bc210000954bc1dd72c1b0ec4e6083ab2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d5f34d5403ea2f9b3d45ebfa9023741bc210000954bc1dd72c1b0ec4e6083ab2","unstructured":"yes","targets":["state#/fields/data_dir"]},
"group#938798357dd59cb4db899361e409b532e6dbe93a9b796862326aaac3b056d7d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"938798357dd59cb4db899361e409b532e6dbe93a9b796862326aaac3b056d7d3","unstructured":"yes","targets":["state#/fields/exhook"]},
"group#31e5d888541f5de22fac696718c78c572452e0d3777269d30a431f476c1d110a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"31e5d888541f5de22fac696718c78c572452e0d3777269d30a431f476c1d110a","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/proto"]},
"group#673d2b46f302dc02a98237dc48d7394138e0fd1e1d6d8c7b38cca97321b02a3b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"673d2b46f302dc02a98237dc48d7394138e0fd1e1d6d8c7b38cca97321b02a3b","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/registered_hooks"]},
"group#9e4ffcb634659b373c7c4448eb437c2730b842853cb16ccbce1108e174cd3563":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e4ffcb634659b373c7c4448eb437c2730b842853cb16ccbce1108e174cd3563","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/registered_hooks/field_type/array"]},
"group#fcf01f6a66697dab9937ae4e3522425ec964e76a69279617ff115da9d7840b69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcf01f6a66697dab9937ae4e3522425ec964e76a69279617ff115da9d7840b69","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/server_name"]},
"group#af6ece322e9729f4ee20389400dbb4836d594c6b38e6241b45a5d4ac00e63623":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af6ece322e9729f4ee20389400dbb4836d594c6b38e6241b45a5d4ac00e63623","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/service"]},
"group#dc2f499248b32c62cd8bf6115fd6365a2a9d00269f07dcf227c0453e2ca19fa1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc2f499248b32c62cd8bf6115fd6365a2a9d00269f07dcf227c0453e2ca19fa1","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/target"]},
"group#313c0b25be2be5c1ee7076600b740fcee4da000d46d3f9e652985f143ec8de22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"313c0b25be2be5c1ee7076600b740fcee4da000d46d3f9e652985f143ec8de22","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/transport"]},
"group#9f90e70b80a218956fe244936894770a8457fa1300c6732d097253d14f50f227":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9f90e70b80a218956fe244936894770a8457fa1300c6732d097253d14f50f227","unstructured":"yes","targets":["state#/fields/listeners"]},
"group#0a69d923a405cf690ad6b9b1e6c75040bcb69c9c4a099aac040edc5176d5d167":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0a69d923a405cf690ad6b9b1e6c75040bcb69c9c4a099aac040edc5176d5d167","unstructured":"yes","targets":["state#/fields/listeners/field_type/array"]},
"group#e99c6d79c11f419efe979d19b5cbc10a2b306ff11e7c400e00b8469f8731a25f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e99c6d79c11f419efe979d19b5cbc10a2b306ff11e7c400e00b8469f8731a25f","unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/bind"]},
"group#39c4087ee1ce8f0ce0dbc74cac02f6397c0cac23fc9f82ad0b91bccc3a0d4082":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"39c4087ee1ce8f0ce0dbc74cac02f6397c0cac23fc9f82ad0b91bccc3a0d4082","unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/id"]},
"group#8ec2d6099b67ab1efa595d6bbf2e37ca7ea92edd41f1a5cbff60e80f423382fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ec2d6099b67ab1efa595d6bbf2e37ca7ea92edd41f1a5cbff60e80f423382fa","unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/type"]},
"group#6f781d8bf8b247f32e910e5013db7396186717fd37f52ed9e6b34e894c5e35a0":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6f781d8bf8b247f32e910e5013db7396186717fd37f52ed9e6b34e894c5e35a0","unstructured":"yes","targets":["state#/fields/log_dir"]},
"group#ba677d98015732bc5907467456fad0ad512c1a68609f51d0fa8e6086f368ce8a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba677d98015732bc5907467456fad0ad512c1a68609f51d0fa8e6086f368ce8a","unstructured":"yes","targets":["state#/fields/plugin_version"]},
"group#f679c4d5aea32919e72d101ebe9643dab9069d3ea08e035055b2f2fbbb52c1fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f679c4d5aea32919e72d101ebe9643dab9069d3ea08e035055b2f2fbbb52c1fc","unstructured":"yes","targets":["state#/fields/service_name"]},
"group#f3cee841a69c3191333bf67885f8d20003ca2a826fb4761aea049a9104552c63":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3cee841a69c3191333bf67885f8d20003ca2a826fb4761aea049a9104552c63","unstructured":"yes","targets":["state#/fields/software"]},
"group#01363469cbef0192ad05426b94af1246b34f55af0b810b79b375422e9c8d9bbc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[30,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01363469cbef0192ad05426b94af1246b34f55af0b810b79b375422e9c8d9bbc","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args"]},
"group#b016224deb45877fade6fca15806a69460954294bcc7422c8c8a1ee9327ead5b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b016224deb45877fade6fca15806a69460954294bcc7422c8c8a1ee9327ead5b","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/$defs/ExhookTarget"]},
"group#478bce40bb9d4e07ff4373451d787a9dcfe923579d98f61276583a0769bb6cc3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"478bce40bb9d4e07ff4373451d787a9dcfe923579d98f61276583a0769bb6cc3","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/$defs/ExhookTarget/oneOf/0"]},
"group#14411a382a2e20fa9dee4986e5b4106dc13ed6ae1014e2a42d9a515daf837133":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"14411a382a2e20fa9dee4986e5b4106dc13ed6ae1014e2a42d9a515daf837133","unstructured":"no","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/enable"]},
"group#e9a5d5de01c7c265b64d5ae43744331725494f780c8223ef1dbdc71a9fbb5c7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9a5d5de01c7c265b64d5ae43744331725494f780c8223ef1dbdc71a9fbb5c7e","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/hooks"]},
"group#d90c0bee40bccf2e9dff4cc4c85095fe927c19e337aea88669b00a3f3d9d5974":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d90c0bee40bccf2e9dff4cc4c85095fe927c19e337aea88669b00a3f3d9d5974","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/hooks/items"]},
"group#ab89b842f966b78431dd9c1ce16453084642561f546b96f0d0de4e0cb2ec016c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab89b842f966b78431dd9c1ce16453084642561f546b96f0d0de4e0cb2ec016c","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/server_name"]},
"group#489d3a6eb77272393a071c18f9b136c01611ba49bc4340c60546d71f1cea494e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[30,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"489d3a6eb77272393a071c18f9b136c01611ba49bc4340c60546d71f1cea494e","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/target"]},
"group#129858a7b8b2222223acf1f28af1000402f2df6244898b33f6e9770a0af2e490":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"129858a7b8b2222223acf1f28af1000402f2df6244898b33f6e9770a0af2e490","unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns"]},
"group#9a9325b368eb634b950561bcca4325e7b867b70bee9b8c822248e8d92f840e68":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9a9325b368eb634b950561bcca4325e7b867b70bee9b8c822248e8d92f840e68","unstructured":"no","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/configured"]},
"group#5249bb2a62cf9ba6570f1a66fa296cea533a214bec32ea22143c45db09575aae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5249bb2a62cf9ba6570f1a66fa296cea533a214bec32ea22143c45db09575aae","unstructured":"no","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/is_local"]},
"group#8c1a61ebfc9c777621f321c989f8fafffd8bf2868112083e89e72016b38ee745":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"8c1a61ebfc9c777621f321c989f8fafffd8bf2868112083e89e72016b38ee745","unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/message"]},
"group#ca9ae3b8fc368bd5d08023297080971d384c8f7087976dd602ab8325b0b50df4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca9ae3b8fc368bd5d08023297080971d384c8f7087976dd602ab8325b0b50df4","unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/server_name"]},
"group#f88d03c1b62d8ca788efe49dee52562b9d1822bb7792dd6420ceeaaf31bca8e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f88d03c1b62d8ca788efe49dee52562b9d1822bb7792dd6420ceeaaf31bca8e7","unstructured":"yes","targets":["method_input:get_hook_status#/methods/get_hook_status/args"]},
"group#db2cfe13fd0b5adc99eb426df8bcd21623910510dd42f360a6005435e029ccc6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db2cfe13fd0b5adc99eb426df8bcd21623910510dd42f360a6005435e029ccc6","unstructured":"yes","targets":["method_input:get_hook_status#/methods/get_hook_status/args/properties/server_name"]},
"group#fe1eee0608f60cea9bfae129a2b3869767e80dde055be5b30b7812986811af62":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fe1eee0608f60cea9bfae129a2b3869767e80dde055be5b30b7812986811af62","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns"]},
"group#7e27d75fd590309d945f394dde5f1b2b7c8d6064248d8d012757a1359b389f51":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[30,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7e27d75fd590309d945f394dde5f1b2b7c8d6064248d8d012757a1359b389f51","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer"]},
"group#c1c9ea55711ce54b0377647d0ef47c98a7d0bfde306ca7b7b4529c367281e26a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1c9ea55711ce54b0377647d0ef47c98a7d0bfde306ca7b7b4529c367281e26a","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/hooks/items","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/hooks/items"]},
"group#444f4265da9981db9601fa13d9222959b4be6e6712bd47eb2b44ad48457fec81":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"444f4265da9981db9601fa13d9222959b4be6e6712bd47eb2b44ad48457fec81","unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/found"]},
"group#0f640951c5ed741622359c41559918b7f68702ca0c186efea70878378bafd14e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f640951c5ed741622359c41559918b7f68702ca0c186efea70878378bafd14e","unstructured":"unresolved","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server"]},
"group#488871a12640b92d7eafb7e8fbd88127dc8c771346f34693ccd13f10d12f8627":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"488871a12640b92d7eafb7e8fbd88127dc8c771346f34693ccd13f10d12f8627","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server/anyOf/0"]},
"group#68bd5c74e148c4b113a0e8a3c1342b5a010d71615f710fd8a3d83cb0a73d4789":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68bd5c74e148c4b113a0e8a3c1342b5a010d71615f710fd8a3d83cb0a73d4789","unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server/anyOf/1"]},
"group#b98284b1d4b8ae9eb540417ff2cbf1136d75c3cf140342933efad5c5c8d0b108":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b98284b1d4b8ae9eb540417ff2cbf1136d75c3cf140342933efad5c5c8d0b108","unstructured":"yes","targets":["method_input:get_mcp_status#/methods/get_mcp_status/args"]},
"group#fdf36e0798c19a9bb93ed0db91d25f8ec54624570d3e16d28bf8e17eaf1cfaba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fdf36e0798c19a9bb93ed0db91d25f8ec54624570d3e16d28bf8e17eaf1cfaba","unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns"]},
"group#d54fd35fc1400de54c59d41047b470c31f8c5a6090aa69e273499098bbadb1bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d54fd35fc1400de54c59d41047b470c31f8c5a6090aa69e273499098bbadb1bc","unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/external_mcp_endpoint"]},
"group#9302d77e6617be3a6c0edbd006895f02413374dd91f88a027db03199865578eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9302d77e6617be3a6c0edbd006895f02413374dd91f88a027db03199865578eb","unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_enabled"]},
"group#55b793816760edfa6d19b8d58114bc2c678e1aeded57ba1f9430b3d353441223":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"55b793816760edfa6d19b8d58114bc2c678e1aeded57ba1f9430b3d353441223","unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_installed"]},
"group#c99bc5db8c931e243f509d2c0b74d17e6cf02919ff9491117de771dfcc51b8ff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c99bc5db8c931e243f509d2c0b74d17e6cf02919ff9491117de771dfcc51b8ff","unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_version"]},
"group#bcd4fc3c96c5aa989c6fcea6ebb9fbed07105a6faeae08564e64e297a02be834":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bcd4fc3c96c5aa989c6fcea6ebb9fbed07105a6faeae08564e64e297a02be834","unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/internal_transport_only"]},
"group#1ce4deccca8defcf13ccf83a6929c1b09aa7a86a677749dd6c5652bd1cb9d867":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1ce4deccca8defcf13ccf83a6929c1b09aa7a86a677749dd6c5652bd1cb9d867","unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/topic_prefix"]},
"group#286901c344c7a5390dfc839aea07d4a105fc73dc5f419670aa3ce28f21ba4538":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"286901c344c7a5390dfc839aea07d4a105fc73dc5f419670aa3ce28f21ba4538","unstructured":"yes","targets":["method_input:get_status#/methods/get_status/args"]},
"group#f465558283c4c06d2b579109a8112beb52ff6753c789fef4f6b27ab68ae714ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f465558283c4c06d2b579109a8112beb52ff6753c789fef4f6b27ab68ae714ee","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns"]},
"group#ecbb5215350b81284215d308539b3a8196162f426b8155a97706a1a16d471164":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ecbb5215350b81284215d308539b3a8196162f426b8155a97706a1a16d471164","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/cluster_status"]},
"group#ab39e409c81ff92df8adfab1506b4132284317fad43b41084a85b0872f3e79df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ab39e409c81ff92df8adfab1506b4132284317fad43b41084a85b0872f3e79df","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/config_dir"]},
"group#b66449266239713230a9c4f39ab575ddb33060731000e6c08a5c9cb4e1bb4ccf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b66449266239713230a9c4f39ab575ddb33060731000e6c08a5c9cb4e1bb4ccf","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/connections_current"]},
"group#3b2887ee27c71e4f651f3008e1c159232381500278d76554f3637a343bedbb91":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3b2887ee27c71e4f651f3008e1c159232381500278d76554f3637a343bedbb91","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/data_dir"]},
"group#1f1344f18732e6870809cdf065cd53e601010949ac4452442cec07016a9fb1bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f1344f18732e6870809cdf065cd53e601010949ac4452442cec07016a9fb1bc","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/listeners_active"]},
"group#1ff271eef010b4acb0f7ca351b396401e6d1fb0d41cb7f200b109690c1e8dc4b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1ff271eef010b4acb0f7ca351b396401e6d1fb0d41cb7f200b109690c1e8dc4b","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/node_name"]},
"group#67509c899826410d70ce9490163f781a3c27b5c1773cd0a63bf9ae8e228ed9d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67509c899826410d70ce9490163f781a3c27b5c1773cd0a63bf9ae8e228ed9d0","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/pid"]},
"group#9f5bc738736aa4e91b48e6b0d5531cd0856428afea7b7093068b5c7b1f385cec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9f5bc738736aa4e91b48e6b0d5531cd0856428afea7b7093068b5c7b1f385cec","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/running"]},
"group#d97dadce27256b6458862e6cf8174d834de6f7339f56a3c1f8359cdb590997d5":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d97dadce27256b6458862e6cf8174d834de6f7339f56a3c1f8359cdb590997d5","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/uptime_seconds"]},
"group#e174a0057ffcb8224dfc1587b64b28043a0e877de96ce744134ecd29ddd1cd1d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e174a0057ffcb8224dfc1587b64b28043a0e877de96ce744134ecd29ddd1cd1d","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/version"]},
"group#4e68348bad492a18ae780c2b8d3b06543f26d5e082dd34419d99bdcd43aa63c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e68348bad492a18ae780c2b8d3b06543f26d5e082dd34419d99bdcd43aa63c4","unstructured":"yes","targets":["method_input:kick_client#/methods/kick_client/args"]},
"group#052a0fbd3351cea965fc05c6549e1a4c258f046511e8324f7891010211b5ce9e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"052a0fbd3351cea965fc05c6549e1a4c258f046511e8324f7891010211b5ce9e","unstructured":"no","targets":["method_input:kick_client#/methods/kick_client/args/additionalProperties"]},
"group#d4fd430e06a2aef3dd7ab9463ce864cc17eaba32ef89ccda234f3df271539c76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d4fd430e06a2aef3dd7ab9463ce864cc17eaba32ef89ccda234f3df271539c76","unstructured":"yes","targets":["method_result:kick_client#/methods/kick_client/returns"]},
"group#9e9576bb526d3ab3c04d436f51d5ba5dc5946e6935fb1e9ac01e0dd5b2b08152":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9e9576bb526d3ab3c04d436f51d5ba5dc5946e6935fb1e9ac01e0dd5b2b08152","unstructured":"no","targets":["method_result:kick_client#/methods/kick_client/returns/properties/kicked"]},
"group#a661bf8c3d65fb18d4294cf07c0ed55e5aafeb71ea64d88d180a47fedaa63eb6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a661bf8c3d65fb18d4294cf07c0ed55e5aafeb71ea64d88d180a47fedaa63eb6","unstructured":"no","targets":["method_result:kick_client#/methods/kick_client/returns/properties/was_connected"]},
"group#55eb6a09ef6c032575affb4c79a7de24c0d12761c7921cd0f93451b550d69c2c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"55eb6a09ef6c032575affb4c79a7de24c0d12761c7921cd0f93451b550d69c2c","unstructured":"yes","targets":["method_input:list_hooks#/methods/list_hooks/args"]},
"group#da141be7c8166ac6725fa195faf6527a2cbf36a9d7033bd0eefb896956c2637d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"da141be7c8166ac6725fa195faf6527a2cbf36a9d7033bd0eefb896956c2637d","unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns"]},
"group#35ed8ca71c67489daedaed1a044fd6590da1456ce99fdf2df8e78ff99ddf472e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35ed8ca71c67489daedaed1a044fd6590da1456ce99fdf2df8e78ff99ddf472e","unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/exhook_servers"]},
"group#a04058f417fc610aa2fd981f551cea399a6d967cbf3946a2398c0a645d70ec19":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a04058f417fc610aa2fd981f551cea399a6d967cbf3946a2398c0a645d70ec19","unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/exhook_servers/items"]},
"group#4642c05e75edd479679db37b096a56e5c39a9a6c4e7c94e3cc0ec3472c4e13a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4642c05e75edd479679db37b096a56e5c39a9a6c4e7c94e3cc0ec3472c4e13a4","unstructured":"no","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/total_hooks"]},
"group#929de345572c66740bcbc1a1f5445885b92902d7c9cb0215f82392dff7d2bb5f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"929de345572c66740bcbc1a1f5445885b92902d7c9cb0215f82392dff7d2bb5f","unstructured":"yes","targets":["method_input:list_listeners#/methods/list_listeners/args"]},
"group#c4b25b4e42778443cef22ae8df7558042ac04ad08fbce64ad17641d85f88a008":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4b25b4e42778443cef22ae8df7558042ac04ad08fbce64ad17641d85f88a008","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns"]},
"group#faefb5cb07a20849c2628b05f067c3c68e3cb4249b334bc1a17867af5be4e9e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[30,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"faefb5cb07a20849c2628b05f067c3c68e3cb4249b334bc1a17867af5be4e9e4","unstructured":"unresolved","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener"]},
"group#c2244f1c956492149284481408c95b7194a879a09f38fe99e2213f15757e54c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2244f1c956492149284481408c95b7194a879a09f38fe99e2213f15757e54c4","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/type"]},
"group#f7b8f7e7ba6319eac4534569888908abbf7b92ef9ae0c5f66bbcd72cdbad17b3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7b8f7e7ba6319eac4534569888908abbf7b92ef9ae0c5f66bbcd72cdbad17b3","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/all_loopback_or_uds"]},
"group#54c014dfcc6589f6278de0dcad38e10b4d63528407496d14df91d3e7230fdfb5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54c014dfcc6589f6278de0dcad38e10b4d63528407496d14df91d3e7230fdfb5","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/listeners"]},
"group#4346ef6a150afc045fafece566afda35fc130a7c29631d88b99f6df793464ad1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4346ef6a150afc045fafece566afda35fc130a7c29631d88b99f6df793464ad1","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/listeners/items"]},
"group#b30355cdf4eaed162fd2c8b52587fcbaca6394278d17a932b5a87cfda5fc84a7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b30355cdf4eaed162fd2c8b52587fcbaca6394278d17a932b5a87cfda5fc84a7","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/total_connections"]},
"group#6ece51b007ff527b94063b025a69dce19a88f893da73394c2c880735831851db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"code_schema","ip":[60,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6ece51b007ff527b94063b025a69dce19a88f893da73394c2c880735831851db","unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args"]},
"group#1e4591a9c407115f27c4abd8419f873fc0fce46320bf34c09913254bc296b7ba":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[50,950],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1e4591a9c407115f27c4abd8419f873fc0fce46320bf34c09913254bc296b7ba","unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset"]},
"group#106689953efd16455fb3d453051fb83d822fe9191ac5018f4cd035764336d911":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"106689953efd16455fb3d453051fb83d822fe9191ac5018f4cd035764336d911","unstructured":"no","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/additionalProperties"]},
"group#e6a0beaeb86b3dff5555c1843e27caa3593e5e8faafdb29275d0dbd6f4b13581":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[50,950],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6a0beaeb86b3dff5555c1843e27caa3593e5e8faafdb29275d0dbd6f4b13581","unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/tools/items"]},
"group#1e94f363df41fb45002defaad7cb64b1b5b31b5bb636ad24efdbe796cb943b8d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e94f363df41fb45002defaad7cb64b1b5b31b5bb636ad24efdbe796cb943b8d","unstructured":"no","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/additionalProperties"]},
"group#0c3ae92a0ff90bb2ec5d9b0e7b60bb8640fd7a48a60a2b4a3dcd36ae1b03e9bc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[60,950],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0c3ae92a0ff90bb2ec5d9b0e7b60bb8640fd7a48a60a2b4a3dcd36ae1b03e9bc","unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/sets"]},
"group#274801dda969b54860755746b1e21668a090801eca0ba34466a1a9b243a2b8b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[50,950],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"274801dda969b54860755746b1e21668a090801eca0ba34466a1a9b243a2b8b7","unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/sets/items"]},
"group#9edc47103239d2fbbafc7d4410d0431b8b5e686ead1cfa28872f1b7b7ae430d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[40,970],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9edc47103239d2fbbafc7d4410d0431b8b5e686ead1cfa28872f1b7b7ae430d2","unstructured":"unresolved","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns"]},
"group#9168680eaf1014d503fb8fe11559aa9eedecb972d628502a34ac61bb8807746d":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9168680eaf1014d503fb8fe11559aa9eedecb972d628502a34ac61bb8807746d","unstructured":"yes","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/message_id"]},
"group#386f2a96eca46aedc8f19d41f29c03fda939e34523f9d71884ba3d408fcfe3a7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"386f2a96eca46aedc8f19d41f29c03fda939e34523f9d71884ba3d408fcfe3a7","unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/published"]},
"group#a54b6ecd54cb9fbfc544ec745a83e7496d76621407eeefa337060be7faed37c9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a54b6ecd54cb9fbfc544ec745a83e7496d76621407eeefa337060be7faed37c9","unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/sets"]},
"group#f05fa1d6dfcd119a98ae5679a8afc3f11121dd302fa550857119af25ec38676a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f05fa1d6dfcd119a98ae5679a8afc3f11121dd302fa550857119af25ec38676a","unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/tools"]},
"group#87e059ab85ed857c686c149d3e5fa57ac9af4f0d8f1d24c291b139cbcdfa6022":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87e059ab85ed857c686c149d3e5fa57ac9af4f0d8f1d24c291b139cbcdfa6022","unstructured":"yes","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/topic"]},
"group#d47d2c38bebd05cf0baafdd15a208e095c3d181b903f6fc2d2d3c82142c10b15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[90,920],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d47d2c38bebd05cf0baafdd15a208e095c3d181b903f6fc2d2d3c82142c10b15","unstructured":"yes","targets":["method_input:publish_wake#/methods/publish_wake/args"]},
"group#24181cff9b509581b2fb387510de01400835f7b14ccd38bd0e7c60ad66b25d02":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[50,960],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24181cff9b509581b2fb387510de01400835f7b14ccd38bd0e7c60ad66b25d02","unstructured":"no","targets":["method_input:publish_wake#/methods/publish_wake/args/additionalProperties"]},
"group#5a633dc78cd0776f6c77501cb141559e538da84b1c677b8042d7be7e841ec140":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"structural_metadata","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5a633dc78cd0776f6c77501cb141559e538da84b1c677b8042d7be7e841ec140","unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns"]},
"group#f1ed66a1a2689e0b461da5511a5ca8d2bd90fee95e26dbfe93c9c39d8ffd70e3":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f1ed66a1a2689e0b461da5511a5ca8d2bd90fee95e26dbfe93c9c39d8ffd70e3","unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/message_id"]},
"group#901b10c170d29605d8c91a269b5e3623ec224faab997fd57834257d6d09a3e82":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"901b10c170d29605d8c91a269b5e3623ec224faab997fd57834257d6d09a3e82","unstructured":"no","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/published"]},
"group#c0a2fad20cf7418775ed3a9763ca7615d147623331ca0afa636800654bf4a074":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"structural_metadata","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0a2fad20cf7418775ed3a9763ca7615d147623331ca0afa636800654bf4a074","unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/topic"]},
"group#54cecf3469a6452708e60e8004058a2105a59047784859117b928b8b2fe31018":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"54cecf3469a6452708e60e8004058a2105a59047784859117b928b8b2fe31018","unstructured":"yes","targets":["method_input:restart#/methods/restart/args"]},
"group#3ac215cba95a8f7d089f5756b149aea7af14b35c53e18a360630f5f7de29091e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ac215cba95a8f7d089f5756b149aea7af14b35c53e18a360630f5f7de29091e","unstructured":"yes","targets":["method_result:restart#/methods/restart/returns"]},
"group#3c7024bb33a37530bdb72ac92e673a615276855c78e53253363ebae5a179fb9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c7024bb33a37530bdb72ac92e673a615276855c78e53253363ebae5a179fb9e","unstructured":"yes","targets":["method_result:restart#/methods/restart/returns/properties/message"]},
"group#26163fc02f3ae8fe56e63668c8c9e248b371619814715e560822b4d93d1ccf45":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26163fc02f3ae8fe56e63668c8c9e248b371619814715e560822b4d93d1ccf45","unstructured":"yes","targets":["method_result:restart#/methods/restart/returns/properties/node_name"]},
"group#93a65bfce24adedc8954ee01ecd89005f4bf394c83ef5a5a749c742a4feece18":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93a65bfce24adedc8954ee01ecd89005f4bf394c83ef5a5a749c742a4feece18","unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/pid"]},
"group#7f9d9a11b1d476d91d163f969351884af656892f3b887147bc6c05e49d01de6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f9d9a11b1d476d91d163f969351884af656892f3b887147bc6c05e49d01de6e","unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/previous_uptime"]},
"group#c166873e9e805eeb2d14cb1eefc0e9912f189d89b98107208c958e5da9d6ee2b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c166873e9e805eeb2d14cb1eefc0e9912f189d89b98107208c958e5da9d6ee2b","unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/restarted"]},
"group#6c487652f98a961d9c16e985ed0d81bd4715c8f259ee59a710f80e53001c6bea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c487652f98a961d9c16e985ed0d81bd4715c8f259ee59a710f80e53001c6bea","unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/uptime_seconds"]},
"group#4709f249ed22a80f7babdf07623da1474449eb6cde560081f59babd9b9e0ccd8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[20,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4709f249ed22a80f7babdf07623da1474449eb6cde560081f59babd9b9e0ccd8","unstructured":"yes","targets":["method_input:start#/methods/start/args"]},
"group#79588b2d3c7b8bf8de814cb3c26e31ced6d22c459946f51bd07697114c6a6eec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"79588b2d3c7b8bf8de814cb3c26e31ced6d22c459946f51bd07697114c6a6eec","unstructured":"yes","targets":["method_result:start#/methods/start/returns"]},
"group#273c85af15caa236090524885b741db2973dc455fd82e0d31e70671273730a7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"273c85af15caa236090524885b741db2973dc455fd82e0d31e70671273730a7e","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/message"]},
"group#f1d24adfbba0b97eff121a7dfb72c6ef39e804c76f74ee2d17958614b75339c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f1d24adfbba0b97eff121a7dfb72c6ef39e804c76f74ee2d17958614b75339c2","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/node_name"]},
"group#0fc947951cb51d7701280fcbd8f9af95fbcdfe3ed7262284b941aeb65633b570":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0fc947951cb51d7701280fcbd8f9af95fbcdfe3ed7262284b941aeb65633b570","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/pid"]},
"group#471d1763cbd4dec53428c85d173c4a6375831e1bd3ff9890a69eca326b065127":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"471d1763cbd4dec53428c85d173c4a6375831e1bd3ff9890a69eca326b065127","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/started"]},
"group#3712c18e242cf405e5255473594d1cc07da86d4341fb66786aed6cd3b51f03e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3712c18e242cf405e5255473594d1cc07da86d4341fb66786aed6cd3b51f03e4","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/uptime_seconds"]},
"group#59cd8c270c7f78abf886abe5d0e2a72b913ecfd1bb8f00e263a93c9ca5bd2ca1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"59cd8c270c7f78abf886abe5d0e2a72b913ecfd1bb8f00e263a93c9ca5bd2ca1","unstructured":"yes","targets":["method_input:stop#/methods/stop/args"]},
"group#cc0802890d065d315f684e5dfaf87949b029e4a66f3fb2c944f2b9fb58581d50":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cc0802890d065d315f684e5dfaf87949b029e4a66f3fb2c944f2b9fb58581d50","unstructured":"yes","targets":["method_result:stop#/methods/stop/returns"]},
"group#7508654c10621056d5a7ef63961134f9e4d6ce3f759e8a12bc15518770bc13d7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7508654c10621056d5a7ef63961134f9e4d6ce3f759e8a12bc15518770bc13d7","unstructured":"yes","targets":["method_result:stop#/methods/stop/returns/properties/message"]},
"group#8acda174537e57ffaac731fd514b5c11ea53fff6f311c6d2b35a05e64489f700":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8acda174537e57ffaac731fd514b5c11ea53fff6f311c6d2b35a05e64489f700","unstructured":"no","targets":["method_result:stop#/methods/stop/returns/properties/stopped"]},
"group#4835e8c4c280f1c05792c60f813eb322d5ce0ff36db8c7c3f35a0db1ac769c55":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4835e8c4c280f1c05792c60f813eb322d5ce0ff36db8c7c3f35a0db1ac769c55","unstructured":"no","targets":["method_result:stop#/methods/stop/returns/properties/was_running"]},
"group#d732cb5a40dde57b7ad54f6a08faa1bc32cfa6615ddb9522d6b5d3b1f1afd19a":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1514","chunk_sha256":"ff1c6f384a81234fa753d65da6a9776f19ad4000efcc4fd7ba4e310aa97c2637","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"compliance_audit"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d732cb5a40dde57b7ad54f6a08faa1bc32cfa6615ddb9522d6b5d3b1f1afd19a","unstructured":"no","targets":["signal:broker_event#/signals/0/payload"]},
"group#67c30bc555c7af4100dd89626ff094f2adc30aa7cedbcbd6805b430bfa6869de":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_db79870fcd0bbb3af6509698_structured-v3_3","chunk_sha256":"ef2486bbe1da6811b5b4be79d49ac12baa848d6959a66ef34117fe6166e23742","source_sha256":"ad1a439d70503d5d12d804157aa38cbe39e219765a1e9567365ef10462297372","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-2.md","version_id":"ver_db79870fcd0bbb3af6509698"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":470,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"67c30bc555c7af4100dd89626ff094f2adc30aa7cedbcbd6805b430bfa6869de","unstructured":"no","targets":["signal:broker_event#/signals/0/payload/additionalProperties"]},
"group#c9eccaaf55e1f60613e4110d20e1cecad958ccbbdc03e553f7b9cbbfae71e47c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"compliance_audit","ip":[10,990],"pii":[300,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9eccaaf55e1f60613e4110d20e1cecad958ccbbdc03e553f7b9cbbfae71e47c","unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/client_ref"]},
"group#0d330cac75297788e3d3008bc30ea0b47ee11d09c8b5927b89e104d642ed766e":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"compliance_audit","ip":[20,980],"pii":[590,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0d330cac75297788e3d3008bc30ea0b47ee11d09c8b5927b89e104d642ed766e","unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/detail_ref"]},
"group#a4cc8a83db98dc934f5f821cca10eebda95766a27bd3b7fcc54dd27e293fff54":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"a4cc8a83db98dc934f5f821cca10eebda95766a27bd3b7fcc54dd27e293fff54","unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/event_type"]},
"group#4cc138aeb7ba3f6e7c96a634682b29a0022e8dfcb238ba4fb1be4e276c39da8a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"compliance_audit","ip":[20,980],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"4cc138aeb7ba3f6e7c96a634682b29a0022e8dfcb238ba4fb1be4e276c39da8a","unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/topic_ref"]}
}"####,
    }
}
// End source-owned Jev field context.
