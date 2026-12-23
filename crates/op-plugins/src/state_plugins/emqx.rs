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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6d09424183af7fd86f4667718b555e618a56e03d8c064c4a5f39866ec775c11","unstructured":"no"} */ /// EMQX's MCP Bridge is intentionally not installed. The only external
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1b6e29b3e4ccb3179b4527a136557855c827913ff2b5bfaa4d52815edae7ce5a","unstructured":"yes"} */ pub id: String,
    pub r#type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4d4e33374abcf46987c05961b37f454e9d9e8c84e73cbca961f4e6312817e34c","unstructured":"yes"} */ pub bind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f7bc76f0655d1a09f105039888bb3fabad4730c6b987c2cc707d680e525bc1ca","unstructured":"no"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"97ea1033d5ed0ce6c709e73bf725a36c74d5fa4c3db4730746d4a0349f6bf838","unstructured":"no"} */ pub current_connections: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"60e646f0698726ef6ff7d3cf9c7ab2d02f1b6f53ef840aaf06889bd20555d27c","unstructured":"no"} */ pub max_connections: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9bfe3f45d7ee5f4944de070f23b92092000cae15d60d2861ed895415d00ec24","unstructured":"no"} */ pub is_loopback_or_uds: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca91f8f4fcb1733e3fbccaa43b1eb3ed6f32eac5d6c2f2b6a1e831fd6568ed82","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ec6790832d541c9d8cdd6bbffee83c501bc0097ddc5c315505e60156cb482d9","unstructured":"yes"} */ pub url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ffea0158835d53ed1259ccd8af90bcc0e7e2c80760b0b76e7205e7e63795b079","unstructured":"no"} */ pub enable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3c619d11296f27f420e99a1541a23522f18090e67cbfeda5f75e863b62d31f13","unstructured":"yes"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5e3f03bf3a4a8422f7df4c667a5feaa463bef9ff01d13ba44fa9250713d7ee1","unstructured":"yes"} */ pub hooks: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b4c59fc0f789dafb0c0a73966a57f083d300408318ad2360ffabddbf4340718","unstructured":"no"} */ pub is_local: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"277a684cec17bb2d926e61c1c6f147b677b4bd0f214ffed59e11c7fe00a8f33a","unstructured":"no"} */ pub transport_authenticated: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"7de139d09b73e7859632be7b722ed3bf7e47b63bc971a59c32b75a04b073cd6e","unstructured":"yes"} */ /// Private-view owner key; the topic is derived from it, never chosen.
    pub owner_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dce6c663a347ee9ffe0c23903284bee5848f39031b8ebfc64f404e742b0a694","unstructured":"no"} */ /// Scope revision that was committed to SHM before this wake.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a1d5645a3924a9e381fce43d82a1a23e5674bcb6b80de6182bfa45ab54b5f4f6","unstructured":"unresolved"} */ /// Set id: `[A-Za-z0-9_.-]`, at most 128 bytes.
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_49","chunk_sha256":"07fdc98461e6826746d660691193ccf06124a8bb4dadb2a3c45757c1def3f99e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"82d24d90f0a1ee09ce0013ecc176385d17aaa23ebde8364e5c74e9d5d122af62","unstructured":"yes"} */ pub title: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"76e880fb931d2fa9a04166f47478eeac5d09f790d933fc79f8d23ca344f6204f","unstructured":"yes"} */ #[serde(default)]
    pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ccaaaf29b138e1598d9463da29cdfe45544caf1548c0ecbae39c729e5080fe4","unstructured":"yes"} */ /// MCP tool names in this set.
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishToolsetsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"70a082320ec5a72046b88dd251b84fb3ef75d0baca3018e3038503fb0bdc2fab","unstructured":"yes"} */ /// Content hash of the captured view the sets were derived from.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_455","chunk_sha256":"42c308f3fee94ae44c23a2c9ce2a16bcf70412c8227263147498d10d14266277","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"14cb1900453821064c31649c477e67217a246ee3440572f75a4484801717aed2","unstructured":"yes"} */ /// MQTT client id to disconnect (a revoked sled's doorbell connection).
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
"group#e6d09424183af7fd86f4667718b555e618a56e03d8c064c4a5f39866ec775c11":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6d09424183af7fd86f4667718b555e618a56e03d8c064c4a5f39866ec775c11","unstructured":"no","targets":["state#/fields/mcp_gateway_installed"]},
"group#1b6e29b3e4ccb3179b4527a136557855c827913ff2b5bfaa4d52815edae7ce5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1b6e29b3e4ccb3179b4527a136557855c827913ff2b5bfaa4d52815edae7ce5a","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/id"]},
"group#4d4e33374abcf46987c05961b37f454e9d9e8c84e73cbca961f4e6312817e34c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4d4e33374abcf46987c05961b37f454e9d9e8c84e73cbca961f4e6312817e34c","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/bind"]},
"group#f7bc76f0655d1a09f105039888bb3fabad4730c6b987c2cc707d680e525bc1ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f7bc76f0655d1a09f105039888bb3fabad4730c6b987c2cc707d680e525bc1ca","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/running"]},
"group#97ea1033d5ed0ce6c709e73bf725a36c74d5fa4c3db4730746d4a0349f6bf838":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"97ea1033d5ed0ce6c709e73bf725a36c74d5fa4c3db4730746d4a0349f6bf838","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/current_connections"]},
"group#60e646f0698726ef6ff7d3cf9c7ab2d02f1b6f53ef840aaf06889bd20555d27c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"60e646f0698726ef6ff7d3cf9c7ab2d02f1b6f53ef840aaf06889bd20555d27c","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/max_connections"]},
"group#c9bfe3f45d7ee5f4944de070f23b92092000cae15d60d2861ed895415d00ec24":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9bfe3f45d7ee5f4944de070f23b92092000cae15d60d2861ed895415d00ec24","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/is_loopback_or_uds"]},
"group#ca91f8f4fcb1733e3fbccaa43b1eb3ed6f32eac5d6c2f2b6a1e831fd6568ed82":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca91f8f4fcb1733e3fbccaa43b1eb3ed6f32eac5d6c2f2b6a1e831fd6568ed82","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/name","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/name"]},
"group#9ec6790832d541c9d8cdd6bbffee83c501bc0097ddc5c315505e60156cb482d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ec6790832d541c9d8cdd6bbffee83c501bc0097ddc5c315505e60156cb482d9","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/url","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/url"]},
"group#ffea0158835d53ed1259ccd8af90bcc0e7e2c80760b0b76e7205e7e63795b079":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ffea0158835d53ed1259ccd8af90bcc0e7e2c80760b0b76e7205e7e63795b079","unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/enable","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/enable"]},
"group#3c619d11296f27f420e99a1541a23522f18090e67cbfeda5f75e863b62d31f13":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3c619d11296f27f420e99a1541a23522f18090e67cbfeda5f75e863b62d31f13","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/status","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/status"]},
"group#c5e3f03bf3a4a8422f7df4c667a5feaa463bef9ff01d13ba44fa9250713d7ee1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5e3f03bf3a4a8422f7df4c667a5feaa463bef9ff01d13ba44fa9250713d7ee1","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/hooks","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/hooks"]},
"group#4b4c59fc0f789dafb0c0a73966a57f083d300408318ad2360ffabddbf4340718":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b4c59fc0f789dafb0c0a73966a57f083d300408318ad2360ffabddbf4340718","unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/is_local","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/is_local"]},
"group#277a684cec17bb2d926e61c1c6f147b677b4bd0f214ffed59e11c7fe00a8f33a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"277a684cec17bb2d926e61c1c6f147b677b4bd0f214ffed59e11c7fe00a8f33a","unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/transport_authenticated","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/transport_authenticated"]},
"group#7de139d09b73e7859632be7b722ed3bf7e47b63bc971a59c32b75a04b073cd6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"7de139d09b73e7859632be7b722ed3bf7e47b63bc971a59c32b75a04b073cd6e","unstructured":"yes","targets":["method_input:publish_wake#/methods/publish_wake/args/properties/owner_key"]},
"group#3dce6c663a347ee9ffe0c23903284bee5848f39031b8ebfc64f404e742b0a694":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dce6c663a347ee9ffe0c23903284bee5848f39031b8ebfc64f404e742b0a694","unstructured":"no","targets":["method_input:publish_wake#/methods/publish_wake/args/properties/seq"]},
"group#a1d5645a3924a9e381fce43d82a1a23e5674bcb6b80de6182bfa45ab54b5f4f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a1d5645a3924a9e381fce43d82a1a23e5674bcb6b80de6182bfa45ab54b5f4f6","unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/id"]},
"group#82d24d90f0a1ee09ce0013ecc176385d17aaa23ebde8364e5c74e9d5d122af62":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_49","chunk_sha256":"07fdc98461e6826746d660691193ccf06124a8bb4dadb2a3c45757c1def3f99e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"82d24d90f0a1ee09ce0013ecc176385d17aaa23ebde8364e5c74e9d5d122af62","unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/title"]},
"group#76e880fb931d2fa9a04166f47478eeac5d09f790d933fc79f8d23ca344f6204f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"76e880fb931d2fa9a04166f47478eeac5d09f790d933fc79f8d23ca344f6204f","unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/description"]},
"group#0ccaaaf29b138e1598d9463da29cdfe45544caf1548c0ecbae39c729e5080fe4":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ccaaaf29b138e1598d9463da29cdfe45544caf1548c0ecbae39c729e5080fe4","unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/tools"]},
"group#70a082320ec5a72046b88dd251b84fb3ef75d0baca3018e3038503fb0bdc2fab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"70a082320ec5a72046b88dd251b84fb3ef75d0baca3018e3038503fb0bdc2fab","unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/view_id"]},
"group#14cb1900453821064c31649c477e67217a246ee3440572f75a4484801717aed2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_455","chunk_sha256":"42c308f3fee94ae44c23a2c9ce2a16bcf70412c8227263147498d10d14266277","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"14cb1900453821064c31649c477e67217a246ee3440572f75a4484801717aed2","unstructured":"yes","targets":["method_input:kick_client#/methods/kick_client/args/properties/client_id"]},
"group#4e23cb9c38d36498c459803d4d936586facd19b3934032d91ae20a205fc45dbb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4e23cb9c38d36498c459803d4d936586facd19b3934032d91ae20a205fc45dbb","unstructured":"yes","targets":["state#/fields/api_base"]},
"group#b1dfb22a6eac61e5e4a5fb32686ee068d44d78cd5c2afd8e5ed386bd2d3c1895":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1dfb22a6eac61e5e4a5fb32686ee068d44d78cd5c2afd8e5ed386bd2d3c1895","unstructured":"yes","targets":["state#/fields/broker_version"]},
"group#e8570e7607b7d195ce572254651a67ce26aae0e1bcd89779be8b86a39b8177b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e8570e7607b7d195ce572254651a67ce26aae0e1bcd89779be8b86a39b8177b5","unstructured":"yes","targets":["state#/fields/config_dir"]},
"group#dac2a0ea3721e85f3ee0d356cf0affbc71eea87f1d3d4b3bf7750fbf5090d249":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dac2a0ea3721e85f3ee0d356cf0affbc71eea87f1d3d4b3bf7750fbf5090d249","unstructured":"yes","targets":["state#/fields/dashboard_url"]},
"group#ddc290f73804b4cbd10e6670da68add104464f546715e8de11b5a05fd21b07ef":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ddc290f73804b4cbd10e6670da68add104464f546715e8de11b5a05fd21b07ef","unstructured":"yes","targets":["state#/fields/data_dir"]},
"group#33b1c1d7964b769d94d22e84e1db08f7ff1f45658ba58ff834059b5172956196":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"33b1c1d7964b769d94d22e84e1db08f7ff1f45658ba58ff834059b5172956196","unstructured":"yes","targets":["state#/fields/exhook"]},
"group#c39d5fdc7c31aba75369df0b5b660d915e4cd3629ae855d4c2097ea2ddd0f666":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c39d5fdc7c31aba75369df0b5b660d915e4cd3629ae855d4c2097ea2ddd0f666","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/proto"]},
"group#7ada2e51e325366ad5f4400419e02a0d9db19127e9d84511b56830f407e1ce10":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ada2e51e325366ad5f4400419e02a0d9db19127e9d84511b56830f407e1ce10","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/registered_hooks"]},
"group#0162cbb8adb566b93d91feb37a78cd1b084972e66a1a5b53fa78845ef3844eb4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0162cbb8adb566b93d91feb37a78cd1b084972e66a1a5b53fa78845ef3844eb4","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/registered_hooks/field_type/array"]},
"group#c6175c24abd694aa43f059b740d88f2a63bf204bc94e77ec9778561a81fe4996":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6175c24abd694aa43f059b740d88f2a63bf204bc94e77ec9778561a81fe4996","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/server_name"]},
"group#0452c8192f0b41a543739a46683bbb836b7fdc50a79b0b9a240ab18a891f798d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0452c8192f0b41a543739a46683bbb836b7fdc50a79b0b9a240ab18a891f798d","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/service"]},
"group#7a09b79de5478df5507fb8131d2340520af6a724501af8743cb2d0397a9471e5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a09b79de5478df5507fb8131d2340520af6a724501af8743cb2d0397a9471e5","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/target"]},
"group#3b62a9376b639a73b1ebedf184cbd960cde31f3f91d7067fcce7a316451ebf91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3b62a9376b639a73b1ebedf184cbd960cde31f3f91d7067fcce7a316451ebf91","unstructured":"yes","targets":["state#/fields/exhook/field_type/object/transport"]},
"group#b547945e14eb478d0d8cefa0a8503545d9e50747b48e07c80afad84ae3b96e90":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b547945e14eb478d0d8cefa0a8503545d9e50747b48e07c80afad84ae3b96e90","unstructured":"yes","targets":["state#/fields/listeners"]},
"group#a73f979906ccaf5b9db8217ab2364fb04c2ac70e11dde6c75446332f3dd0595d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a73f979906ccaf5b9db8217ab2364fb04c2ac70e11dde6c75446332f3dd0595d","unstructured":"yes","targets":["state#/fields/listeners/field_type/array"]},
"group#432b56c54331455540f4cc86ba589462e9ca9ac1e247d00a49e0e3498705276e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"432b56c54331455540f4cc86ba589462e9ca9ac1e247d00a49e0e3498705276e","unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/bind"]},
"group#a9e597c6739b92d66bbed919555a39a9b94c884517eb12ca5054ed9f9126c986":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a9e597c6739b92d66bbed919555a39a9b94c884517eb12ca5054ed9f9126c986","unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/id"]},
"group#183b42fcd312f2f9281fadf2d95b5955ba970f98e3d79e3e321adc57cba0d635":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"183b42fcd312f2f9281fadf2d95b5955ba970f98e3d79e3e321adc57cba0d635","unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/type"]},
"group#7847d6ec0f931d1c4cc6e985b018cdd98cb1d3e0354983dc8b6d40994a444c61":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7847d6ec0f931d1c4cc6e985b018cdd98cb1d3e0354983dc8b6d40994a444c61","unstructured":"yes","targets":["state#/fields/log_dir"]},
"group#cc35d95cd0adaadd1254343d6481b0773932a453117b87322bf7695690321d33":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cc35d95cd0adaadd1254343d6481b0773932a453117b87322bf7695690321d33","unstructured":"yes","targets":["state#/fields/plugin_version"]},
"group#6b186644ca8c39c8e2f5106f250c415553d4bd82b551ffa34b0642953fb35ab6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b186644ca8c39c8e2f5106f250c415553d4bd82b551ffa34b0642953fb35ab6","unstructured":"yes","targets":["state#/fields/service_name"]},
"group#589839c836c5c83d704454d27b264def9ebf64e915b249cf59226b11311de645":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"589839c836c5c83d704454d27b264def9ebf64e915b249cf59226b11311de645","unstructured":"yes","targets":["state#/fields/software"]},
"group#114b19424cdb04a7141702bd663fefe9a17e6ff2d0eaca7f76f8661c8fdd0e21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"114b19424cdb04a7141702bd663fefe9a17e6ff2d0eaca7f76f8661c8fdd0e21","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args"]},
"group#38bc935bc24e9bbbce947e768a64c9b2c3df2215f2f471f3c3a8f09778ebccc7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38bc935bc24e9bbbce947e768a64c9b2c3df2215f2f471f3c3a8f09778ebccc7","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/$defs/ExhookTarget"]},
"group#6bdd0bc05380fffc60875579526d67cc0d27f9b013f00c8cc9cafd172d728e43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bdd0bc05380fffc60875579526d67cc0d27f9b013f00c8cc9cafd172d728e43","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/$defs/ExhookTarget/oneOf/0"]},
"group#b5a58944ac85225018edd07ec23949c7d3376dbe837738aad5c8c0ec71e46d92":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b5a58944ac85225018edd07ec23949c7d3376dbe837738aad5c8c0ec71e46d92","unstructured":"no","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/enable"]},
"group#dd2a03d7d879379789eb0450df8719658902617a14e2b3be0c29254c90aa833a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd2a03d7d879379789eb0450df8719658902617a14e2b3be0c29254c90aa833a","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/hooks"]},
"group#be1c3443e7b74c01677457276754a02a20a2f18c60fc63576cc5b397eb378d76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be1c3443e7b74c01677457276754a02a20a2f18c60fc63576cc5b397eb378d76","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/hooks/items"]},
"group#31ee2de1b478180c2e3d05b8e902b13680b514b0f1474684709a286deea7d869":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31ee2de1b478180c2e3d05b8e902b13680b514b0f1474684709a286deea7d869","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/server_name"]},
"group#4089eb6f17ec214bb65400754602fd99ee4040ef6abcdce243d398318f6ff32c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4089eb6f17ec214bb65400754602fd99ee4040ef6abcdce243d398318f6ff32c","unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/target"]},
"group#6a800cabeffecc67956b96969e9eb73dd5d21d021e864df50fecf081d1801fbb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a800cabeffecc67956b96969e9eb73dd5d21d021e864df50fecf081d1801fbb","unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns"]},
"group#874f11f3c84719be322e2048a36484f607b8ddae8759bc10741fe3c82002b7d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"874f11f3c84719be322e2048a36484f607b8ddae8759bc10741fe3c82002b7d9","unstructured":"no","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/configured"]},
"group#4a6761eb35458013d40a32690fc8d9fb11e628e422fdffc379152377dce3149a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a6761eb35458013d40a32690fc8d9fb11e628e422fdffc379152377dce3149a","unstructured":"no","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/is_local"]},
"group#a2a097f7852b2c4fa23b7d67e5b6ece9a2b24851eb6127ee1748aabcf2845ac9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a2a097f7852b2c4fa23b7d67e5b6ece9a2b24851eb6127ee1748aabcf2845ac9","unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/message"]},
"group#4e965162b3a7a129649262956239b7988f63e5c80a2c322fb78186e369d0f539":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e965162b3a7a129649262956239b7988f63e5c80a2c322fb78186e369d0f539","unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/server_name"]},
"group#7b041ff57185a24a10074bf7cc30749bd5d32f92e15311d460637383f745e328":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b041ff57185a24a10074bf7cc30749bd5d32f92e15311d460637383f745e328","unstructured":"yes","targets":["method_input:get_hook_status#/methods/get_hook_status/args"]},
"group#8291b39574b5ab6404a24cfbfa0ad50f40d32a489b29aa10c1836ac2db9fdd96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8291b39574b5ab6404a24cfbfa0ad50f40d32a489b29aa10c1836ac2db9fdd96","unstructured":"yes","targets":["method_input:get_hook_status#/methods/get_hook_status/args/properties/server_name"]},
"group#21b4c26d3e42efbdba3d79d95af3fe8d4de197a9a910f73e2bf6c21299bd8cf3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"21b4c26d3e42efbdba3d79d95af3fe8d4de197a9a910f73e2bf6c21299bd8cf3","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns"]},
"group#70039bbca20da94ed44cbc6ebfd7f24db8db5a360a586315bd90c2950800104b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"70039bbca20da94ed44cbc6ebfd7f24db8db5a360a586315bd90c2950800104b","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer"]},
"group#daa5a69695282e6fc5dbdaff719e8b5645e1d12c5d7958d6c67b50b2f8b7ef21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"daa5a69695282e6fc5dbdaff719e8b5645e1d12c5d7958d6c67b50b2f8b7ef21","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/hooks/items","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/hooks/items"]},
"group#698f77a6391a083fb6b031609aa1352ac91fe81e2b937601acaf297db4fff08d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"698f77a6391a083fb6b031609aa1352ac91fe81e2b937601acaf297db4fff08d","unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/found"]},
"group#16f55dbabac1bd89f484dc0438dcae0620bc97afe897e277e3fb8262dcbe471b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16f55dbabac1bd89f484dc0438dcae0620bc97afe897e277e3fb8262dcbe471b","unstructured":"unresolved","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server"]},
"group#3ea8041d71a407c8cc7876397c2880e187e9a31aa26308410e2c9718e9320289":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ea8041d71a407c8cc7876397c2880e187e9a31aa26308410e2c9718e9320289","unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server/anyOf/0"]},
"group#9d04031dc700440ca7d69b86843b26076a1d40d1403c91ee87eb77d252ea219a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d04031dc700440ca7d69b86843b26076a1d40d1403c91ee87eb77d252ea219a","unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server/anyOf/1"]},
"group#29dc99242101a5fa16ca31f936c4ded4c2c27eee99806c1a8a726bcba5731e7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"29dc99242101a5fa16ca31f936c4ded4c2c27eee99806c1a8a726bcba5731e7a","unstructured":"yes","targets":["method_input:get_mcp_status#/methods/get_mcp_status/args"]},
"group#e2ff73a708c44968e63f709d33d0c190c1cf67f40130144ee51794460f2669b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e2ff73a708c44968e63f709d33d0c190c1cf67f40130144ee51794460f2669b1","unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns"]},
"group#963a12be5e01ffc4dbb74945e74890a163a93dbef192fd70055b3f4a4c309778":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"963a12be5e01ffc4dbb74945e74890a163a93dbef192fd70055b3f4a4c309778","unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/external_mcp_endpoint"]},
"group#e99624be5adcfb977e78afb395a1e31b936e429e9f1e2e96fd3c1f18918d37e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e99624be5adcfb977e78afb395a1e31b936e429e9f1e2e96fd3c1f18918d37e3","unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_enabled"]},
"group#57deb1492c33dacb9302f283f7fd6ec0bd2a4ca4801b13e03897c4a7e2213d31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"57deb1492c33dacb9302f283f7fd6ec0bd2a4ca4801b13e03897c4a7e2213d31","unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_installed"]},
"group#a8002fd12411f37b070cf1ba53c4b8a991dadce3df79bc2aadcc08e410aca2cb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8002fd12411f37b070cf1ba53c4b8a991dadce3df79bc2aadcc08e410aca2cb","unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_version"]},
"group#f07a872a966378e7abc09aadff586dcc71001a51ba64144dc6700461d37fbbf0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f07a872a966378e7abc09aadff586dcc71001a51ba64144dc6700461d37fbbf0","unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/internal_transport_only"]},
"group#a318e46d278a3f8c2e3a737ab152364b60005080b2ad8d24abf42b49446a4ee4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a318e46d278a3f8c2e3a737ab152364b60005080b2ad8d24abf42b49446a4ee4","unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/topic_prefix"]},
"group#4f89b803970a7d99d481a56d636c3e29623c5512013440c848466c5b3e7241f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4f89b803970a7d99d481a56d636c3e29623c5512013440c848466c5b3e7241f2","unstructured":"yes","targets":["method_input:get_status#/methods/get_status/args"]},
"group#875fda739c0da721276f54e7b05bf25238d84aa90d47bf83f3cb83d82bd822c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"875fda739c0da721276f54e7b05bf25238d84aa90d47bf83f3cb83d82bd822c2","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns"]},
"group#d3df6cdd0984a1cd2b7767866ec9ab2880a49ec43f8d06171758353eccd56e9a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d3df6cdd0984a1cd2b7767866ec9ab2880a49ec43f8d06171758353eccd56e9a","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/cluster_status"]},
"group#8d65a8501f8792b24655d136827fc7055d4981e9dfb7338eb1086519e09f79a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8d65a8501f8792b24655d136827fc7055d4981e9dfb7338eb1086519e09f79a2","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/config_dir"]},
"group#6ab8262d8b5fadc7d2296b500b67e5ff5d969e22a8ee5cd0deeb37f621902c46":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6ab8262d8b5fadc7d2296b500b67e5ff5d969e22a8ee5cd0deeb37f621902c46","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/connections_current"]},
"group#107b564ecbdd89abc19eb6543868e4421371a4d4593968f5ed2740099ea618d2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"107b564ecbdd89abc19eb6543868e4421371a4d4593968f5ed2740099ea618d2","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/data_dir"]},
"group#1b9eff7cd6780ef7429c7be167857b25fbe790327dd034ed402bf8bb70de83f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b9eff7cd6780ef7429c7be167857b25fbe790327dd034ed402bf8bb70de83f6","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/listeners_active"]},
"group#66c91910f462cb15e3586572cd3ed4ad3d32fce9001941c3b07b2857537cdb85":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"66c91910f462cb15e3586572cd3ed4ad3d32fce9001941c3b07b2857537cdb85","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/node_name"]},
"group#b72c0341da943257626b8da6df3c205f99eeaf7efc4e36de4d81026a59cde0de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b72c0341da943257626b8da6df3c205f99eeaf7efc4e36de4d81026a59cde0de","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/pid"]},
"group#c143f445a7387fa85d4d100da6506fea6941b4aa9a4605d8ba92a43aba751c9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c143f445a7387fa85d4d100da6506fea6941b4aa9a4605d8ba92a43aba751c9f","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/running"]},
"group#81c5ac57d7e5c2730efc73f569726761ec845f31798effef7c20a13c07fdddc4":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81c5ac57d7e5c2730efc73f569726761ec845f31798effef7c20a13c07fdddc4","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/uptime_seconds"]},
"group#233ea57eec4ea440eb1aba85c3eb826ec023941bacc3f06d4a17d94bf21af6e1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"233ea57eec4ea440eb1aba85c3eb826ec023941bacc3f06d4a17d94bf21af6e1","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/version"]},
"group#21853df7afc60767306a7fd2e0c7b244a1bdd8625a23ba83a4d835b9cba7d855":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"21853df7afc60767306a7fd2e0c7b244a1bdd8625a23ba83a4d835b9cba7d855","unstructured":"yes","targets":["method_input:kick_client#/methods/kick_client/args"]},
"group#336bbdcd0c216a09f7b00a2d81aee1a4276479d0407c4f350823fad3f84f8a25":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"336bbdcd0c216a09f7b00a2d81aee1a4276479d0407c4f350823fad3f84f8a25","unstructured":"no","targets":["method_input:kick_client#/methods/kick_client/args/additionalProperties"]},
"group#0658aa40732ee331ae96a3888526672412c1dc08f191c0e36dad1264926f8588":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0658aa40732ee331ae96a3888526672412c1dc08f191c0e36dad1264926f8588","unstructured":"yes","targets":["method_result:kick_client#/methods/kick_client/returns"]},
"group#c1f698c85db0f423f5b94e10d9df40929215e223706c1d0c52c722fa06eda1e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c1f698c85db0f423f5b94e10d9df40929215e223706c1d0c52c722fa06eda1e6","unstructured":"no","targets":["method_result:kick_client#/methods/kick_client/returns/properties/kicked"]},
"group#0b4455d95ef73075ccd18c4ad7bd871f06af1abe7cf6eee9190171e1e2fa4f72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b4455d95ef73075ccd18c4ad7bd871f06af1abe7cf6eee9190171e1e2fa4f72","unstructured":"no","targets":["method_result:kick_client#/methods/kick_client/returns/properties/was_connected"]},
"group#bb94ec4ae992d0586687da4fbd74e2451b91ae6260fc86a5c75f3c4f0f683330":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bb94ec4ae992d0586687da4fbd74e2451b91ae6260fc86a5c75f3c4f0f683330","unstructured":"yes","targets":["method_input:list_hooks#/methods/list_hooks/args"]},
"group#f49c50d270e78433f84371087fc72777eff1c011a5301a3b8f104fabc9fa4fb7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f49c50d270e78433f84371087fc72777eff1c011a5301a3b8f104fabc9fa4fb7","unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns"]},
"group#5a55a67bb5ed41e810994924a93bb7b28e84fc45895f0d4ade9c46a6c2ee84ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a55a67bb5ed41e810994924a93bb7b28e84fc45895f0d4ade9c46a6c2ee84ac","unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/exhook_servers"]},
"group#a16bff1ff71eeac9288def943b8e24d4069a0f331d3a7b123dd696225a06e7a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a16bff1ff71eeac9288def943b8e24d4069a0f331d3a7b123dd696225a06e7a6","unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/exhook_servers/items"]},
"group#c4b5509bcffd4882e270974f368316aa570ab1bb37f2a443ee04fdc80d66a773":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c4b5509bcffd4882e270974f368316aa570ab1bb37f2a443ee04fdc80d66a773","unstructured":"no","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/total_hooks"]},
"group#669a8285afc7e3adea8691af89f3a858ba4e679d488e537b075166467d80eeda":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"669a8285afc7e3adea8691af89f3a858ba4e679d488e537b075166467d80eeda","unstructured":"yes","targets":["method_input:list_listeners#/methods/list_listeners/args"]},
"group#f36c1bc8e0fc1745033b9e1e49f1bfaef41fdf68c0b33ad34120ef0a069dad1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f36c1bc8e0fc1745033b9e1e49f1bfaef41fdf68c0b33ad34120ef0a069dad1a","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns"]},
"group#129c6816351bdc101d1bbf82c3c21a4bb992f71307a47dd831b0f87e48c0c5ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"129c6816351bdc101d1bbf82c3c21a4bb992f71307a47dd831b0f87e48c0c5ff","unstructured":"unresolved","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener"]},
"group#2a3803d5102a3953d56f0249b375c34cefccaf23f2eed6e8ff7b55d40badae21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a3803d5102a3953d56f0249b375c34cefccaf23f2eed6e8ff7b55d40badae21","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/type"]},
"group#83a167241fdba1ef73ee34e88f97654615fd49f351f29cd511823a5889e41387":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83a167241fdba1ef73ee34e88f97654615fd49f351f29cd511823a5889e41387","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/all_loopback_or_uds"]},
"group#228df0c42f2f52094993f7d64159c5ff39f3b06b4aedb86112805d9026e97a33":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"228df0c42f2f52094993f7d64159c5ff39f3b06b4aedb86112805d9026e97a33","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/listeners"]},
"group#6a8271af58917347220b41d0382132a67419300a3987f32588558dd0d0170c00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a8271af58917347220b41d0382132a67419300a3987f32588558dd0d0170c00","unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/listeners/items"]},
"group#09eb8b06ef6ea3c528a94409164e2bbe0a2c1e5420bf2b1388fbaeae6cf718e7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"09eb8b06ef6ea3c528a94409164e2bbe0a2c1e5420bf2b1388fbaeae6cf718e7","unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/total_connections"]},
"group#b59819718d095f73b35adee77c19500fe9cb9bf2377e221b6d0e9903fc4426c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b59819718d095f73b35adee77c19500fe9cb9bf2377e221b6d0e9903fc4426c3","unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args"]},
"group#10f3b28577924faf51740e173b752af800b9302f6f6cd6233c1610d2a17a0c34":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"10f3b28577924faf51740e173b752af800b9302f6f6cd6233c1610d2a17a0c34","unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset"]},
"group#1b25a765e5f25a8312a8f3f384ce9082ac4b01632097c5a158b387ba3b99cd6e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b25a765e5f25a8312a8f3f384ce9082ac4b01632097c5a158b387ba3b99cd6e","unstructured":"no","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/additionalProperties"]},
"group#2d6a185d1933f40e07159a65e537a2be73a3a8f13c2ccf3f2bb4bd0844372fb1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d6a185d1933f40e07159a65e537a2be73a3a8f13c2ccf3f2bb4bd0844372fb1","unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/tools/items"]},
"group#e72d1d20249cfa65a1efc2c5753db3e1c6b894e04738706b80885f2a6594a41a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e72d1d20249cfa65a1efc2c5753db3e1c6b894e04738706b80885f2a6594a41a","unstructured":"no","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/additionalProperties"]},
"group#68ef8510a3709cd97bc2652a10092d7ba7c63b87ebbc34ce6f91d3549b05a2f3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"68ef8510a3709cd97bc2652a10092d7ba7c63b87ebbc34ce6f91d3549b05a2f3","unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/sets"]},
"group#73b09c14ec83d5e88980c5d163ea747271c8c1f907ebc2ce282e898e47c1d071":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73b09c14ec83d5e88980c5d163ea747271c8c1f907ebc2ce282e898e47c1d071","unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/sets/items"]},
"group#5eb1bb2111caa89a3dc85853a91af17634769ad1f157c204518a803c45084761":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5eb1bb2111caa89a3dc85853a91af17634769ad1f157c204518a803c45084761","unstructured":"unresolved","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns"]},
"group#1824fb6f319bf24d000dfcbe673156c292468737874922c05d99b44355e29f26":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1824fb6f319bf24d000dfcbe673156c292468737874922c05d99b44355e29f26","unstructured":"yes","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/message_id"]},
"group#32aca0fd5fdc2b194021624c63b0a8af934430b272c91d6589839512c64bc397":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"32aca0fd5fdc2b194021624c63b0a8af934430b272c91d6589839512c64bc397","unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/published"]},
"group#6b3d560a31268fe562e2093afb53b9041fe731eb5e68116f469b34db9c793c9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6b3d560a31268fe562e2093afb53b9041fe731eb5e68116f469b34db9c793c9d","unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/sets"]},
"group#9bd79438d48c56a4ce56738c6df4ec50499cc91c2015bd3b2b05740f4689ac5d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9bd79438d48c56a4ce56738c6df4ec50499cc91c2015bd3b2b05740f4689ac5d","unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/tools"]},
"group#eaceac5962eee98c9033b809f1c70795c1bf429fe41ba2ee36ec679bc010373a":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eaceac5962eee98c9033b809f1c70795c1bf429fe41ba2ee36ec679bc010373a","unstructured":"yes","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/topic"]},
"group#7345ad1125b6bae13c43e99371937672ceb0dc6c9086dc94a056aadf5a783746":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7345ad1125b6bae13c43e99371937672ceb0dc6c9086dc94a056aadf5a783746","unstructured":"yes","targets":["method_input:publish_wake#/methods/publish_wake/args"]},
"group#53adf6a2c0cca0cebe2ebbdbb2bc66a7b8b6b85b0cec69d44deea256333fc3aa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53adf6a2c0cca0cebe2ebbdbb2bc66a7b8b6b85b0cec69d44deea256333fc3aa","unstructured":"no","targets":["method_input:publish_wake#/methods/publish_wake/args/additionalProperties"]},
"group#23785a61d9e2e7316d46e851ac7515db7487dd85db2ddbb25bf3ad23fdc7fe00":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"23785a61d9e2e7316d46e851ac7515db7487dd85db2ddbb25bf3ad23fdc7fe00","unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns"]},
"group#1f0a9139f7ddfa261b608521c2a504738cfaf6decb40d85c32dbce75cf6a9948":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1f0a9139f7ddfa261b608521c2a504738cfaf6decb40d85c32dbce75cf6a9948","unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/message_id"]},
"group#11fd8c7d165a8d086aa6e85903767e233af591b339b2dbb9942f37f70415a899":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"11fd8c7d165a8d086aa6e85903767e233af591b339b2dbb9942f37f70415a899","unstructured":"no","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/published"]},
"group#c7de2ce6aa950ab2a4951be508473da22c6f7393f25e6729052ba46ad0141aba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7de2ce6aa950ab2a4951be508473da22c6f7393f25e6729052ba46ad0141aba","unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/topic"]},
"group#08a725e8d332a0a89f674a0c25c7e186bc2c5ae2da44e61f237f4b0c6ca88f38":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"08a725e8d332a0a89f674a0c25c7e186bc2c5ae2da44e61f237f4b0c6ca88f38","unstructured":"yes","targets":["method_input:restart#/methods/restart/args"]},
"group#a6cd7a9ab273faf4b5cd53b08ea49010ef9dbbe6efb86f1c24958056782cfddf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a6cd7a9ab273faf4b5cd53b08ea49010ef9dbbe6efb86f1c24958056782cfddf","unstructured":"yes","targets":["method_result:restart#/methods/restart/returns"]},
"group#9e7e65a88a28c2db8fad1a8df4ad944039c1e41040a40fe05b51e252093c9ef4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e7e65a88a28c2db8fad1a8df4ad944039c1e41040a40fe05b51e252093c9ef4","unstructured":"yes","targets":["method_result:restart#/methods/restart/returns/properties/message"]},
"group#b49b91a5394440618749b022b38611676d6ececf6a9f1e54bacac710d0bf193d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b49b91a5394440618749b022b38611676d6ececf6a9f1e54bacac710d0bf193d","unstructured":"yes","targets":["method_result:restart#/methods/restart/returns/properties/node_name"]},
"group#c937572bfd320b6acbf37dc1470c0a8fc4b6a737bd104ac1933e7bfa5461df3f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c937572bfd320b6acbf37dc1470c0a8fc4b6a737bd104ac1933e7bfa5461df3f","unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/pid"]},
"group#a9b7b47adc2c9ea4bc80ad76f1959f216d8df314531fda3f8decb44becb5397f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9b7b47adc2c9ea4bc80ad76f1959f216d8df314531fda3f8decb44becb5397f","unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/previous_uptime"]},
"group#88ab12f13def9e4c01d990927565912792ac247b3805685272b28d6891a45a70":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"88ab12f13def9e4c01d990927565912792ac247b3805685272b28d6891a45a70","unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/restarted"]},
"group#37d8f20639cfd7fd6f1f29c5a3eefbe8fbc018257a032cc4df203595e58b27c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37d8f20639cfd7fd6f1f29c5a3eefbe8fbc018257a032cc4df203595e58b27c0","unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/uptime_seconds"]},
"group#7b7e4aaa254db5f2ebd59bae978778f3b39cdc7fa0c8a0eeee1fd74caba2e7e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b7e4aaa254db5f2ebd59bae978778f3b39cdc7fa0c8a0eeee1fd74caba2e7e1","unstructured":"yes","targets":["method_input:start#/methods/start/args"]},
"group#513f472ec294c04df991b8b08c8952661951d4036fbefaa86488397e55dc9bd9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"513f472ec294c04df991b8b08c8952661951d4036fbefaa86488397e55dc9bd9","unstructured":"yes","targets":["method_result:start#/methods/start/returns"]},
"group#35dc58cc3734631e944e8b34cb28e0829c4b711debff0ac3d7556c54211397eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35dc58cc3734631e944e8b34cb28e0829c4b711debff0ac3d7556c54211397eb","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/message"]},
"group#af032180025b0d57cf40136e330cdcaf8cc2ae819412501acb39c6e180837db0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"af032180025b0d57cf40136e330cdcaf8cc2ae819412501acb39c6e180837db0","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/node_name"]},
"group#fe5763e70d7f9a0134ab552ba152d267aae329a3ffe66e5ed44484c05c197524":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fe5763e70d7f9a0134ab552ba152d267aae329a3ffe66e5ed44484c05c197524","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/pid"]},
"group#d25d7d270337c35f2a04dac2b0271488cab9ef9dfb83db4a542a0a936a85a2b1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d25d7d270337c35f2a04dac2b0271488cab9ef9dfb83db4a542a0a936a85a2b1","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/started"]},
"group#6c36ef06b8d5a6f1789aa1b3a4107f18ce1d286d60b67a9de72751cc8a94687f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c36ef06b8d5a6f1789aa1b3a4107f18ce1d286d60b67a9de72751cc8a94687f","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/uptime_seconds"]},
"group#8993c3d568915f9adde196626faaf459bb647c5adb2b87704e4d4f5696504612":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8993c3d568915f9adde196626faaf459bb647c5adb2b87704e4d4f5696504612","unstructured":"yes","targets":["method_input:stop#/methods/stop/args"]},
"group#996881d6fae9c399da80c0ff9831d1c537028a9bf9d8eb4ff19929d810664474":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"996881d6fae9c399da80c0ff9831d1c537028a9bf9d8eb4ff19929d810664474","unstructured":"yes","targets":["method_result:stop#/methods/stop/returns"]},
"group#c470f8f149ca4c279ea3d0fca4fad3c42da718c7981394e30df06832aebfc425":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c470f8f149ca4c279ea3d0fca4fad3c42da718c7981394e30df06832aebfc425","unstructured":"yes","targets":["method_result:stop#/methods/stop/returns/properties/message"]},
"group#a27b8e58414b8e943854b631bb4158dc04bde9d71b8bfcd28826a3764176d763":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a27b8e58414b8e943854b631bb4158dc04bde9d71b8bfcd28826a3764176d763","unstructured":"no","targets":["method_result:stop#/methods/stop/returns/properties/stopped"]},
"group#9cd3c46d99b69dbc11d57c3a5b9985a4b7dc8cbfd6fea857c2c116b0a80f4b93":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9cd3c46d99b69dbc11d57c3a5b9985a4b7dc8cbfd6fea857c2c116b0a80f4b93","unstructured":"no","targets":["method_result:stop#/methods/stop/returns/properties/was_running"]},
"group#34f59f2802945ea671a3ffc2cdb2233ec32d9775bc9445dca0335908686cd01a":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1514","chunk_sha256":"ff1c6f384a81234fa753d65da6a9776f19ad4000efcc4fd7ba4e310aa97c2637","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"34f59f2802945ea671a3ffc2cdb2233ec32d9775bc9445dca0335908686cd01a","unstructured":"no","targets":["signal:broker_event#/signals/0/payload"]},
"group#051e3e951231084d021cab7f179de313b3ebea5d69e2a5f6c30a0c68c61f64b8":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_db79870fcd0bbb3af6509698_structured-v3_3","chunk_sha256":"ef2486bbe1da6811b5b4be79d49ac12baa848d6959a66ef34117fe6166e23742","source_sha256":"ad1a439d70503d5d12d804157aa38cbe39e219765a1e9567365ef10462297372","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-2.md","version_id":"ver_db79870fcd0bbb3af6509698"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"051e3e951231084d021cab7f179de313b3ebea5d69e2a5f6c30a0c68c61f64b8","unstructured":"no","targets":["signal:broker_event#/signals/0/payload/additionalProperties"]},
"group#5d0b5243b15cd16de03941f9bb4aa78d93ced90375df1caf3aa8b5929b30dbbb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d0b5243b15cd16de03941f9bb4aa78d93ced90375df1caf3aa8b5929b30dbbb","unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/client_ref"]},
"group#53f5e1d307bb87be526b243c716b440156ab7a41ee30b1bbd0780288a6f24f99":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"53f5e1d307bb87be526b243c716b440156ab7a41ee30b1bbd0780288a6f24f99","unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/detail_ref"]},
"group#a4cc8a83db98dc934f5f821cca10eebda95766a27bd3b7fcc54dd27e293fff54":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"a4cc8a83db98dc934f5f821cca10eebda95766a27bd3b7fcc54dd27e293fff54","unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/event_type"]},
"group#363c4422e52272ffc1260d5535614bd184060620333a8ad99def1f62cd1f06e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"363c4422e52272ffc1260d5535614bd184060620333a8ad99def1f62cd1f06e3","unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/topic_ref"]}
}"####,
    }
}
// End source-owned Jev field context.
