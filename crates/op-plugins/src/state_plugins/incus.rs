//! Incus state plugin - manages Incus containers and virtual machines.
//!
//! Uses the native Incus HTTP API over its privileged Unix socket.
//! Supports creating, starting, stopping, and deleting instances,
//! as well as profile and config management.

use anyhow::{Context, Result};
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::PluginSchema;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::{OwnedValue as Value, json, prelude::*};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use tokio::net::UnixStream;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::WebSocketConfig},
};

use super::incus_device::{Device, NamedDevice};
pub use op_cozo_store::IDENTITY_STORAGE_SYSCALL_DENY;

/// Top-level state representing all Incus instances on the system.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct IncusState {
    pub instances: Vec<IncusInstance>,
}

/// A single Incus instance, modeled on the official Incus API (`shared/api`
/// `Instance`/`InstancePut`).
///
/// Devices (including proxy sockets) are the typed [`NamedDevice`] union — Incus
/// has no first-class "socket" concept, a proxy is simply a `devices` entry with
/// `type: proxy`. The previous non-standard `sockets`/`IncusProxySocket` field is
/// gone; a container's relationship to the shared `container.sock` is resolved
/// by name at the projection/gemma layer, not embedded here.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct IncusInstance {
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f3ed66c4d95a815d634303424d4231ff7b95496a9ff42bb4cdfe54f7159c46a8","unstructured":"no"} */ /// Instance status: "Running", "Stopped", "Frozen"
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ce668269f6c5d950e5bf5f02195230969f9b9869f5efa1af99279217d8f086c","unstructured":"no"} */ /// Instance type: "container" or "virtual-machine"
    #[serde(rename = "type")]
    pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bc40967e049300fee523a4c16b9a55540eef78c1f58393c9389b03b287611e4a","unstructured":"no"} */ /// Numeric status code from the Incus API (read-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<i64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"981c2246e78ee7aff6ea496cc674028f4645e2caf1fb7bbcc5140ee2a22828d1","unstructured":"yes"} */ /// Source image reference, used only at creation time (`incus init <image>`).
    /// Not part of the official `InstancePut`; derived from config on read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"451ee0830b6a3bd6599a80d7d9b77d5ee204e41ea49cbe07468abef13b4895b1","unstructured":"yes"} */ /// Preferred storage pool used during initial creation (creation hint only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_pool: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_2252","chunk_sha256":"a3741fc951d67322de8dc2f2d99a3f839af9277f211238b9628a6b690f1ae36f","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"68e1bac3d51fbb65596a5fdfaf243db6b62b2712ed01e3b0491e9dcfda3c6f99","unstructured":"yes"} */ /// Applied profiles (e.g. ["default"])
    #[serde(default)]
    pub profiles: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[80,920],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"3fdbef9f982015d64ed7bc0b11602b8894d8ab5b368132801ed6ece52f9a3f2e","unstructured":"yes"} */ /// Human-readable description
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2ae716f2bb7ec4c83c93e16b790804942441ebc902391126a73bc398d10eb887","unstructured":"yes"} */ /// CPU architecture (e.g. "x86_64")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"827ade830f3359af311fa464404c88d93951737bc86bd5d70ebd1eaf628465ab","unstructured":"no"} */ /// Delete instance on shutdown
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"10ffbcfd26a8d0e1ae93dd874d9ad5b3aafc444aff1ec7fec79036edb67ee7b8","unstructured":"no"} */ /// Whether saved state exists on disk
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stateful: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e77ffb4eeed350f9e1b5e2e7207996497456dd2e68ec53284da0734e1b462ddc","unstructured":"unresolved"} */ /// Creation timestamp (ISO8601)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4ef783e59465cfde7b8979fe789387b4c959c289509bd4a02107ddefd07670e8","unstructured":"unresolved"} */ /// Last start timestamp (ISO8601)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c127681c8b09b98feb7659d3c8538bb975359f81bdcfd83e59a34e3c9e680d3","unstructured":"yes"} */ /// Cluster member location ("none" on single-node)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8774531f0d74c728d9a73ba1efe957a30e4466d229de0e3e1be5b3cd9b16d50","unstructured":"yes"} */ /// Incus project name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[170,840],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f065731e091dd15ea812d8df545d44573293b782d958aa87ab548e0f68ab3330","unstructured":"yes"} */ /// Instance configuration key-value pairs (`InstancePut.config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"76aef663aa75c43d1617b844661565c85cbce228585a0c292eef5ed61ca48142","unstructured":"yes"} */ /// Typed device definitions (`InstancePut.devices`). Proxy sockets, NICs,
    /// disks, GPUs, etc. are all variants of [`Device`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<NamedDevice>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[60,950],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ae96c543f5c62eb860f041e04d36dcd266721b6d67247e9e09b1e70c8320be17","unstructured":"yes"} */ /// Expanded (profile-merged) config, read-only (`Instance.expanded_config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expanded_config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9e851357a30bb15d1d1c286e036eeed0b9b4cd53521f4b28d7d29c9901cce38","unstructured":"yes"} */ /// Expanded (profile-merged) devices, read-only (`Instance.expanded_devices`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expanded_devices: Vec<NamedDevice>,
}

/// Intermediate struct for deserializing raw `incus list --format=json` output.
#[derive(Debug, Deserialize)]
struct RawIncusInstance {
    name: String,
    status: String,
    #[serde(rename = "type")]
    instance_type: String,
    status_code: i64,
    profiles: Vec<String>,
    config: HashMap<String, String>,
    devices: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    expanded_config: HashMap<String, String>,
    #[serde(default)]
    expanded_devices: BTreeMap<String, BTreeMap<String, String>>,
    description: String,
    architecture: String,
    ephemeral: bool,
    stateful: bool,
    created_at: String,
    last_used_at: String,
    location: String,
    #[serde(default)]
    project: String,
}

/// Convert an Incus device map (`name -> {type, …}` all-string) into the typed
/// [`NamedDevice`] list, sorted by name for determinism. Reject unknown types
/// and keys rather than publishing an incomplete provider observation.
fn named_devices_from_map(
    map: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<Vec<NamedDevice>> {
    let mut out: Vec<NamedDevice> = map
        .iter()
        .map(|(name, cfg)| {
            let device = Device::from_incus_map(cfg)
                .with_context(|| format!("unsupported Incus device '{name}'"))?;
            anyhow::ensure!(
                device.to_incus_map() == *cfg,
                "Incus device '{name}' contains fields the sealed typed contract cannot preserve"
            );
            Ok(NamedDevice {
                name: name.clone(),
                device,
            })
        })
        .collect::<Result<_>>()?;
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub struct IncusPlugin;

/// Power states accepted by the identity-session lifecycle.
///
/// This deliberately exposes only the two transitions needed by parked
/// identity containers.  Provisioning remains an `incus init` (stopped), and
/// authenticated session activation/deactivation owns the start/stop calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentitySessionPowerState {
    Running,
    Stopped,
}

impl IncusPlugin {
    pub fn new() -> Self {
        Self
    }

    #[cfg(test)]
    async fn incus_request_on_socket(
        socket: &std::path::Path,
        deadline: Duration,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<Vec<u8>> {
        Ok(
            Self::incus_response_on_socket(socket, deadline, method, path, body, None)
                .await?
                .body,
        )
    }

    async fn incus_response_on_socket(
        socket: &std::path::Path,
        deadline: Duration,
        method: &str,
        path: &str,
        body: Option<&str>,
        etag: Option<&str>,
    ) -> Result<IncusHttpResponse> {
        const RESPONSE_LIMIT: usize = 16 * 1024 * 1024;
        if !(path == "/1.0"
            || path.starts_with("/1.0/")
            || path.starts_with("/1.0?")
            || matches!(
                path,
                "/internal/recover/validate" | "/internal/recover/import"
            ))
            || path.chars().any(|c| c.is_whitespace() || c.is_control())
            || path.contains(['#', '\\'])
            || path.split('?').next().is_some_and(|p| {
                p.split('/')
                    .any(|s| s == "." || s == ".." || s.contains('%'))
            })
        {
            anyhow::bail!("invalid local Incus API path");
        }
        let client = reqwest_unix::Client::builder()
            .unix_socket(socket.to_path_buf())
            .no_proxy()
            .redirect(reqwest_unix::redirect::Policy::none())
            .retry(reqwest_unix::retry::never())
            .connect_timeout(Duration::from_secs(3))
            .timeout(deadline)
            .build()
            .context("failed to build Incus UDS client")?;
        let mut request = client
            .request(method.parse()?, format!("http://localhost{path}"))
            .header("Accept", "application/json");
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(body.to_owned());
        }
        if let Some(etag) = etag {
            request = request.header("If-Match", etag);
        }
        let mut response = request.send().await.context("Incus UDS request failed")?;
        let status = response.status();
        let etag = response
            .headers()
            .get("ETag")
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()
            .context("invalid Incus ETag header")?;
        if response
            .content_length()
            .is_some_and(|length| length > RESPONSE_LIMIT as u64)
        {
            anyhow::bail!("Incus response exceeded size limit");
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .context("incomplete Incus response")?
        {
            if chunk.len() > RESPONSE_LIMIT.saturating_sub(bytes.len()) {
                anyhow::bail!("Incus response exceeded size limit");
            }
            bytes.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            let error = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|value| {
                    value
                        .get("error")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            return Err(IncusHttpStatusError {
                status: status.as_u16(),
                detail: error,
            }
            .into());
        }
        Ok(IncusHttpResponse { body: bytes, etag })
    }

    /// Call Incus REST API and extract metadata from the (sync or async)
    /// response. Incus answers most mutating calls (instance create/delete,
    /// etc.) with `"type": "async"` — a background operation, not the final
    /// result — whose completion must be awaited via `/1.0/operations/<id>/wait` before
    /// its outcome is known. Treating that initial "Operation created"
    /// response as the final answer (as this used to) misreads a real
    /// success as a blank error, since its own `error` field is `""`.
    async fn incus_api_call(method: &str, path: &str, body: Option<&str>) -> Result<Vec<u8>> {
        let value = IncusApi::local().call(method, path, body, None).await?;
        Ok(serde_json::to_vec(&value)?)
    }

    fn identity_session_power_request(
        session_id: &str,
        state: IdentitySessionPowerState,
    ) -> Result<(String, &'static str)> {
        let parsed = uuid::Uuid::parse_str(session_id)
            .with_context(|| format!("invalid identity session id '{session_id}'"))?;
        if parsed.to_string() != session_id {
            anyhow::bail!("identity session id must be a canonical lowercase UUID");
        }
        let body = match state {
            IdentitySessionPowerState::Running => r#"{"action":"start"}"#,
            IdentitySessionPowerState::Stopped => r#"{"action":"stop"}"#,
        };
        Ok((format!("/1.0/instances/{session_id}/state"), body))
    }

    fn bound_identity_session_power_request(
        session_id: &str,
        instance_name: &str,
        state: IdentitySessionPowerState,
    ) -> Result<(String, &'static str)> {
        let (_, body) = Self::identity_session_power_request(session_id, state)?;
        // The durable bridge owner proves UUID/key/session ownership. This
        // transport only validates a single safe native path component;
        // human display names are not a separate authority class.
        validate_segment(instance_name, "bound identity instance name")?;
        Ok((format!("/1.0/instances/{instance_name}/state"), body))
    }

    /// The bridge supplies an already validated durable identity binding.
    /// The bridge validates the durable UUID/key/session binding before this
    /// transport call; spelling is not ownership. Never resolves identities
    /// or allocates native names.
    pub async fn set_bound_identity_session_power_state(
        session_id: &str,
        instance_name: &str,
        state: IdentitySessionPowerState,
    ) -> Result<()> {
        let (path, body) =
            Self::bound_identity_session_power_request(session_id, instance_name, state)?;
        Self::incus_api_call("PUT", &path, Some(body))
            .await
            .with_context(|| {
                format!("failed to change bound identity container '{instance_name}' power state")
            })?;
        Ok(())
    }

    /// Change the power state of an identity-session container through the
    /// native Incus REST API. Identity container names are canonical UUIDs,
    /// so validating that invariant also prevents request-path injection.
    pub async fn set_identity_session_power_state(
        session_id: &str,
        state: IdentitySessionPowerState,
    ) -> Result<()> {
        let (path, body) = Self::identity_session_power_request(session_id, state)?;
        Self::incus_api_call("PUT", &path, Some(body))
            .await
            .with_context(|| {
                format!("failed to change identity container '{session_id}' power state")
            })?;
        Ok(())
    }

    /// Fetch current instance configuration via REST API
    async fn incus_get_instance(name: &str) -> Result<simd_json::OwnedValue> {
        let body =
            Self::incus_api_call("GET", &format!("/1.0/instances/{}?recursion=1", name), None)
                .await?;
        let mut raw = body;
        simd_json::from_slice(&mut raw).context("Failed to parse Incus instance")
    }

    /// Provision the project plugin's restricted container in one Incus
    /// operation. Image/pool/path are trusted deployment policy, not chat input.
    pub fn project_creation_body(
        project_id: &str,
        owner_session_id: &str,
        fingerprint: &str,
        pool: &str,
        persist_path: &str,
    ) -> Result<serde_json::Value> {
        anyhow::ensure!(
            uuid::Uuid::parse_str(project_id)?.to_string() == project_id
                && fingerprint.len() == 64
                && fingerprint.bytes().all(|c| c.is_ascii_hexdigit())
                && !pool.is_empty()
                && std::path::Path::new(persist_path).is_absolute(),
            "invalid project provisioning policy"
        );
        Ok(serde_json::json!({
            "type":"container", "ephemeral":false,
            "source":{"type":"image","fingerprint":fingerprint}, "profiles":[],
            "config":{"boot.autostart":"false","security.privileged":"false","security.nesting":"false",
                "user.opdbus.role":"project","user.opdbus.project_id":project_id,"user.opdbus.owner_session_id":owner_session_id},
            "devices":{"root":{"type":"disk","path":"/","pool":pool},
                "project":{"type":"disk","path":"/project","source":persist_path,"shift":"true","readonly":"true"}}
        }))
    }

    /// Existence and ownership are checked before project data access, including
    /// parked containers. A stale catalog row is not a substitute for a container.
    pub async fn verify_project_container(
        project_id: &str,
        instance_name: &str,
        owner: &str,
        persist_path: &str,
    ) -> Result<()> {
        if uuid::Uuid::parse_str(project_id)?.to_string() != project_id {
            anyhow::bail!("invalid project container id");
        }
        instance_path(instance_name)?;
        let value = serde_json::to_value(Self::incus_get_instance(instance_name).await?)?;
        if value["type"] != "container"
            || value["config"]["user.opdbus.project_id"] != project_id
            || value["config"]["user.opdbus.owner_session_id"] != owner
            || value["config"]["user.opdbus.role"] != "project"
            || value["devices"]["project"]["source"] != persist_path
            || value["devices"]["project"]["path"] != "/project"
            || value["devices"]["project"]["readonly"] != "true"
            || value["config"]["security.privileged"] != "false"
            || value["config"]["security.nesting"] != "false"
        {
            anyhow::bail!("project container binding does not match its catalog");
        }
        Ok(())
    }

    /// Update instance configuration via REST API (removes read-only fields first)
    async fn incus_update_instance(name: &str, mut config: simd_json::OwnedValue) -> Result<()> {
        if let Some(obj) = config.as_object_mut() {
            obj.retain(|k, _| !k.starts_with("volatile.") && !k.starts_with("image."));
        }
        let body = simd_json::to_string(&config)?;
        Self::incus_api_call("PUT", &format!("/1.0/instances/{}", name), Some(&body)).await?;
        Ok(())
    }

    /// Run an incus operation via REST API (AGENTS.md §4: no subprocess bypasses)
    async fn run_incus_command(args: &[&str]) -> Result<Vec<u8>> {
        match args {
            ["list", "--format=json"] => {
                Self::incus_api_call("GET", "/1.0/instances?recursion=1", None).await
            }
            ["init", ..] => anyhow::bail!(
                "native creation requires the durable MutationEngine allocation owner"
            ),
            ["delete", name, "--force"] => {
                Ok(serde_json::to_vec(&IncusApi::local().delete(name).await?)?)
            }
            ["start", name] => {
                let body = r#"{"action":"start"}"#;
                Self::incus_api_call("PUT", &format!("/1.0/instances/{}/state", name), Some(body))
                    .await
            }
            ["stop", name] => {
                let body = r#"{"action":"stop"}"#;
                Self::incus_api_call("PUT", &format!("/1.0/instances/{}/state", name), Some(body))
                    .await
            }
            ["stop", name, "--force"] => {
                let body = r#"{"action":"stop","force":true}"#;
                Self::incus_api_call("PUT", &format!("/1.0/instances/{}/state", name), Some(body))
                    .await
            }
            ["pause", name] => {
                let body = r#"{"action":"freeze"}"#;
                Self::incus_api_call("PUT", &format!("/1.0/instances/{}/state", name), Some(body))
                    .await
            }
            ["restart", name] => {
                let body = r#"{"action":"restart"}"#;
                Self::incus_api_call("PUT", &format!("/1.0/instances/{}/state", name), Some(body))
                    .await
            }
            ["restart", name, "--force"] => {
                let body = r#"{"action":"restart","force":true}"#;
                Self::incus_api_call("PUT", &format!("/1.0/instances/{}/state", name), Some(body))
                    .await
            }
            ["unpause", name] => {
                let body = r#"{"action":"unfreeze"}"#;
                Self::incus_api_call("PUT", &format!("/1.0/instances/{}/state", name), Some(body))
                    .await
            }
            ["snapshot", name, snapshot] => {
                let body = simd_json::json!({"name": snapshot});
                Self::incus_api_call(
                    "POST",
                    &format!("/1.0/instances/{}/snapshots", name),
                    Some(&body.to_string()),
                )
                .await
            }
            ["exec", name, command @ ..] if !command.is_empty() => {
                let body = simd_json::json!({
                    "command": command,
                    "wait-for-websocket": false,
                    "interactive": false
                });
                Self::incus_api_call(
                    "POST",
                    &format!("/1.0/instances/{}/exec", name),
                    Some(&body.to_string()),
                )
                .await
            }
            ["profile", "remove", name, profile] => {
                let mut data = Self::incus_get_instance(name).await?;
                if let Some(profiles_arr) = data.get_mut("profiles").and_then(|p| p.as_array_mut())
                {
                    profiles_arr.retain(|p| p.as_str() != Some(profile));
                }
                Self::incus_update_instance(name, data).await?;
                Ok(Vec::new())
            }
            ["profile", "add", name, profile] => {
                let mut data = Self::incus_get_instance(name).await?;
                if data.get("profiles").is_none() {
                    if let Some(obj) = data.as_object_mut() {
                        obj.insert("profiles".to_string(), simd_json::json!([]));
                    }
                }
                let profiles = data
                    .get_mut("profiles")
                    .and_then(|p| p.as_array_mut())
                    .ok_or_else(|| anyhow::anyhow!("profiles field is not an array"))?;
                if !profiles.iter().any(|p| p.as_str() == Some(profile)) {
                    profiles.push(simd_json::json!(profile));
                }
                Self::incus_update_instance(name, data).await?;
                Ok(Vec::new())
            }
            ["config", "unset", name, key] => {
                let mut data = Self::incus_get_instance(name).await?;
                if let Some(config) = data.get_mut("config").and_then(|c| c.as_object_mut()) {
                    config.remove(*key);
                }
                Self::incus_update_instance(name, data).await?;
                Ok(Vec::new())
            }
            ["config", "set", name, kv] => {
                let mut data = Self::incus_get_instance(name).await?;
                if let Some((key, value)) = kv.split_once('=') {
                    if let Some(config) = data.get_mut("config").and_then(|c| c.as_object_mut()) {
                        config.insert(key.to_string(), simd_json::json!(value));
                    } else if let Some(obj) = data.as_object_mut() {
                        let mut config = HashMap::new();
                        config.insert(key.to_string(), simd_json::json!(value));
                        obj.insert("config".to_string(), simd_json::json!(config));
                    }
                }
                Self::incus_update_instance(name, data).await?;
                Ok(Vec::new())
            }
            ["config", "device", "remove", name, device] => {
                let mut data = Self::incus_get_instance(name).await?;
                if let Some(devices) = data.get_mut("devices").and_then(|d| d.as_object_mut()) {
                    devices.remove(*device);
                }
                Self::incus_update_instance(name, data).await?;
                Ok(Vec::new())
            }
            ["config", "device", "add", name, device, dev_type, rest @ ..] => {
                let mut data = Self::incus_get_instance(name).await?;
                let mut dev_config = HashMap::new();
                dev_config.insert("type".to_string(), simd_json::json!(dev_type));
                for arg in rest.iter() {
                    if let Some((k, v)) = arg.split_once('=') {
                        dev_config.insert(k.to_string(), simd_json::json!(v));
                    }
                }
                if let Some(devices) = data.get_mut("devices").and_then(|d| d.as_object_mut()) {
                    devices.insert(device.to_string(), simd_json::json!(dev_config));
                } else if let Some(obj) = data.as_object_mut() {
                    let mut devices = HashMap::new();
                    devices.insert(device.to_string(), simd_json::json!(dev_config));
                    obj.insert("devices".to_string(), simd_json::json!(devices));
                }
                Self::incus_update_instance(name, data).await?;
                Ok(Vec::new())
            }
            _ => Err(anyhow::anyhow!("Unmapped incus CLI args: {:?}", args)),
        }
    }

    /// Parse raw JSON output from `incus list --format=json` into IncusInstance structs.
    fn parse_instance_list(mut raw_json: Vec<u8>) -> Result<Vec<IncusInstance>> {
        let raw_instances: Vec<RawIncusInstance> =
            simd_json::from_slice(&mut raw_json).context("Failed to parse incus list JSON")?;

        Self::convert_instance_list(raw_instances)
    }

    /// Normalize one official native Instance document through the same
    /// conversion used by complete Incus observations. Native device maps
    /// become the sealed contract's typed NamedDevice lists without loss.
    pub fn instance_from_native_metadata(metadata: serde_json::Value) -> Result<IncusInstance> {
        let mut raw: RawIncusInstance =
            serde_json::from_value(metadata).context("invalid native Incus instance metadata")?;
        // A GET through the fixed default-project instance path can omit this
        // field on older native responses. It cannot select another project.
        if raw.project.is_empty() {
            raw.project = "default".into();
        }
        Self::convert_instance_list(vec![raw])?
            .pop()
            .context("native Incus instance conversion returned no instance")
    }

    fn convert_instance_list(raw_instances: Vec<RawIncusInstance>) -> Result<Vec<IncusInstance>> {
        let mut instances = raw_instances
            .into_iter()
            .map(|raw| -> Result<IncusInstance> {
                anyhow::ensure!(
                    raw.project == "default",
                    "default-project Incus snapshot contained project '{}'",
                    raw.project
                );
                anyhow::ensure!(
                    !raw.name.is_empty()
                        && !raw.status.is_empty()
                        && raw.status_code > 0
                        && matches!(raw.instance_type.as_str(), "container" | "virtual-machine"),
                    "Incus snapshot contains an invalid required instance identity"
                );

                let storage_pool = raw
                    .devices
                    .get("root")
                    .and_then(|root| root.get("pool"))
                    .cloned();
                // Extract image description from config keys
                let image = raw
                    .config
                    .get("image.description")
                    .or_else(|| raw.config.get("volatile.base_image"))
                    .cloned();

                // Preserve required provider fields even when their values are
                // empty. This root snapshot is the authoritative observation,
                // so absence and an explicitly empty value are not conflated.
                let config = Some(raw.config);
                let expanded_config = Some(raw.expanded_config);

                let devices = named_devices_from_map(&raw.devices)?;
                let expanded_devices = named_devices_from_map(&raw.expanded_devices)?;

                Ok(IncusInstance {
                    name: raw.name,
                    status: raw.status,
                    instance_type: raw.instance_type,
                    status_code: Some(raw.status_code),
                    image,
                    storage_pool,
                    profiles: raw.profiles,
                    description: Some(raw.description),
                    architecture: Some(raw.architecture),
                    ephemeral: Some(raw.ephemeral),
                    stateful: Some(raw.stateful),
                    created_at: Some(raw.created_at),
                    last_used_at: Some(raw.last_used_at),
                    location: Some(raw.location),
                    project: Some(raw.project),
                    config,
                    devices,
                    expanded_config,
                    expanded_devices,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        instances.sort_by(|left, right| left.name.cmp(&right.name));
        for pair in instances.windows(2) {
            anyhow::ensure!(
                pair[0].name != pair[1].name,
                "duplicate instance '{}' in default-project Incus snapshot",
                pair[0].name
            );
        }
        Ok(instances)
    }

    /// Apply a single Create action for an instance.
    pub async fn apply_create(_instance: &IncusInstance) -> Result<Vec<String>> {
        anyhow::bail!(
            "declarative creation is unsupported; use admitted create_instance for durable ID-N allocation"
        )
    }

    async fn apply_modify(current: &IncusInstance, desired: &IncusInstance) -> Result<Vec<String>> {
        let mut changes = Vec::new();
        changes.extend(Self::sync_profiles(&desired.name, Some(current), desired).await?);
        changes.extend(Self::sync_config(&desired.name, Some(current), desired).await?);
        changes.extend(Self::sync_devices(&desired.name, Some(current), desired).await?);
        changes.extend(Self::sync_status(&desired.name, Some(current), desired).await?);
        Ok(changes)
    }

    /// Apply a single Delete action.
    async fn apply_delete(name: &str) -> Result<Vec<String>> {
        log::info!("Force-deleting instance '{}'", name);
        Self::run_incus_command(&["delete", name, "--force"])
            .await
            .with_context(|| format!("Failed to delete instance '{}'", name))?;
        Ok(vec![format!("Deleted instance '{}'", name)])
    }

    fn is_read_only_config_key(key: &str) -> bool {
        key.starts_with("volatile.") || key.starts_with("image.")
    }

    fn normalize_profiles(profiles: &[String]) -> Vec<String> {
        let mut normalized = profiles.to_vec();
        normalized.sort();
        normalized.dedup();
        normalized
    }

    fn normalized_config(instance: &IncusInstance) -> HashMap<String, String> {
        instance
            .config
            .clone()
            .unwrap_or_default()
            .into_iter()
            .filter(|(key, _)| !Self::is_read_only_config_key(key))
            .collect()
    }

    /// Managed devices keyed by name, each as an Incus string map, excluding the
    /// `root` disk (managed implicitly via `storage_pool` at creation).
    fn managed_devices(instance: &IncusInstance) -> HashMap<String, BTreeMap<String, String>> {
        instance
            .devices
            .iter()
            .filter(|nd| nd.name != "root")
            .map(|nd| (nd.name.clone(), nd.device.to_incus_map()))
            .collect()
    }

    fn instances_equivalent(current: &IncusInstance, desired: &IncusInstance) -> bool {
        current.status == desired.status
            && current.instance_type == desired.instance_type
            && current.storage_pool == desired.storage_pool
            && Self::normalize_profiles(&current.profiles)
                == Self::normalize_profiles(&desired.profiles)
            && Self::normalized_config(current) == Self::normalized_config(desired)
            && Self::managed_devices(current) == Self::managed_devices(desired)
    }

    async fn sync_profiles(
        name: &str,
        current: Option<&IncusInstance>,
        desired: &IncusInstance,
    ) -> Result<Vec<String>> {
        let current_profiles = current
            .map(|instance| Self::normalize_profiles(&instance.profiles))
            .unwrap_or_default();
        let desired_profiles = Self::normalize_profiles(&desired.profiles);
        let mut changes = Vec::new();

        for profile in &current_profiles {
            if desired_profiles.contains(profile) {
                continue;
            }
            Self::run_incus_command(&["profile", "remove", name, profile])
                .await
                .with_context(|| {
                    format!("Failed to remove profile '{}' from '{}'", profile, name)
                })?;
            changes.push(format!("Removed profile '{}' from '{}'", profile, name));
        }

        for profile in &desired_profiles {
            if current_profiles.contains(profile) {
                continue;
            }
            Self::run_incus_command(&["profile", "add", name, profile])
                .await
                .with_context(|| format!("Failed to add profile '{}' to '{}'", profile, name))?;
            changes.push(format!("Added profile '{}' to '{}'", profile, name));
        }

        Ok(changes)
    }

    async fn sync_config(
        name: &str,
        current: Option<&IncusInstance>,
        desired: &IncusInstance,
    ) -> Result<Vec<String>> {
        let current_config = current.map(Self::normalized_config).unwrap_or_default();
        let desired_config = Self::normalized_config(desired);
        let mut changes = Vec::new();

        for key in current_config.keys() {
            if !desired_config.contains_key(key) {
                Self::run_incus_command(&["config", "unset", name, key])
                    .await
                    .with_context(|| format!("Failed to unset config '{}' on '{}'", key, name))?;
                changes.push(format!("Unset config '{}' on '{}'", key, name));
            }
        }

        for (key, value) in desired_config {
            if current_config.get(&key) == Some(&value) {
                continue;
            }
            let kv = format!("{}={}", key, value);
            Self::run_incus_command(&["config", "set", name, &kv])
                .await
                .with_context(|| format!("Failed to set config '{}' on '{}'", kv, name))?;
            changes.push(format!("Set config '{}' on '{}'", kv, name));
        }

        Ok(changes)
    }

    async fn sync_devices(
        name: &str,
        current: Option<&IncusInstance>,
        desired: &IncusInstance,
    ) -> Result<Vec<String>> {
        let current_devices = current.map(Self::managed_devices).unwrap_or_default();
        let desired_devices = Self::managed_devices(desired);
        let mut changes = Vec::new();

        for device_name in current_devices.keys() {
            if desired_devices.contains_key(device_name) {
                continue;
            }
            Self::run_incus_command(&["config", "device", "remove", name, device_name])
                .await
                .with_context(|| {
                    format!(
                        "Failed to remove stale device '{}' from '{}'",
                        device_name, name
                    )
                })?;
            changes.push(format!(
                "Removed stale device '{}' from '{}'",
                device_name, name
            ));
        }

        for (device_name, desired_device) in desired_devices {
            if current_devices.get(&device_name) == Some(&desired_device) {
                continue;
            }

            if current_devices.contains_key(&device_name) {
                Self::run_incus_command(&["config", "device", "remove", name, &device_name])
                    .await
                    .with_context(|| {
                        format!("Failed to remove device '{}' from '{}'", device_name, name)
                    })?;
                changes.push(format!("Removed device '{}' from '{}'", device_name, name));
            }

            let device_type = desired_device
                .get("type")
                .cloned()
                .context("Incus device definition is missing required 'type'")?;
            let mut add_args = vec![
                "config".to_string(),
                "device".to_string(),
                "add".to_string(),
                name.to_string(),
                device_name.clone(),
                device_type,
            ];
            for (key, value) in desired_device {
                if key == "type" {
                    continue;
                }
                add_args.push(format!("{}={}", key, value));
            }
            let add_args_ref: Vec<&str> = add_args.iter().map(String::as_str).collect();
            Self::run_incus_command(&add_args_ref)
                .await
                .with_context(|| format!("Failed to add device '{}' to '{}'", device_name, name))?;
            changes.push(format!("Configured device '{}' on '{}'", device_name, name));
        }

        Ok(changes)
    }

    async fn sync_status(
        name: &str,
        current: Option<&IncusInstance>,
        desired: &IncusInstance,
    ) -> Result<Vec<String>> {
        let mut changes = Vec::new();
        // `incus init` creates a stopped instance. Avoid issuing a redundant
        // stop operation for provisioned/parked containers; they must remain
        // stopped until an authenticated session activates them.
        if current.is_none() && desired.status == "Stopped" {
            return Ok(changes);
        }
        if current.map(|instance| instance.status.as_str()) == Some(desired.status.as_str()) {
            return Ok(changes);
        }
        match desired.status.as_str() {
            "Running" => {
                Self::run_incus_command(&["start", name])
                    .await
                    .with_context(|| format!("Failed to start instance '{}'", name))?;
                changes.push(format!("Started instance '{}'", name));
            }
            "Stopped" => {
                Self::run_incus_command(&["stop", name])
                    .await
                    .with_context(|| format!("Failed to stop instance '{}'", name))?;
                changes.push(format!("Stopped instance '{}'", name));
            }
            "Frozen" => {
                Self::run_incus_command(&["pause", name])
                    .await
                    .with_context(|| format!("Failed to freeze instance '{}'", name))?;
                changes.push(format!("Frozen instance '{}'", name));
            }
            other => anyhow::bail!(
                "Unsupported desired status '{}' for instance '{}'",
                other,
                name
            ),
        }
        Ok(changes)
    }
}

impl Default for IncusPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for IncusPlugin {
    fn name(&self) -> &str {
        "incus"
    }

    fn version(&self) -> &str {
        "3.1.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(incus_schema().subsidiary(|_| false))
    }

    fn is_available(&self) -> bool {
        std::path::Path::new("/usr/bin/incus").exists()
    }

    fn unavailable_reason(&self) -> String {
        "Incus not installed (/usr/bin/incus not found)".to_string()
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        let current_state: IncusState = simd_json::serde::from_owned_value(current.clone())
            .context("Failed to deserialize current IncusState")?;
        let desired_state: IncusState = simd_json::serde::from_owned_value(desired.clone())
            .context("Failed to deserialize desired IncusState")?;

        // Index current instances by name for O(1) lookups
        let current_by_name: HashMap<&str, &IncusInstance> = current_state
            .instances
            .iter()
            .map(|i| (i.name.as_str(), i))
            .collect();

        let desired_by_name: HashMap<&str, &IncusInstance> = desired_state
            .instances
            .iter()
            .map(|i| (i.name.as_str(), i))
            .collect();

        let mut actions = Vec::new();

        // Check desired instances against current state
        for desired_inst in &desired_state.instances {
            match current_by_name.get(desired_inst.name.as_str()) {
                None => {
                    // Instance does not exist yet -- needs creation
                    let config = simd_json::serde::to_owned_value(desired_inst.clone())
                        .context("Failed to serialize desired instance for Create action")?;
                    actions.push(StateAction::Create {
                        resource: desired_inst.name.clone(),
                        config,
                    });
                }
                Some(current_inst) => {
                    if !Self::instances_equivalent(current_inst, desired_inst) {
                        let changes = simd_json::serde::to_owned_value(desired_inst.clone())
                            .context("Failed to serialize desired instance for Modify action")?;
                        actions.push(StateAction::Modify {
                            resource: desired_inst.name.clone(),
                            changes,
                        });
                    }
                }
            }
        }

        // Instances in current but not in desired should be deleted
        for current_inst in &current_state.instances {
            if !desired_by_name.contains_key(current_inst.name.as_str()) {
                actions.push(StateAction::Delete {
                    resource: current_inst.name.clone(),
                });
            }
        }

        let current_hash = format!("{:x}", md5::compute(simd_json::to_string(current)?));
        let desired_hash = format!("{:x}", md5::compute(simd_json::to_string(desired)?));

        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash,
                desired_hash,
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let mut changes_applied = Vec::new();
        let mut errors = Vec::new();
        let current_state: Option<IncusState> = None;
        let current_by_name: HashMap<String, IncusInstance> = current_state
            .map(|state| {
                state
                    .instances
                    .into_iter()
                    .map(|instance| (instance.name.clone(), instance))
                    .collect()
            })
            .unwrap_or_default();

        for action in &diff.actions {
            match action {
                StateAction::Create { resource, config } => {
                    let instance: IncusInstance =
                        simd_json::serde::from_owned_value(config.clone())
                            .context("Failed to deserialize instance config for creation")?;

                    match Self::apply_create(&instance).await {
                        Ok(changes) => changes_applied.extend(changes),
                        Err(e) => {
                            let msg = format!("Failed to create instance '{}': {}", resource, e);
                            log::error!("{}", msg);
                            errors.push(msg);
                        }
                    }
                }
                StateAction::Modify { resource, changes } => {
                    let desired: IncusInstance =
                        simd_json::serde::from_owned_value(changes.clone())
                            .context("Failed to deserialize instance config for modification")?;

                    match current_by_name.get(resource) {
                        Some(current) => match Self::apply_modify(current, &desired).await {
                            Ok(applied) => changes_applied.extend(applied),
                            Err(e) => {
                                let msg =
                                    format!("Failed to modify instance '{}': {}", resource, e);
                                log::error!("{}", msg);
                                errors.push(msg);
                            }
                        },
                        None => {
                            let msg = format!(
                                "Failed to modify instance '{}': current instance not found",
                                resource
                            );
                            log::error!("{}", msg);
                            errors.push(msg);
                        }
                    }
                }
                StateAction::Delete { resource } => match Self::apply_delete(resource).await {
                    Ok(applied) => changes_applied.extend(applied),
                    Err(e) => {
                        let msg = format!("Failed to delete instance '{}': {}", resource, e);
                        log::error!("{}", msg);
                        errors.push(msg);
                    }
                },
                StateAction::NoOp { .. } => {}
            }
        }

        Ok(ApplyResult {
            success: errors.is_empty(),
            changes_applied,
            errors,
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        log::info!("Creating Incus state checkpoint");
        let state = simd_json::json!(null);
        let id = format!("incus-{}", chrono::Utc::now().timestamp());

        Ok(Checkpoint {
            id,
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: state,
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, checkpoint: &Checkpoint) -> Result<()> {
        log::info!("Rolling back Incus state to checkpoint '{}'", checkpoint.id);

        let current = simd_json::json!(null);
        let diff = self
            .calculate_diff(&current, &checkpoint.state_snapshot)
            .await?;

        if diff.actions.is_empty() {
            log::info!("No rollback actions needed -- state already matches checkpoint");
            return Ok(());
        }

        let result = self.apply_state(&diff).await?;
        if result.success {
            log::info!(
                "Rollback to checkpoint '{}' completed successfully ({} change(s))",
                checkpoint.id,
                result.changes_applied.len()
            );
        } else {
            log::error!(
                "Rollback to checkpoint '{}' completed with errors: {:?}",
                checkpoint.id,
                result.errors
            );
            anyhow::bail!(
                "Rollback had {} error(s): {}",
                result.errors.len(),
                result.errors.join("; ")
            );
        }

        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: true,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::incus_device::{DiskDevice, NicDevice, StrBool, StrInt};

    fn nic(parent: &str) -> NamedDevice {
        NamedDevice {
            name: "privacy0".to_string(),
            device: Device::Nic(NicDevice {
                nictype: Some("bridged".to_string()),
                parent: Some(parent.to_string()),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn serialized_device_strings_conform_to_derived_state_schema() {
        let devices = vec![
            NamedDevice {
                name: "root".into(),
                device: Device::Disk(DiskDevice {
                    path: Some("/".into()),
                    pool: Some("seedpool".into()),
                    shift: Some(StrBool(true)),
                    boot_priority: Some(StrInt(1)),
                    ..Default::default()
                }),
            },
            NamedDevice {
                name: "eth0".into(),
                device: Device::Nic(NicDevice {
                    nictype: Some("bridged".into()),
                    parent: Some("ovsbr0".into()),
                    connected: Some(StrBool(true)),
                    mtu: Some(StrInt(1500)),
                    ..Default::default()
                }),
            },
        ];
        let state = IncusState {
            instances: vec![IncusInstance {
                name: "fixture".into(),
                status: "Stopped".into(),
                instance_type: "container".into(),
                devices: devices.clone(),
                expanded_devices: devices,
                ..Default::default()
            }],
        };
        let value = simd_json::serde::to_owned_value(&state).unwrap();
        assert_eq!(
            value["instances"][0]["devices"][0]["device"]["shift"],
            "true"
        );
        assert_eq!(
            value["instances"][0]["devices"][0]["device"]["boot.priority"],
            "1"
        );
        assert_eq!(
            value["instances"][0]["devices"][1]["device"]["connected"],
            "true"
        );
        assert_eq!(value["instances"][0]["devices"][1]["device"]["mtu"], "1500");
        let validation = IncusPlugin::new().schema().unwrap().validate(&value);
        assert!(validation.valid, "{:?}", validation.errors);
    }

    #[test]
    fn bound_identity_power_requests_target_only_the_pinned_native_name() {
        let sid = "b0c777e3-0955-cd8b-3d01-ca12998cae28";
        let (path, body) = IncusPlugin::bound_identity_session_power_request(
            sid,
            "Malkovich",
            IdentitySessionPowerState::Running,
        )
        .unwrap();
        assert_eq!(path, "/1.0/instances/Malkovich/state");
        assert_eq!(body, r#"{"action":"start"}"#);
        let (_, body) = IncusPlugin::bound_identity_session_power_request(
            sid,
            "Malkovich",
            IdentitySessionPowerState::Stopped,
        )
        .unwrap();
        assert_eq!(body, r#"{"action":"stop"}"#);
        let (path, _) = IncusPlugin::bound_identity_session_power_request(
            "fb86888e-d6ab-d4f7-6278-9fe116c46b1c",
            "Jeremy",
            IdentitySessionPowerState::Running,
        )
        .unwrap();
        assert_eq!(path, "/1.0/instances/Jeremy/state");
        for (session, name) in [
            ("invalid-session", "Jeremy"),
            (sid, ""),
            (sid, "../../host?project=default"),
        ] {
            assert!(
                IncusPlugin::bound_identity_session_power_request(
                    session,
                    name,
                    IdentitySessionPowerState::Running,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn identity_session_power_requests_are_typed_and_path_safe() {
        let session_id = uuid::Uuid::new_v4().to_string();
        let (start_path, start_body) = IncusPlugin::identity_session_power_request(
            &session_id,
            IdentitySessionPowerState::Running,
        )
        .expect("start request");
        assert_eq!(start_path, format!("/1.0/instances/{session_id}/state"));
        assert_eq!(start_body, r#"{"action":"start"}"#);

        let (_, stop_body) = IncusPlugin::identity_session_power_request(
            &session_id,
            IdentitySessionPowerState::Stopped,
        )
        .expect("stop request");
        assert_eq!(stop_body, r#"{"action":"stop"}"#);
        assert!(
            IncusPlugin::identity_session_power_request(
                "../../host?project=default",
                IdentitySessionPowerState::Running,
            )
            .is_err()
        );
        assert!(
            IncusPlugin::identity_session_power_request(
                &session_id.to_uppercase(),
                IdentitySessionPowerState::Running,
            )
            .is_err()
        );
    }

    #[test]
    fn test_instances_equivalent_detects_config_and_device_changes() {
        let current = IncusInstance {
            name: "privacy-user-1".to_string(),
            status: "Running".to_string(),
            instance_type: "container".to_string(),
            image: Some("images:alpine/3.19".to_string()),
            storage_pool: Some("registration".to_string()),
            profiles: vec!["default".to_string()],
            config: Some(HashMap::from([(
                "user.opdbus.route_id".to_string(),
                "route-a".to_string(),
            )])),
            devices: vec![nic("ovsbr0")],
            ..Default::default()
        };
        let mut desired = current.clone();
        assert!(IncusPlugin::instances_equivalent(&current, &desired));

        desired.config = Some(HashMap::from([(
            "user.opdbus.route_id".to_string(),
            "route-b".to_string(),
        )]));
        assert!(!IncusPlugin::instances_equivalent(&current, &desired));

        desired = current.clone();
        desired.devices = vec![nic("ovsbr1")];
        assert!(!IncusPlugin::instances_equivalent(&current, &desired));
    }

    #[test]
    fn parse_instance_list_builds_typed_devices() {
        let raw = br#"[
            {
                "name": "control-plane-test",
                "status": "Running",
                "status_code": 103,
                "type": "container",
                "architecture": "x86_64",
                "description": "",
                "ephemeral": false,
                "stateful": false,
                "created_at": "2026-09-13T00:00:00Z",
                "last_used_at": "2026-09-13T00:00:00Z",
                "location": "none",
                "project": "default",
                "profiles": ["default"],
                "config": {"boot.autostart": "true"},
                "devices": {
                    "api-sock": {
                        "type": "proxy",
                        "listen": "unix:/run/control-plane-test/api.sock",
                        "connect": "tcp:127.0.0.1:8081",
                        "uid": "0"
                    },
                    "eth0": {"type": "nic", "nictype": "bridged", "parent": "ovsbr0"}
                }
            }
        ]"#
        .to_vec();
        let instances = IncusPlugin::parse_instance_list(raw).expect("parse");
        assert_eq!(instances.len(), 1);
        let devices = &instances[0].devices;
        assert_eq!(devices.len(), 2);
        // Sorted by name: api-sock then eth0.
        assert_eq!(devices[0].name, "api-sock");
        assert!(matches!(devices[0].device, Device::Proxy(_)));
        assert!(matches!(devices[1].device, Device::Nic(_)));
    }

    #[test]
    fn identity_overlay_instance_roundtrips_serde_and_simd_json() {
        let raw = r#"{
            "name": "bea37ecb-92be-197c-660f-09e806f1a34f",
            "status": "Stopped",
            "type": "container",
            "profiles": ["identity"],
            "storage_pool": "3tched-storage",
            "config": {
                "boot.autostart": "false",
                "user.opdbus.role": "chatbot"
            },
            "devices": [
                {"name": "ghostbridge-socket", "device": {"type": "disk", "path": "/opt/run-mounts/ghostbridge", "source": "/run/ghostbridge"}},
                {"name": "identity", "device": {"type": "disk", "path": "/opt/run-mounts/identity", "source": "/var/lib/opdbus-runtime/identities/chatbot", "readonly": "true"}},
                {"name": "persist", "device": {"type": "disk", "path": "/opt/run-mounts/persist", "source": "/var/lib/opdbus-runtime/identities/chatbot/persist"}},
                {"name": "root", "device": {"type": "disk", "path": "/", "pool": "3tched-storage"}}
            ]
        }"#;
        let parsed: IncusInstance =
            serde_json::from_str(raw).expect("overlay instance JSON must parse as IncusInstance");
        assert_eq!(parsed.devices.len(), 4);
        let owned = simd_json::serde::to_owned_value(&parsed)
            .expect("simd_json must serialize IncusInstance for identity_sled SHM");
        let back: IncusInstance = simd_json::serde::from_owned_value(owned)
            .expect("simd_json must roundtrip IncusInstance");
        assert_eq!(back.name, parsed.name);
        assert_eq!(back.devices.len(), 4);
    }
}

// =============================================================================
// Method input types - single source of truth via schemars
// =============================================================================

/// create_instance method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateInstanceInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c936ae6c2156145fb4328d346af7336c1efc3a289d0d1cfd75b3f5c460cd87be","unstructured":"yes"} */ /// Server assigned; omit or leave empty. Caller naming is rejected.
    #[serde(default)]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b8e1a110d35ebcb61149f1d99fe91b1195f7ef12b083844d4d8cea57ca53419","unstructured":"unresolved"} */ /// Caller-generated canonical UUID, pinned to the authenticated request.
    pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33f8ecf598e2ebd07400f7e00d3445bd7fdfa2960ec4329b1ad2dadf8eaf8f83","unstructured":"unresolved"} */ /// Explicit source: image (default) or empty.
    #[serde(default = "default_source_mode")]
    pub source_mode: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e6e4e7729a2c5a3bb0d89c7628d0d69d3f86eedea62e4387962aab6d32be8735","unstructured":"no"} */ /// Instance type: container or virtual-machine
    #[serde(default = "default_instance_type")]
    pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[90,910],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bdbaab49c17327718c9ed5bb4342056d83094b72ab2ba0f36635cf386d2a10c1","unstructured":"yes"} */ /// Local image alias/fingerprint, local:<alias>, or images:<alias>.
    #[serde(default)]
    pub image: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f0ef6d87b94f0b2009bfe1677ac3c6c24b0af8dee72b81cb141a905c25799215","unstructured":"yes"} */ /// Profile names to apply
    #[serde(default)]
    pub profiles: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_46d3d1c2d1ae4f8caddc431c_structured-v2_334","chunk_sha256":"eb6416b551585ea535f5c9a7397dd216aba671e7f76ee6855ed702ed5e90adb1","source_sha256":"993e36ff992829ab3beb02e2a207a923eaf2e08b6673a27ad9ae0b1fb56e5ad7","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LI-SaaS-baseline-resolved-profile_catalog.json","version_id":"ver_46d3d1c2d1ae4f8caddc431c"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"d96432eabc591823981ec376d03e479744b2ae4cc53a354d4d73a8fad3f8c5fc","unstructured":"yes"} */ /// Configuration key-value pairs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed2b8eecc1e9e342fd0982b328ea9543fa2550c6aaf0b4204909f205e931cedb","unstructured":"yes"} */ /// Device definitions
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<NamedDevice>,
}

/// Reconciliation observes only; it never repeats a possibly accepted POST.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReconcileNativeCreationInput {
    pub operation_id: String,
}

pub fn numbered_native_name(name: &str) -> bool {
    name.strip_prefix("ID-").is_some_and(|n| {
        n.parse::<i64>()
            .is_ok_and(|value| value > 0 && value.to_string() == n)
    })
}

/// Pure request preparation; only the bridge's durable owner may submit it.
pub fn native_creation_body(input: &CreateInstanceInput) -> Result<serde_json::Value> {
    anyhow::ensure!(
        input.name.is_empty(),
        "name is server assigned; omit name for ID-N creation"
    );
    anyhow::ensure!(
        matches!(
            input.instance_type.as_str(),
            "container" | "virtual-machine"
        ),
        "invalid Incus instance type"
    );
    let source = match input.source_mode.as_str() {
        "image" => image_source(&input.image)?,
        "empty" if input.image.is_empty() => serde_json::json!({"type":"none"}),
        _ => anyhow::bail!("source_mode must be image with image, or empty without image"),
    };
    let config = input.config.clone().unwrap_or_default();
    validate_config(&config)?;
    anyhow::ensure!(
        !config.contains_key("user.opdbus.creation_operation")
            && !config.contains_key("user.opdbus.creation_digest")
            && !config.contains_key("user.opdbus.creation_mode")
            && !config.contains_key("user.opdbus.guest_runtime"),
        "creation receipt markers are server assigned"
    );
    let mut devices = BTreeMap::new();
    for named in &input.devices {
        validate_segment(&named.name, "device name")?;
        anyhow::ensure!(
            devices
                .insert(named.name.clone(), named.device.to_incus_map())
                .is_none(),
            "duplicate Incus device name"
        );
    }
    Ok(
        serde_json::json!({"type":input.instance_type,"source":source,
        "profiles":input.profiles,"config":config,"devices":devices,"ephemeral":false}),
    )
}

/// Native transport only. Admission, allocation and the durable POST fence
/// belong to MutationEngine; no plugin method dispatches here directly.
pub async fn create_reserved_native(body: &serde_json::Value) -> Result<()> {
    let name = body["name"]
        .as_str()
        .context("allocated native name missing")?;
    let reserved_chatbot = name == op_cozo_store::CONTROL_PLANE_NATIVE_NAME
        && body["type"] == "container"
        && body["config"]["user.opdbus.session_id"] == "b0c777e3-0955-cd8b-3d01-ca12998cae28"
        && std::env::var("OP_CONTROL_PLANE_CHATBOT_WIREGUARD_PUBKEY")
            .ok()
            .is_some_and(|key| {
                !key.trim().is_empty()
                    && body["config"]["user.opdbus.wireguard_public_key"] == key.trim()
            });
    anyhow::ensure!(
        (numbered_native_name(name) || reserved_chatbot)
            && body["config"]["user.opdbus.creation_operation"]
                .as_str()
                .is_some_and(|op| uuid::Uuid::parse_str(op).is_ok_and(|id| id.to_string() == op))
            && body["config"]["user.opdbus.creation_digest"]
                .as_str()
                .is_some_and(|digest| digest.len() == 64
                    && digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
        "native create requires a numbered or configured chatbot durable reservation"
    );
    IncusApi::local()
        .call("POST", "/1.0/instances", Some(&body.to_string()), None)
        .await?;
    Ok(())
}

/// Fixed stopped/unprivileged chatbot preparation; storage remains external.
pub async fn identity_creation_body(session: &str, public_key: &str) -> Result<serde_json::Value> {
    let pool = IncusApi::local()
        .call("GET", "/1.0/storage-pools/identity-roots", None, None)
        .await
        .context("prepare requires the externally configured identity-roots pool")?;
    anyhow::ensure!(
        pool["driver"] == "dir"
            && pool["status"] == "Created"
            && pool["config"]["source"] == "/var/lib/incus-storage/identity-roots",
        "identity-roots pool differs from trusted preparation policy"
    );
    let profile = IncusApi::local()
        .call("GET", "/1.0/profiles/3tched-bus", None, None)
        .await?;
    let devices = profile["devices"]
        .as_object()
        .context("3tched-bus devices missing")?;
    anyhow::ensure!(
        devices
            .keys()
            .all(|key| matches!(key.as_str(), "runtime-run" | "plugins-bus"))
            && devices.get("plugins-bus")
                == Some(&serde_json::json!({
            "type":"disk","source":"/run/opdbus/bus","path":"/run/opdbus/bus","readonly":"true"})),
        "3tched-bus devices differ from trusted bus-only profile"
    );
    anyhow::ensure!(
        profile["config"]
            .as_object()
            .is_some_and(|config| config.is_empty()),
        "3tched-bus profile config must be empty"
    );
    let mut runtime = profile["devices"]["runtime-run"].clone();
    let runtime_object = runtime
        .as_object_mut()
        .context("3tched-bus runtime-run disk missing")?;
    runtime_object.remove("initial.mode");
    anyhow::ensure!(
        runtime == serde_json::json!({"type":"disk","source":"tmpfs:","path":"/run"}),
        "runtime-run differs from trusted tmpfs disk"
    );
    Ok(serde_json::json!({
        "type":"container","ephemeral":false,"source":{"type":"none"},"profiles":["3tched-bus"],
        "config":{"security.privileged":"false","security.nesting":"false","security.protection.shift":"true",
            "boot.autostart":"false","security.syscalls.deny_default":"true",
            "security.syscalls.deny":IDENTITY_STORAGE_SYSCALL_DENY,
            "user.opdbus.session_id":session,"user.opdbus.wireguard_public_key":public_key,
            "user.display_name":op_cozo_store::CONTROL_PLANE_NATIVE_NAME,"raw.lxc":format!("lxc.uts.name = {session}")},
        "devices":{"root":{"type":"disk","path":"/","pool":"identity-roots"},"runtime-run":runtime,
            "fuse":{"type":"unix-char","source":"/dev/fuse","path":"/dev/fuse"}}
    }))
}

/// Native-pool empty placeholder. The V5 provenance keys retain their wire
/// names; new reservations select a distro-only seed, never a Golden image.
pub async fn native_identity_creation_body(
    session: &str,
    public_key: &str,
    parent: &str,
) -> Result<serde_json::Value> {
    let pool = IncusApi::local()
        .call("GET", "/1.0/storage-pools/3tched-pool", None, None)
        .await?;
    anyhow::ensure!(
        pool["driver"] == "btrfs" && pool["status"] == "Created",
        "native identity creation requires the existing 3tched-pool Btrfs pool"
    );
    let seed = std::env::var("OP_IDENTITY_DISTRO_SEED_NAME")
        .context("approved distro seed name absent")?;
    anyhow::ensure!(
        !seed.is_empty()
            && seed.len() <= 128
            && seed != "."
            && seed != ".."
            && seed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@')),
        "approved distro seed name is unsafe"
    );
    let seed_uuid = std::env::var("OP_IDENTITY_DISTRO_SUBVOLUME_UUID")
        .context("approved distro seed UUID absent")?;
    let pool_fsid = std::env::var("OP_IDENTITY_POOL_FSID").context("approved pool FSID absent")?;
    for value in [&seed_uuid, &pool_fsid] {
        anyhow::ensure!(
            uuid::Uuid::parse_str(value)?.to_string() == *value,
            "noncanonical native storage pin"
        );
    }
    let seed_id =
        std::env::var("OP_IDENTITY_DISTRO_SUBVOLUME_ID").context("distro seed ID absent")?;
    anyhow::ensure!(seed_id.parse::<u64>()? >= 256, "invalid distro seed ID");
    let metadata_hash = std::env::var("OP_IDENTITY_DISTRO_METADATA_SHA256")
        .context("distro metadata hash absent")?;
    anyhow::ensure!(
        metadata_hash.len() == 64
            && metadata_hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "invalid distro metadata hash"
    );
    // The identity volume is prepared by the issuing/storage authority before
    // admission. No credential or arbitrary source path is accepted here.
    Ok(serde_json::json!({
        "type":"container","ephemeral":false,"source":{"type":"none"},"profiles":[],
        "config":{
            "security.privileged":"false","security.nesting":"false","security.idmap.isolated":"true",
            "security.protection.shift":"true","boot.autostart":"false",
            "raw.lxc":format!("lxc.uts.name = {session}"),
            "security.syscalls.deny_default":"true",
            "security.syscalls.deny":IDENTITY_STORAGE_SYSCALL_DENY,
            "user.opdbus.session_id":session,"user.opdbus.wireguard_public_key":public_key,
            "user.opdbus.principal_kind":"service","user.opdbus.creation_mode":"create_subsidiary",
            "user.opdbus.parent_principal_id":parent,"user.opdbus.golden_seed_name":seed,
            "user.opdbus.golden_seed_uuid":seed_uuid,"user.opdbus.pool_fsid":pool_fsid,
            "user.opdbus.golden_seed_id":seed_id,"user.opdbus.golden_metadata_sha256":metadata_hash
        },
        "devices":{
            "root":{"type":"disk","path":"/","pool":"3tched-pool"},
            "identity-sled":{"type":"disk","path":"/agent/user","pool":"3tched-pool",
                "source":format!("identity-{session}"),"readonly":"true"},
            "runtime-run":{"type":"disk","source":"tmpfs:","path":"/run"},
            "fuse":{"type":"unix-char","source":"/dev/fuse","path":"/dev/fuse"},
            "plugins-bus":{"type":"disk","source":"/run/opdbus/bus",
                "path":"/run/mounts/opdbus/bus","readonly":"true"},
            "catalog":{"type":"disk","source":"/var/lib/opdbus/plugin-blobs",
                "path":"/var/lib/opdbus/plugin-blobs","readonly":"true"},
            "decoy-trust":{"type":"disk","source":"/etc/op-dbus/decoy-trust.json",
                "path":"/etc/op-dbus/decoy-trust.json","readonly":"true"}
        }
    }))
}

fn default_source_mode() -> String {
    "image".into()
}

fn default_instance_type() -> String {
    "container".to_string()
}

/// modify_instance method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ModifyInstanceInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a879a3d7f5f726e632c9aa5fc429bd072ab56bd4d464d6d657ceb832d44f1066","unstructured":"yes"} */ /// Instance name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1200","chunk_sha256":"9a384c02eaae95027bad71fbe214ff5d7aced0e7fed1c2537362b3e1aae6ef0c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c08b61193ed1cf74d076ee74247c17bcbc80bc143a370473ef7062fe7a1ce84b","unstructured":"yes"} */ /// Configuration updates
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d2be962f696dace875eb91967fb5137ba11fdb3eb503294fab6a4741c4236bc","unstructured":"yes"} */ /// Device updates
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<HashMap<String, HashMap<String, String>>>,
}

/// delete_instance method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteInstanceInput {
    pub name: String,
}

/// Dispatch the Incus instance deletion declared by [`incus_schema`].
///
/// The generic schema router validates the arguments and capability before
/// reaching this function.  Keep the actual lifecycle mutation in the Incus
/// plugin so D-Bus callers use the same REST-over-Unix-socket backend as the
/// declarative state path.
pub async fn dispatch_delete_instance(args: &serde_json::Value) -> Result<serde_json::Value> {
    dispatch_incus_method("delete_instance", args).await
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StartInstanceInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StopInstanceInput {
    pub name: String,
    pub force: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RestartInstanceInput {
    pub name: String,
    pub force: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FreezeInstanceInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UnfreezeInstanceInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotInstanceInput {
    pub name: String,
    pub snapshot_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecInstanceInput {
    pub name: String,
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddDeviceInput {
    pub instance_name: String,
    pub device_name: String,
    pub device: super::incus_device::Device,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemoveDeviceInput {
    pub instance_name: String,
    pub device_name: String,
}

/// Remove one Incus device through the same REST-over-Unix backend used by
/// declarative reconciliation.
pub async fn dispatch_remove_device(args: &serde_json::Value) -> Result<serde_json::Value> {
    dispatch_incus_method("remove_device", args).await
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpdateDeviceInput {
    pub instance_name: String,
    pub device_name: String,
    pub device: super::incus_device::Device,
}

struct IncusHttpResponse {
    body: Vec<u8>,
    etag: Option<String>,
}

#[derive(Debug, thiserror::Error)]
#[error("Incus API returned HTTP {status}: {detail}")]
struct IncusHttpStatusError {
    status: u16,
    detail: String,
}

/// The privileged socket is deployment policy. Tests inject only a temporary
/// fixture socket; method arguments cannot select a host or another endpoint.
pub(crate) struct IncusApi {
    socket: std::path::PathBuf,
    deadline: Duration,
}

/// Narrow native effects for a stopped identity root repair. The caller is the
/// identity owner, which binds these values to a root-owned plan and a verified
/// SID1 session. There is deliberately no arbitrary REST-path/body method.
pub struct IncusRootRepairBackend {
    api: IncusApi,
    state_dir: std::path::PathBuf,
}

impl IncusRootRepairBackend {
    pub fn local() -> Self {
        Self {
            api: IncusApi::local(),
            state_dir: "/var/lib/incus".into(),
        }
    }

    #[cfg(test)]
    fn on_socket(socket: std::path::PathBuf) -> Self {
        Self {
            api: IncusApi::on_socket(socket, Duration::from_secs(5)),
            state_dir: "/nonexistent-test-incus".into(),
        }
    }

    pub async fn instance(&self, name: &str) -> Result<(serde_json::Value, String)> {
        self.api.instance(name).await
    }

    /// Names of the instances whose own config carries `user.opdbus.session_id
    /// == session_id`. Read-only; the identity sled volume names the session,
    /// Incus names the container.
    /// Whether any instance still carries this name or this `volatile.uuid`.
    /// Read-only; used to prove a replaced native instance is really gone.
    pub async fn instance_name_or_uuid_present(&self, name: &str, uuid: &str) -> Result<bool> {
        let listed = self
            .api
            .call("GET", "/1.0/instances?recursion=1", None, None)
            .await?;
        let instances = listed
            .as_array()
            .context("Incus instance list must be an array")?;
        Ok(instances.iter().any(|instance| {
            instance["name"] == name || instance["config"]["volatile.uuid"] == uuid
        }))
    }

    pub async fn instances_with_session(&self, session_id: &str) -> Result<Vec<String>> {
        let listed = self
            .api
            .call("GET", "/1.0/instances?recursion=1", None, None)
            .await?;
        let instances = listed
            .as_array()
            .context("Incus instance list must be an array")?;
        Ok(instances
            .iter()
            .filter(|instance| instance["config"]["user.opdbus.session_id"] == session_id)
            .filter_map(|instance| instance["name"].as_str().map(str::to_owned))
            .collect())
    }

    /// Read the current running init PID for a kernel-authenticated local caller.
    /// The instance name comes from the committed identity binding, never a
    /// guest-selected REST path. This performs no lifecycle effect.
    pub async fn instance_init_pid(&self, name: &str) -> Result<u32> {
        let path = format!("{}/state", instance_path(name)?);
        let server = self.api.call("GET", "/1.0", None, None).await?;
        anyhow::ensure!(
            server["environment"]["server_clustered"].as_bool() == Some(false),
            "local callers require a non-clustered Incus server"
        );
        let state = self.api.call("GET", &path, None, None).await?;
        anyhow::ensure!(
            state["status"] == "Running" && state["status_code"] == 103,
            "identity container is not running"
        );
        state["pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0)
            .context("identity container init PID is unavailable")
    }

    pub async fn pool(&self, name: &str) -> Result<Option<serde_json::Value>> {
        validate_segment(name, "storage pool name")?;
        let path = format!("/1.0/storage-pools/{name}");
        match self.api.call("GET", &path, None, None).await {
            Ok(pool) => Ok(Some(pool)),
            Err(error)
                if error
                    .downcast_ref::<IncusHttpStatusError>()
                    .is_some_and(|error| error.status == 404) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    pub async fn root_volume_present(&self, pool: &str, name: &str) -> Result<bool> {
        validate_segment(pool, "storage pool name")?;
        validate_segment(name, "instance name")?;
        let path = format!("/1.0/storage-pools/{pool}/volumes/container/{name}");
        match self.api.call("GET", &path, None, None).await {
            Ok(volume) => {
                anyhow::ensure!(
                    volume["name"] == name && volume["type"] == "container",
                    "Incus root volume readback differs from target"
                );
                Ok(true)
            }
            Err(error)
                if error
                    .downcast_ref::<IncusHttpStatusError>()
                    .is_some_and(|error| error.status == 404) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// The Incus volume API can return 200 for a backup.yaml-only directory
    /// after the actual Btrfs root subvolume is gone. Inspect the exact pinned
    /// mounted pool in a blocking native probe before rebuild or activation.
    pub async fn root_subvolume_state(
        &self,
        pool: &str,
        expected_source: &str,
        name: &str,
    ) -> Result<op_network::incus_root_subvolume::RootSubvolumeState> {
        let state_dir = self.state_dir.clone();
        let pool = pool.to_owned();
        let source = std::path::PathBuf::from(expected_source);
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || {
            op_network::incus_root_subvolume::inspect_root_subvolume(
                &state_dir, &pool, &source, &name,
            )
        })
        .await?
    }

    /// Preserve an exact backup.yaml-only missing-root stub outside Incus's
    /// container volume directory before a same-image rebuild. The owner must
    /// durably journal the intent and bind this call to its trusted plan.
    pub async fn prepare_missing_root_for_rebuild(
        &self,
        pool: &str,
        expected_source: &str,
        name: &str,
        operation_id: &str,
    ) -> Result<op_network::incus_root_subvolume::MissingRootPreparation> {
        validate_root_repair_pool_name(pool)?;
        instance_path(name)?;
        let state_dir = self.state_dir.clone();
        let pool = pool.to_owned();
        let source = std::path::PathBuf::from(expected_source);
        let name = name.to_owned();
        let operation_id = operation_id.to_owned();
        tokio::task::spawn_blocking(move || {
            op_network::incus_root_subvolume::prepare_missing_root_for_rebuild(
                &state_dir,
                &pool,
                &source,
                &name,
                &operation_id,
            )
        })
        .await?
    }

    /// Import a pre-existing populated Btrfs pool. `validate` is a native
    /// scanning operation, not a pure query; the owner journals its intent
    /// before either call. No Create/mkfs endpoint is used.
    pub async fn recover_existing_pool(&self, name: &str, source: &str) -> Result<()> {
        validate_segment(name, "storage pool name")?;
        anyhow::ensure!(
            std::path::Path::new(source).is_absolute() && !source.contains(['\n', '\r', '\0']),
            "invalid absolute storage pool source"
        );
        let body = serde_json::json!({"pools":[{
            "name":name,
            "driver":"btrfs",
            "config":{"source":source}
        }]});
        let body = body.to_string();
        let validation = self
            .api
            .call("POST", "/internal/recover/validate", Some(&body), None)
            .await?;
        for field in ["UnknownVolumes", "DependencyErrors"] {
            let value = validation
                .get(field)
                .context("Incus recovery validation response is incomplete")?;
            anyhow::ensure!(
                value.is_null() || value.as_array().is_some_and(Vec::is_empty),
                "Incus recovery found unexpected volumes or dependency errors"
            );
        }
        let _ = self
            .api
            .call("POST", "/internal/recover/import", Some(&body), None)
            .await?;
        let pool = self.pool(name).await?.context("recovered pool is absent")?;
        anyhow::ensure!(
            pool["name"] == name
                && pool["driver"] == "btrfs"
                && pool["config"]["source"] == source
                && pool["status"] == "Created",
            "recovered pool readback differs from trusted plan"
        );
        Ok(())
    }

    /// Create the one parked identity CT from an owner-validated, root-owned
    /// seeded provision plan. This is called while the identity owner holds
    /// its session and host observation locks; it is not a new plugin method.
    pub async fn create_seeded_identity(&self, instance: &IncusInstance) -> Result<()> {
        instance_path(&instance.name)?;
        let fingerprint = instance
            .image
            .as_deref()
            .context("seeded image is absent")?;
        anyhow::ensure!(
            fingerprint.len() == 64
                && fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
                && instance.instance_type == "container"
                && instance.status == "Stopped"
                && instance
                    .config
                    .as_ref()
                    .and_then(|config| config.get("boot.autostart"))
                    .map(String::as_str)
                    == Some("false")
                && instance
                    .config
                    .as_ref()
                    .and_then(|config| config.get("security.privileged"))
                    .map(String::as_str)
                    == Some("false"),
            "seeded identity create policy differs from trusted plan"
        );
        let args = serde_json::json!({
            "name": instance.name, "instance_type": "container", "image": fingerprint,
            "profiles": instance.profiles, "config": instance.config,
            "devices": instance.devices,
        });
        let _ = dispatch_incus_with_api(&self.api, "create_instance", &args).await?;
        Ok(())
    }

    pub async fn rebuild_from_image(&self, name: &str, image_fingerprint: &str) -> Result<()> {
        let path = format!("{}/rebuild", instance_path(name)?);
        anyhow::ensure!(
            image_fingerprint.len() == 64
                && image_fingerprint
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()),
            "invalid pinned image fingerprint"
        );
        let body = serde_json::json!({
            "source":{"type":"image","fingerprint":image_fingerprint}
        });
        let _ = self
            .api
            .call("POST", &path, Some(&body.to_string()), None)
            .await?;
        Ok(())
    }

    /// Exact, stopped, same-UUID safety transition, never a generic config API.
    pub async fn harden_stopped_identity(
        &self,
        name: &str,
        native_uuid: &str,
        expected: &serde_json::Value,
        expected_etag: &str,
    ) -> Result<()> {
        let path = instance_path(name)?;
        let (current, etag) = self.instance(name).await?;
        anyhow::ensure!(
            !expected_etag.is_empty()
                && etag == expected_etag
                && current == *expected
                && current["status"] == "Stopped"
                && current["config"]["volatile.uuid"] == native_uuid,
            "stopped identity hardening UUID, definition or ETag changed"
        );
        for field in ["config", "expanded_config"] {
            anyhow::ensure!(
                current[field]["security.syscalls.deny"]
                    .as_str()
                    .is_none_or(|deny| deny.is_empty() || deny == IDENTITY_STORAGE_SYSCALL_DENY),
                "root upgrade cannot erase an unrelated syscall deny list"
            );
        }
        let body = serde_json::json!({"config":{
            "security.syscalls.deny_default":"true","security.syscalls.deny":IDENTITY_STORAGE_SYSCALL_DENY}});
        self.api
            .call("PATCH", &path, Some(&body.to_string()), Some(expected_etag))
            .await?;
        Ok(())
    }

    /// Incus 7.4 honors If-Match for this PATCH (unlike rebuild/move POSTs).
    /// The owner must still verify the complete stopped native readback.
    pub async fn redirect_persist_source(
        &self,
        name: &str,
        old_source: &str,
        new_source: &str,
        etag: &str,
    ) -> Result<()> {
        anyhow::ensure!(!etag.is_empty(), "missing instance ETag for persist update");
        for source in [old_source, new_source] {
            anyhow::ensure!(
                std::path::Path::new(source).is_absolute() && !source.contains(['\n', '\r', '\0']),
                "invalid persist disk source"
            );
        }
        let (current, actual_etag) = self.instance(name).await?;
        anyhow::ensure!(
            actual_etag == etag && current["status"] == "Stopped",
            "persist update precondition changed"
        );
        let mut persist = current["devices"]["persist"]
            .as_object()
            .context("identity persist disk is absent")?
            .clone();
        anyhow::ensure!(
            persist.get("type").and_then(|value| value.as_str()) == Some("disk")
                && persist.get("source").and_then(|value| value.as_str()) == Some(old_source)
                && !persist.contains_key("shift"),
            "identity persist disk differs from the trusted source"
        );
        persist.insert("source".into(), new_source.into());
        persist.insert("shift".into(), "true".into());
        let body = serde_json::json!({"devices":{"persist":persist}});
        let _ = self
            .api
            .call(
                "PATCH",
                &instance_path(name)?,
                Some(&body.to_string()),
                Some(etag),
            )
            .await?;
        Ok(())
    }

    pub async fn move_to_pool(&self, name: &str, pool: &str) -> Result<()> {
        validate_segment(pool, "storage pool name")?;
        let body = serde_json::json!({
            "name":name,
            "migration":true,
            "instance_only":false,
            "pool":pool,
            "live":true,
            "refresh":false
        });
        let _ = self
            .api
            .call("POST", &instance_path(name)?, Some(&body.to_string()), None)
            .await?;
        Ok(())
    }

    /// One stopped, same-instance native rename. Admission, UUID ownership and
    /// the durable one-POST fence belong to the identity owner.
    pub async fn rename_stopped_identity(
        &self,
        old_name: &str,
        new_name: &str,
        native_uuid: &str,
        expected_etag: &str,
    ) -> Result<()> {
        validate_segment(old_name, "old instance name")?;
        validate_segment(new_name, "new instance name")?;
        anyhow::ensure!(
            old_name != new_name && !expected_etag.is_empty(),
            "native rename requires distinct names and an ETag"
        );
        let (current, etag) = self.instance(old_name).await?;
        anyhow::ensure!(
            etag == expected_etag
                && current["name"] == old_name
                && current["type"] == "container"
                && current["status"] == "Stopped"
                && current["status_code"] == 102
                && current["config"]["volatile.uuid"] == native_uuid,
            "stopped native rename binding or ETag changed"
        );
        let body = serde_json::json!({"name":new_name, "migration":false});
        self.api
            .call(
                "POST",
                &instance_path(old_name)?,
                Some(&body.to_string()),
                Some(expected_etag),
            )
            .await?;
        Ok(())
    }

    pub async fn default_project_state(&self) -> Result<IncusState> {
        self.api.default_project_state().await
    }
}

const INCUS_LIFECYCLE_EVENTS_PATH: &str = "/1.0/events?type=lifecycle&project=default";
const INCUS_EVENT_FRAME_LIMIT: usize = 64 * 1024;
const INCUS_EVENT_MESSAGE_LIMIT: usize = 128 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IncusLifecycleEvent {
    #[serde(rename = "type")]
    event_type: String,
    timestamp: chrono::DateTime<chrono::Utc>,
    metadata: IncusLifecycleMetadata,
    #[serde(default)]
    location: String,
    #[serde(default)]
    project: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IncusLifecycleMetadata {
    action: String,
    source: String,
    #[serde(default)]
    context: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    requestor: Option<IncusLifecycleRequestor>,
    #[serde(default)]
    name: String,
    project: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IncusLifecycleRequestor {
    username: String,
    protocol: String,
    #[serde(default)]
    address: String,
}

/// One bounded native lifecycle subscription. Events are wakeups only: callers
/// must read and publish a complete root snapshot after each accepted event.
pub struct IncusLifecycleObserver {
    websocket: WebSocketStream<UnixStream>,
    api: IncusApi,
}

impl IncusLifecycleObserver {
    async fn connect_on_socket(socket: std::path::PathBuf) -> Result<Self> {
        let stream = tokio::time::timeout(Duration::from_secs(3), UnixStream::connect(&socket))
            .await
            .context("timed out connecting to Incus lifecycle events")?
            .context("failed to connect to Incus lifecycle events")?;
        #[allow(deprecated)]
        let config = WebSocketConfig {
            max_send_queue: None,
            write_buffer_size: 8 * 1024,
            max_write_buffer_size: 256 * 1024,
            max_message_size: Some(INCUS_EVENT_MESSAGE_LIMIT),
            max_frame_size: Some(INCUS_EVENT_FRAME_LIMIT),
            accept_unmasked_frames: false,
        };
        let request = format!("ws://localhost{INCUS_LIFECYCLE_EVENTS_PATH}");
        let (websocket, _) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::client_async_with_config(request, stream, Some(config)),
        )
        .await
        .context("timed out subscribing to Incus lifecycle events")?
        .context("Incus lifecycle WebSocket handshake failed")?;
        Ok(Self {
            websocket,
            api: IncusApi {
                socket,
                deadline: Duration::from_secs(30),
            },
        })
    }

    /// Read one full snapshot after the subscription is active. Keeping these
    /// steps separate lets the bridge hold its native-observation lock across
    /// readback and SHM commit without holding it while the event stream idles.
    pub async fn default_project_state(&self) -> Result<IncusState> {
        self.api.default_project_state().await
    }

    /// Wait for one valid default-project lifecycle notification. Notification
    /// fields are validated and then discarded; they never become state.
    pub async fn wait_for_lifecycle(&mut self) -> Result<()> {
        loop {
            let message = self
                .websocket
                .next()
                .await
                .context("Incus lifecycle event stream closed")?
                .context("Incus lifecycle event stream failed")?;
            match message {
                Message::Text(text) => {
                    anyhow::ensure!(
                        text.len() <= INCUS_EVENT_MESSAGE_LIMIT,
                        "Incus lifecycle event exceeded message limit"
                    );
                    let event: IncusLifecycleEvent =
                        serde_json::from_str(&text).context("malformed Incus lifecycle event")?;
                    validate_lifecycle_event(&event)?;
                    return Ok(());
                }
                Message::Ping(payload) => {
                    tokio::time::timeout(
                        Duration::from_secs(3),
                        self.websocket.send(Message::Pong(payload)),
                    )
                    .await
                    .context("timed out replying to Incus lifecycle ping")?
                    .context("failed to reply to Incus lifecycle ping")?;
                }
                Message::Pong(_) => {}
                Message::Close(_) => anyhow::bail!("Incus lifecycle event stream closed"),
                Message::Binary(_) | Message::Frame(_) => {
                    anyhow::bail!("Incus lifecycle event must be a JSON text message")
                }
            }
        }
    }
}

fn validate_lifecycle_event(event: &IncusLifecycleEvent) -> Result<()> {
    anyhow::ensure!(
        event.event_type == "lifecycle"
            && matches!(event.project.as_str(), "" | "default")
            && matches!(event.metadata.project.as_str(), "" | "default"),
        "Incus lifecycle event is outside the default project"
    );
    anyhow::ensure!(
        !event.metadata.action.is_empty()
            && event.metadata.source.starts_with("/1.0/")
            && !event.metadata.source.chars().any(char::is_whitespace),
        "Incus lifecycle event has invalid metadata"
    );
    let _ = (
        &event.timestamp,
        &event.location,
        &event.metadata.context,
        &event.metadata.name,
    );
    if let Some(requestor) = &event.metadata.requestor {
        let _ = (&requestor.username, &requestor.protocol, &requestor.address);
    }
    Ok(())
}

/// Subscribe before any initial inventory read so lifecycle changes cannot be
/// lost between startup and the first complete snapshot.
pub async fn subscribe_incus_default_project() -> Result<IncusLifecycleObserver> {
    IncusLifecycleObserver::connect_on_socket("/var/lib/incus/unix.socket".into()).await
}

impl IncusApi {
    pub(crate) fn local() -> Self {
        Self {
            socket: "/var/lib/incus/unix.socket".into(),
            deadline: Duration::from_secs(125),
        }
    }

    #[cfg(test)]
    pub(crate) fn on_socket(socket: std::path::PathBuf, deadline: Duration) -> Self {
        Self { socket, deadline }
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        etag: Option<&str>,
    ) -> Result<IncusHttpResponse> {
        IncusPlugin::incus_response_on_socket(&self.socket, self.deadline, method, path, body, etag)
            .await
    }

    fn sync_metadata(value: &serde_json::Value) -> Result<serde_json::Value> {
        anyhow::ensure!(
            value["type"] == "sync"
                && value["status_code"] == 200
                && value
                    .get("error")
                    .and_then(|v| v.as_str())
                    .is_none_or(str::is_empty),
            "Incus API error: {}",
            value
                .get("error")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| value.get("status").and_then(|v| v.as_str()))
                .unwrap_or("malformed response envelope")
        );
        value
            .get("metadata")
            .cloned()
            .context("Incus response is missing metadata")
    }

    pub(crate) async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        etag: Option<&str>,
    ) -> Result<serde_json::Value> {
        let response = self.request(method, path, body, etag).await?;
        let value: serde_json::Value =
            serde_json::from_slice(&response.body).context("invalid Incus API JSON")?;
        if value["type"] != "async" {
            return Self::sync_metadata(&value);
        }
        anyhow::ensure!(
            value
                .get("error")
                .and_then(|v| v.as_str())
                .is_none_or(str::is_empty),
            "Incus refused operation: {}",
            value["error"]
        );
        let operation = value["operation"]
            .as_str()
            .context("async Incus response missing operation path")?;
        // Never follow a provider-supplied URL or a different privileged API.
        let (path, query) = operation.split_once('?').unwrap_or((operation, ""));
        let id = path
            .strip_prefix("/1.0/operations/")
            .context("invalid Incus operation path")?;
        anyhow::ensure!(
            uuid::Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id),
            "invalid Incus operation id"
        );
        let wait_path = if query.is_empty() {
            format!("{path}/wait?timeout=120")
        } else {
            anyhow::ensure!(
                !query.contains(['#', '\\']) && !query.chars().any(char::is_control),
                "invalid Incus operation query"
            );
            format!("{path}/wait?{query}&timeout=120")
        };
        // One server-side long wait, never a plugin polling loop. A timeout or
        // nonterminal operation must not be reported as a completed mutation.
        let response = self.request("GET", &wait_path, None, None).await?;
        let envelope: serde_json::Value =
            serde_json::from_slice(&response.body).context("invalid Incus operation JSON")?;
        let operation = Self::sync_metadata(&envelope)?;
        anyhow::ensure!(
            operation["status_code"] == 200
                && operation["status"] == "Success"
                && operation
                    .get("err")
                    .and_then(|v| v.as_str())
                    .is_none_or(str::is_empty),
            "Incus operation did not complete successfully: {}",
            operation
                .get("err")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| operation.get("status").and_then(|v| v.as_str()))
                .unwrap_or("malformed operation")
        );
        operation
            .get("metadata")
            .cloned()
            .context("Incus operation is missing result metadata")
    }

    pub(crate) async fn instance(&self, name: &str) -> Result<(serde_json::Value, String)> {
        let path = instance_path(name)?;
        let response = self.request("GET", &path, None, None).await?;
        let envelope: serde_json::Value =
            serde_json::from_slice(&response.body).context("invalid Incus instance JSON")?;
        let instance = Self::sync_metadata(&envelope)?;
        anyhow::ensure!(
            instance.is_object(),
            "Incus instance metadata must be an object"
        );
        let etag = response
            .etag
            .filter(|value| !value.is_empty())
            .context("Incus instance response is missing ETag; refusing unsafe update")?;
        Ok((instance, etag))
    }

    pub(crate) async fn instance_optional(
        &self,
        name: &str,
    ) -> Result<Option<(serde_json::Value, String)>> {
        match self.instance(name).await {
            Ok(instance) => Ok(Some(instance)),
            Err(error)
                if error
                    .downcast_ref::<IncusHttpStatusError>()
                    .is_some_and(|error| error.status == 404) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    async fn default_project_state(&self) -> Result<IncusState> {
        let metadata = self
            .call(
                "GET",
                "/1.0/instances?recursion=1&project=default",
                None,
                None,
            )
            .await?;
        let raw: Vec<RawIncusInstance> = serde_json::from_value(metadata)
            .context("invalid default-project Incus instance snapshot")?;
        Ok(IncusState {
            instances: IncusPlugin::convert_instance_list(raw)?,
        })
    }

    async fn update(
        &self,
        name: &str,
        mut instance: serde_json::Value,
        etag: &str,
    ) -> Result<serde_json::Value> {
        // InstancePut fields only. Preserve unknown native device attributes and
        // provider-owned config; they must not disappear in a typed readback.
        let object = instance
            .as_object_mut()
            .context("Incus instance metadata must be an object")?;
        object.retain(|key, _| {
            matches!(
                key.as_str(),
                "architecture" | "config" | "devices" | "ephemeral" | "profiles" | "description"
            )
        });
        self.call(
            "PUT",
            &instance_path(name)?,
            Some(&instance.to_string()),
            Some(etag),
        )
        .await
    }

    pub(crate) async fn delete(&self, name: &str) -> Result<serde_json::Value> {
        let path = instance_path(name)?;
        let (instance, _) = self.instance(name).await?;
        let status = instance["status"]
            .as_str()
            .context("Incus instance is missing status")?;
        if status != "Stopped" {
            // Incus --force is a stop-and-wait followed by DELETE, not a
            // force query parameter on DELETE. Never disable delete protection.
            let body = serde_json::json!({"action": "stop", "force": true, "timeout": 120});
            let stopped = self
                .call(
                    "PUT",
                    &format!("{path}/state"),
                    Some(&body.to_string()),
                    None,
                )
                .await?;
            if instance["ephemeral"] == true {
                return Ok(stopped);
            }
        }
        self.call("DELETE", &path, None, None).await
    }

    async fn exec_output(&self, name: &str, value: Option<&serde_json::Value>) -> Result<String> {
        let value = value.context("Incus exec result is missing a recorded output path")?;
        let path = value.as_str().context("invalid Incus exec output path")?;
        let prefix = format!("{}/logs/", instance_path(name)?);
        let filename = path
            .strip_prefix(&prefix)
            .context("Incus exec output is outside the target instance logs")?;
        let filename = filename.strip_prefix("exec-output/").unwrap_or(filename);
        validate_segment(filename, "exec log name")?;
        let response = self.request("GET", path, None, None).await?;
        Ok(String::from_utf8_lossy(&response.body).into_owned())
    }
}

pub(crate) fn validate_segment(value: &str, kind: &str) -> Result<()> {
    anyhow::ensure!(
        !value.is_empty()
            && value != "."
            && value != ".."
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.')),
        "invalid Incus {kind}: expected a single safe name"
    );
    Ok(())
}

/// Used only to validate a root-owned identity repair plan before constructing
/// fixed Incus recovery/move requests.
pub fn validate_root_repair_pool_name(name: &str) -> Result<()> {
    validate_segment(name, "storage pool name")
}

pub(crate) fn instance_path(name: &str) -> Result<String> {
    validate_segment(name, "instance name")?;
    Ok(format!("/1.0/instances/{name}"))
}

fn validate_config(config: &HashMap<String, String>) -> Result<()> {
    for key in config.keys() {
        anyhow::ensure!(
            !key.is_empty() && !IncusPlugin::is_read_only_config_key(key),
            "Incus config key '{key}' is provider-owned or empty"
        );
    }
    Ok(())
}

fn image_source(image: &str) -> Result<serde_json::Value> {
    anyhow::ensure!(!image.trim().is_empty(), "Incus image must not be empty");
    if let Some(alias) = image.strip_prefix("images:") {
        anyhow::ensure!(!alias.is_empty(), "Incus image alias must not be empty");
        return Ok(serde_json::json!({
            "type": "image", "alias": alias, "mode": "pull",
            "protocol": "simplestreams", "server": "https://images.linuxcontainers.org"
        }));
    }
    let image = image.strip_prefix("local:").unwrap_or(image);
    anyhow::ensure!(
        !image.is_empty() && !image.contains(':'),
        "unknown Incus image remote; use a local image or images:<alias>"
    );
    if image.len() == 64 && image.bytes().all(|c| c.is_ascii_hexdigit()) {
        Ok(serde_json::json!({"type": "image", "fingerprint": image}))
    } else {
        Ok(serde_json::json!({"type": "image", "alias": image}))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateInstanceOutput {
    pub operation_id: String,
    pub native_uuid: String,
    pub phase: String,
    pub replayed: bool,
    pub name: String,
    pub created: bool,
    pub changes: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ModifyInstanceOutput {
    pub name: String,
    pub updated: bool,
    pub changes: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteInstanceOutput {
    pub name: String,
    pub deleted: bool,
    pub response: serde_json::Value,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct InstanceStateOutput {
    pub name: String,
    pub state: String,
    pub changed: bool,
    pub response: serde_json::Value,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotInstanceOutput {
    pub name: String,
    pub snapshot_name: String,
    pub created: bool,
    pub response: serde_json::Value,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecInstanceOutput {
    pub name: String,
    pub completed: bool,
    pub exit_code: i64,
    pub stdout: String,
    pub stderr: String,
    pub response: serde_json::Value,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeviceMutationOutput {
    pub instance_name: String,
    pub device_name: String,
    pub changed: bool,
    pub response: serde_json::Value,
}

/// One admitted method result paired with the complete native state observed
/// after a represented mutation. `state` is absent for methods such as exec
/// and snapshot whose effects are not fields in [`IncusState`].
#[derive(Debug, Clone)]
pub struct IncusMethodObservation {
    pub result: serde_json::Value,
    pub state: Option<IncusState>,
}

/// The provider completed, but its readback did not confirm the method receipt.
/// The observed state remains authoritative even though the outcome is unknown.
#[derive(Debug)]
pub struct IncusMethodObservationError {
    pub state: IncusState,
    cause: anyhow::Error,
}

impl std::fmt::Display for IncusMethodObservationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Incus authoritative state did not confirm the completed method receipt: {}",
            self.cause
        )
    }
}

impl std::error::Error for IncusMethodObservationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

fn method_changes_observed_state(method: &str) -> bool {
    matches!(
        method,
        "create_instance"
            | "modify_instance"
            | "delete_instance"
            | "start_instance"
            | "stop_instance"
            | "restart_instance"
            | "freeze_instance"
            | "unfreeze_instance"
            | "add_device"
            | "update_device"
            | "remove_device"
    )
}

/// Read one complete default-project snapshot from the native Incus UDS API.
/// This is on demand and performs no polling, caching, or filesystem scan.
pub async fn observe_incus_default_project() -> Result<IncusState> {
    IncusApi::local().default_project_state().await
}

/// Execute the native method and, when its effect is represented by
/// [`IncusState`], return an immediate complete provider readback. Once the
/// method result exists, a readback error explicitly reports that the native
/// mutation completed and must be reconciled; it is never returned as success.
pub async fn dispatch_incus_method_observed(
    method: &str,
    args: &serde_json::Value,
) -> Result<IncusMethodObservation> {
    dispatch_incus_with_api_observed(&IncusApi::local(), method, args).await
}

async fn dispatch_incus_with_api_observed(
    api: &IncusApi,
    method: &str,
    args: &serde_json::Value,
) -> Result<IncusMethodObservation> {
    let result = dispatch_incus_with_api(api, method, args).await?;
    let state = if method_changes_observed_state(method) {
        let state = api.default_project_state().await.with_context(|| {
            format!(
                "Incus {method} completed but its authoritative state readback failed; reconciliation is required"
            )
        })?;
        if let Err(cause) = validate_method_observation(method, args, &result, &state) {
            return Err(IncusMethodObservationError { state, cause }.into());
        }
        Some(state)
    } else {
        None
    };
    Ok(IncusMethodObservation { result, state })
}

fn validate_method_observation(
    method: &str,
    args: &serde_json::Value,
    result: &serde_json::Value,
    state: &IncusState,
) -> Result<()> {
    let named = |name: &str| {
        state
            .instances
            .iter()
            .find(|instance| instance.name == name)
    };
    match method {
        "create_instance" => {
            let input: CreateInstanceInput = serde_json::from_value(args.clone())?;
            let instance = named(&input.name).context("created instance is absent")?;
            anyhow::ensure!(
                instance.instance_type == input.instance_type,
                "created instance type differs from the provider receipt"
            );
            anyhow::ensure!(
                instance.profiles == input.profiles,
                "created instance profiles differ from provider readback"
            );
            let observed_config = instance.config.as_ref().cloned().unwrap_or_default();
            for (key, value) in input.config.unwrap_or_default() {
                anyhow::ensure!(
                    observed_config.get(&key) == Some(&value),
                    "created config '{key}' differs from provider readback"
                );
            }
            let observed_devices = instance
                .devices
                .iter()
                .map(|device| (device.name.as_str(), device.device.to_incus_map()))
                .collect::<BTreeMap<_, _>>();
            for device in input.devices {
                anyhow::ensure!(
                    observed_devices.get(device.name.as_str())
                        == Some(&device.device.to_incus_map()),
                    "created device '{}' differs from provider readback",
                    device.name
                );
            }
        }
        "modify_instance" => {
            let input: ModifyInstanceInput = serde_json::from_value(args.clone())?;
            let instance = named(&input.name).context("modified instance is absent")?;
            let observed_config = instance.config.as_ref().cloned().unwrap_or_default();
            for (key, value) in input.config.unwrap_or_default() {
                anyhow::ensure!(
                    observed_config.get(&key) == Some(&value),
                    "modified config '{key}' differs from provider readback"
                );
            }
            let observed_devices = instance
                .devices
                .iter()
                .map(|device| (device.name.as_str(), device.device.to_incus_map()))
                .collect::<BTreeMap<_, _>>();
            for (name, value) in input.devices.unwrap_or_default() {
                let expected = value.into_iter().collect::<BTreeMap<_, _>>();
                anyhow::ensure!(
                    observed_devices.get(name.as_str()) == Some(&expected),
                    "modified device '{name}' differs from provider readback"
                );
            }
        }
        "delete_instance" => {
            let input: DeleteInstanceInput = serde_json::from_value(args.clone())?;
            anyhow::ensure!(
                named(&input.name).is_none(),
                "deleted instance remains present"
            );
        }
        "start_instance" | "stop_instance" | "restart_instance" | "freeze_instance"
        | "unfreeze_instance" => {
            let name = result["name"]
                .as_str()
                .context("state receipt is missing instance name")?;
            let expected = result["state"]
                .as_str()
                .context("state receipt is missing target state")?;
            anyhow::ensure!(
                named(name).is_some_and(|instance| instance.status == expected),
                "instance state differs from provider receipt"
            );
        }
        "add_device" => {
            let input: AddDeviceInput = serde_json::from_value(args.clone())?;
            let instance = named(&input.instance_name).context("device owner is absent")?;
            anyhow::ensure!(
                instance.devices.iter().any(|device| {
                    device.name == input.device_name
                        && device.device.to_incus_map() == input.device.to_incus_map()
                }),
                "device differs from provider readback"
            );
        }
        "update_device" => {
            let input: UpdateDeviceInput = serde_json::from_value(args.clone())?;
            let instance = named(&input.instance_name).context("device owner is absent")?;
            anyhow::ensure!(
                instance.devices.iter().any(|device| {
                    device.name == input.device_name
                        && device.device.to_incus_map() == input.device.to_incus_map()
                }),
                "device differs from provider readback"
            );
        }
        "remove_device" => {
            let input: RemoveDeviceInput = serde_json::from_value(args.clone())?;
            let instance = named(&input.instance_name).context("device owner is absent")?;
            anyhow::ensure!(
                instance
                    .devices
                    .iter()
                    .all(|device| device.name != input.device_name),
                "removed device remains present"
            );
        }
        _ => anyhow::bail!("method has no represented Incus state mutation"),
    }
    Ok(())
}

/// Dispatch the admitted plugin call. The canonical gate owns SID1 and exact
/// capability validation; this backend never mints or reconstructs identity.
pub async fn dispatch_incus_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    dispatch_incus_with_api(&IncusApi::local(), method, args).await
}

async fn dispatch_incus_with_api(
    api: &IncusApi,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match method {
        "create_instance" => {
            anyhow::bail!("native creation requires the durable MutationEngine allocation owner")
        }
        "modify_instance" => {
            let input: ModifyInstanceInput = serde_json::from_value(args.clone())
                .context("invalid modify_instance arguments")?;
            instance_path(&input.name)?;
            if let Some(config) = &input.config {
                validate_config(config)?;
            }
            if let Some(devices) = &input.devices {
                for (name, device) in devices {
                    validate_segment(name, "device name")?;
                    let device_map = device
                        .iter()
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect::<BTreeMap<_, _>>();
                    let parsed = Device::from_incus_map(&device_map)
                        .context("invalid Incus device definition")?;
                    anyhow::ensure!(
                        parsed.to_incus_map() == device_map,
                        "Incus device '{name}' contains fields the sealed typed contract cannot preserve"
                    );
                }
            }
            let (mut current, etag) = api.instance(&input.name).await?;
            let mut changes = Vec::new();
            if let Some(config) = input.config {
                let target = current["config"]
                    .as_object_mut()
                    .context("Incus config must be an object")?;
                for (key, value) in config {
                    if target.get(&key) != Some(&serde_json::Value::String(value.clone())) {
                        target.insert(key.clone(), value.into());
                        changes.push(format!("Updated config '{key}'"));
                    }
                }
            }
            if let Some(devices) = input.devices {
                let target = current["devices"]
                    .as_object_mut()
                    .context("Incus devices must be an object")?;
                for (key, value) in devices {
                    let value = serde_json::to_value(value)?;
                    if target.get(&key) != Some(&value) {
                        target.insert(key.clone(), value);
                        changes.push(format!("Updated device '{key}'"));
                    }
                }
            }
            if !changes.is_empty() {
                api.update(&input.name, current, &etag).await?;
            }
            Ok(serde_json::to_value(ModifyInstanceOutput {
                name: input.name,
                updated: !changes.is_empty(),
                changes,
            })?)
        }
        "delete_instance" => {
            let input: DeleteInstanceInput = serde_json::from_value(args.clone())
                .context("invalid delete_instance arguments")?;
            let response = api.delete(&input.name).await?;
            Ok(serde_json::to_value(DeleteInstanceOutput {
                name: input.name,
                deleted: true,
                response,
            })?)
        }
        "start_instance" | "stop_instance" | "restart_instance" | "freeze_instance"
        | "unfreeze_instance" => {
            let (name, force) = match method {
                "start_instance" => (
                    serde_json::from_value::<StartInstanceInput>(args.clone())
                        .context("invalid start_instance arguments")?
                        .name,
                    false,
                ),
                "stop_instance" => {
                    let input = serde_json::from_value::<StopInstanceInput>(args.clone())
                        .context("invalid stop_instance arguments")?;
                    (input.name, input.force.unwrap_or(false))
                }
                "restart_instance" => {
                    let input = serde_json::from_value::<RestartInstanceInput>(args.clone())
                        .context("invalid restart_instance arguments")?;
                    (input.name, input.force.unwrap_or(false))
                }
                "freeze_instance" => (
                    serde_json::from_value::<FreezeInstanceInput>(args.clone())
                        .context("invalid freeze_instance arguments")?
                        .name,
                    false,
                ),
                _ => (
                    serde_json::from_value::<UnfreezeInstanceInput>(args.clone())
                        .context("invalid unfreeze_instance arguments")?
                        .name,
                    false,
                ),
            };
            let action = match method {
                "start_instance" => "start",
                "stop_instance" => "stop",
                "restart_instance" => "restart",
                "freeze_instance" => "freeze",
                _ => "unfreeze",
            };
            let state = match method {
                "start_instance" | "restart_instance" | "unfreeze_instance" => "Running",
                "freeze_instance" => "Frozen",
                _ => "Stopped",
            };
            let body = serde_json::json!({"action": action, "force": force, "timeout": 120});
            let path = format!("{}/state", instance_path(&name)?);
            let response = api
                .call("PUT", &path, Some(&body.to_string()), None)
                .await?;
            Ok(serde_json::to_value(InstanceStateOutput {
                name,
                state: state.to_string(),
                changed: true,
                response,
            })?)
        }
        "snapshot_instance" => {
            let input: SnapshotInstanceInput = serde_json::from_value(args.clone())
                .context("invalid snapshot_instance arguments")?;
            validate_segment(&input.snapshot_name, "snapshot name")?;
            let body = serde_json::json!({"name": input.snapshot_name});
            let response = api
                .call(
                    "POST",
                    &format!("{}/snapshots", instance_path(&input.name)?),
                    Some(&body.to_string()),
                    None,
                )
                .await?;
            Ok(serde_json::to_value(SnapshotInstanceOutput {
                name: input.name,
                snapshot_name: input.snapshot_name,
                created: true,
                response,
            })?)
        }
        "exec_instance" => {
            let input: ExecInstanceInput =
                serde_json::from_value(args.clone()).context("invalid exec_instance arguments")?;
            let path = instance_path(&input.name)?;
            anyhow::ensure!(
                input.command.first().is_some_and(|value| !value.is_empty()),
                "Incus exec requires a nonempty command"
            );
            anyhow::ensure!(
                input.command.iter().all(|value| !value.contains('\0')),
                "Incus exec arguments must not contain NUL"
            );
            let body = serde_json::json!({
                "command": input.command, "wait-for-websocket": false,
                "interactive": false, "record-output": true
            });
            let response = api
                .call(
                    "POST",
                    &format!("{path}/exec"),
                    Some(&body.to_string()),
                    None,
                )
                .await?;
            let exit_code = response["return"]
                .as_i64()
                .context("Incus exec completed without an exit code")?;
            let stdout = api
                .exec_output(&input.name, response["output"].get("1"))
                .await?;
            let stderr = api
                .exec_output(&input.name, response["output"].get("2"))
                .await?;
            Ok(serde_json::to_value(ExecInstanceOutput {
                name: input.name,
                completed: true,
                exit_code,
                stdout,
                stderr,
                response,
            })?)
        }
        "add_device" | "update_device" | "remove_device" => {
            let (name, device_name, device) = if method == "remove_device" {
                let input: RemoveDeviceInput = serde_json::from_value(args.clone())
                    .context("invalid remove_device arguments")?;
                (input.instance_name, input.device_name, None)
            } else {
                let input: UpdateDeviceInput = serde_json::from_value(args.clone())
                    .context("invalid device mutation arguments")?;
                (
                    input.instance_name,
                    input.device_name,
                    Some(serde_json::to_value(input.device.to_incus_map())?),
                )
            };
            instance_path(&name)?;
            validate_segment(&device_name, "device name")?;
            let (mut current, etag) = api.instance(&name).await?;
            let devices = current["devices"]
                .as_object_mut()
                .context("Incus devices must be an object")?;
            let previous = devices.get(&device_name);
            if method == "add_device" {
                anyhow::ensure!(
                    previous.is_none(),
                    "Incus device '{device_name}' already exists; use update_device"
                );
            } else if method == "update_device" {
                anyhow::ensure!(
                    previous.is_some(),
                    "Incus device '{device_name}' does not exist; use add_device"
                );
            }
            let changed = previous != device.as_ref();
            match device {
                Some(device) => {
                    devices.insert(device_name.clone(), device);
                }
                None => {
                    devices.remove(&device_name);
                }
            }
            let response = if changed {
                api.update(&name, current, &etag).await?
            } else {
                serde_json::Value::Null
            };
            Ok(serde_json::to_value(DeviceMutationOutput {
                instance_name: name,
                device_name,
                changed,
                response,
            })?)
        }
        _ => anyhow::bail!(
            "unknown Incus method '{}'; no canonical backend dispatch",
            method
        ),
    }
}

pub(crate) fn incus_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(IncusState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "incus",
        "3.1.0",
        "Incus instance management",
        &root,
    );
    schema.example = Some(json!({
        "instances": [
            {
                "name": "privacy-user-123",
                "status": "Running",
                "type": "container",
                "image": "images:debian/13",
                "storage_pool": "registration",
                "profiles": ["default"],
                "config": { "limits.cpu": "2" },
                "devices": [
                    {
                        "name": "eth0",
                        "device": {
                            "type": "nic",
                            "nictype": "bridged",
                            "parent": "ovsbr0"
                        }
                    }
                ]
            }
        ]
    }));
    let mut methods = std::collections::HashMap::new();
    methods.insert(
        "reconcile_creation".into(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ReconcileNativeCreationInput,
            CreateInstanceOutput,
        >(
            "reconcile_creation",
            op_state_store::SideEffect::Mutation,
            true,
            "cap.service.incus.instance.create@v1",
            "mut.service.incus.instance.reconcile-creation@v1",
        ),
    );
    methods.insert(
        "create_instance".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            CreateInstanceInput,
            CreateInstanceOutput,
        >(
            "create_instance",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.instance.create@v1",
            "mut.service.incus.instance.create@v1",
        ),
    );
    methods.insert(
        "modify_instance".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ModifyInstanceInput,
            ModifyInstanceOutput,
        >(
            "modify_instance",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.instance.modify@v1",
            "mut.service.incus.instance.modify@v1",
        ),
    );
    methods.insert(
        "delete_instance".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DeleteInstanceInput,
            DeleteInstanceOutput,
        >(
            "delete_instance",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.instance.delete@v1",
            "mut.service.incus.instance.delete@v1",
        ),
    );
    methods.insert(
        "start_instance".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            StartInstanceInput,
            InstanceStateOutput,
        >(
            "start_instance",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.instance.start@v1",
            "mut.service.incus.instance.start@v1",
        ),
    );
    methods.insert(
        "stop_instance".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            StopInstanceInput,
            InstanceStateOutput,
        >(
            "stop_instance",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.instance.stop@v1",
            "mut.service.incus.instance.stop@v1",
        ),
    );
    methods.insert(
        "restart_instance".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RestartInstanceInput,
            InstanceStateOutput,
        >(
            "restart_instance",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.instance.restart@v1",
            "mut.service.incus.instance.restart@v1",
        ),
    );
    methods.insert(
        "freeze_instance".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            FreezeInstanceInput,
            InstanceStateOutput,
        >(
            "freeze_instance",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.instance.freeze@v1",
            "mut.service.incus.instance.freeze@v1",
        ),
    );
    methods.insert(
        "unfreeze_instance".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            UnfreezeInstanceInput,
            InstanceStateOutput,
        >(
            "unfreeze_instance",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.instance.unfreeze@v1",
            "mut.service.incus.instance.unfreeze@v1",
        ),
    );
    methods.insert(
        "snapshot_instance".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SnapshotInstanceInput,
            SnapshotInstanceOutput,
        >(
            "snapshot_instance",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.instance.snapshot@v1",
            "mut.service.incus.instance.snapshot@v1",
        ),
    );
    methods.insert(
        "exec_instance".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ExecInstanceInput,
            ExecInstanceOutput,
        >(
            "exec_instance",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.instance.exec@v1",
            "mut.service.incus.instance.exec@v1",
        ),
    );
    methods.insert(
        "add_device".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AddDeviceInput,
            DeviceMutationOutput,
        >(
            "add_device",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.device.add@v1",
            "mut.service.incus.device.add@v1",
        ),
    );
    methods.insert(
        "remove_device".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RemoveDeviceInput,
            DeviceMutationOutput,
        >(
            "remove_device",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.device.remove@v1",
            "mut.service.incus.device.remove@v1",
        ),
    );
    methods.insert(
        "update_device".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            UpdateDeviceInput,
            DeviceMutationOutput,
        >(
            "update_device",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.service.incus.device.update@v1",
            "mut.service.incus.device.update@v1",
        ),
    );
    schema = schema.with_methods(methods);
    schema.capabilities.insert(
        "cap.service.incus.instance.create@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.instance.create@v1".to_string(),
            description: "Grants: create_instance.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.instance.modify@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.instance.modify@v1".to_string(),
            description: "Grants: modify_instance.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.instance.delete@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.instance.delete@v1".to_string(),
            description: "Grants: delete_instance.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.instance.start@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.instance.start@v1".to_string(),
            description: "Grants: start_instance.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.instance.stop@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.instance.stop@v1".to_string(),
            description: "Grants: stop_instance.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.instance.restart@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.instance.restart@v1".to_string(),
            description: "Grants: restart_instance.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.instance.freeze@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.instance.freeze@v1".to_string(),
            description: "Grants: freeze_instance.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.instance.unfreeze@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.instance.unfreeze@v1".to_string(),
            description: "Grants: unfreeze_instance.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.instance.snapshot@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.instance.snapshot@v1".to_string(),
            description: "Grants: snapshot_instance.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.instance.exec@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.instance.exec@v1".to_string(),
            description: "Grants: exec_instance.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.device.add@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.device.add@v1".to_string(),
            description: "Grants: add_device.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.device.remove@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.device.remove@v1".to_string(),
            description: "Grants: remove_device.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.incus.device.update@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.incus.device.update@v1".to_string(),
            description: "Grants: update_device.".to_string(),
        },
    );

    // Shared topology omits instance names, profiles, config, devices, image
    // references, storage, and timestamps. In particular it cannot identify
    // private identity-session containers.
    schema.public_state.paths = vec![
        "/instances/*/status".to_string(),
        "/instances/*/type".to_string(),
        "/instances/*/architecture".to_string(),
        "/instances/*/ephemeral".to_string(),
        "/instances/*/stateful".to_string(),
        "/instances/*/location".to_string(),
    ];

    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("incus", |_ctx| std::sync::Arc::new(IncusPlugin::new()))
}

#[cfg(test)]
mod transport_tests {
    use super::IncusPlugin;
    use futures::SinkExt;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;
    use tokio_tungstenite::tungstenite::Message;

    #[tokio::test]
    async fn native_init_pid_requires_a_current_running_positive_pid() -> anyhow::Result<()> {
        for (metadata, clustered, expected) in [
            (
                serde_json::json!({"status":"Running","status_code":103,"pid":42}),
                false,
                Some(42),
            ),
            (
                serde_json::json!({"status":"Stopped","status_code":102,"pid":42}),
                false,
                None,
            ),
            (
                serde_json::json!({"status":"Running","status_code":103,"pid":0}),
                false,
                None,
            ),
            (
                serde_json::json!({"status":"Running","status_code":103,"pid":-1}),
                false,
                None,
            ),
            (
                serde_json::json!({"status":"Running","status_code":103}),
                false,
                None,
            ),
            (
                serde_json::json!({"status":"Running","status_code":103,"pid":42}),
                true,
                None,
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let socket = directory.path().join("incus.sock");
            let listener = UnixListener::bind(&socket)?;
            let server = tokio::spawn(async move {
                let mut steps = vec![(
                    "/1.0",
                    serde_json::json!({"environment":{"server_clustered":clustered}}),
                )];
                if !clustered {
                    steps.push(("/1.0/instances/Chatbot3tched/state", metadata));
                }
                for (path, metadata) in steps {
                    let (mut stream, _) = listener.accept().await?;
                    let mut bytes = Vec::new();
                    while !bytes.ends_with(b"\r\n\r\n") {
                        bytes.push(stream.read_u8().await?);
                        anyhow::ensure!(bytes.len() < 8192, "fixture headers exceeded bound");
                    }
                    let request = String::from_utf8(bytes)?;
                    anyhow::ensure!(
                        request.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
                        "native PID request must use only the fixed local read paths"
                    );
                    let body = sync(metadata).to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(response.as_bytes()).await?;
                }
                anyhow::Ok(())
            });
            let backend = super::IncusRootRepairBackend::on_socket(socket);
            assert_eq!(
                backend.instance_init_pid("Chatbot3tched").await.ok(),
                expected
            );
            server.await??;
        }
        Ok(())
    }

    async fn request_with_response(response: &[u8], deadline: Duration) -> anyhow::Result<Vec<u8>> {
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("incus.sock");
        let listener = UnixListener::bind(&socket)?;
        let payload = response.to_vec();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await?);
                anyhow::ensure!(request.len() <= 8192, "test request header too large");
            }
            stream.write_all(&payload).await?;
            if !payload.windows(5).any(|window| window == b"0\r\n\r\n") {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            anyhow::Ok(())
        });
        let result =
            IncusPlugin::incus_request_on_socket(&socket, deadline, "GET", "/1.0", None).await;
        server.abort();
        let _ = server.await;
        result
    }

    #[tokio::test]
    async fn accepts_chunked_json() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            .iter()
            .chain(b"8\r\n{\"ok\":1}\r\n0\r\n\r\n")
            .copied()
            .collect::<Vec<_>>();
        let body = request_with_response(&response, Duration::from_secs(1))
            .await
            .expect("chunked response should succeed");
        assert_eq!(body, br#"{"ok":1}"#);
    }

    #[tokio::test]
    async fn rejects_truncated_chunked_response() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
        assert!(
            request_with_response(response, Duration::from_secs(1))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rejects_truncated_content_length_response() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi";
        assert!(
            request_with_response(response, Duration::from_secs(1))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rejects_oversized_content_length_before_body() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\n\r\n";
        let error = request_with_response(response, Duration::from_secs(1))
            .await
            .expect_err("oversized response must be rejected");
        assert!(error.to_string().contains("size limit"));
    }

    #[tokio::test]
    async fn does_not_follow_redirects() {
        let response =
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n";
        let error = request_with_response(response, Duration::from_secs(1))
            .await
            .expect_err("redirect response must be rejected");
        assert!(error.to_string().contains("HTTP 302"));
    }

    #[tokio::test]
    async fn rejects_http_500() {
        let response = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
        let error = request_with_response(response, Duration::from_secs(1))
            .await
            .expect_err("HTTP 500 must be rejected");
        assert!(error.to_string().contains("HTTP 500"));
    }

    #[tokio::test]
    async fn timeout_rejects_incomplete_response() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe";
        assert!(
            request_with_response(response, Duration::from_millis(30))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn dispatch_rejects_unknown_and_malformed_calls_before_transport() {
        let malformed =
            super::dispatch_incus_method("start_instance", &serde_json::json!({"name": 42}))
                .await
                .expect_err("typed input must reject non-string names");
        assert!(
            malformed
                .to_string()
                .contains("invalid start_instance arguments")
        );

        let unknown = super::dispatch_incus_method("not_declared", &serde_json::json!({}))
            .await
            .expect_err("undeclared methods must not reach a backend");
        assert!(unknown.to_string().contains("unknown Incus method"));
    }

    #[test]
    fn dedicated_outputs_are_non_ack_contracts() {
        let output = super::InstanceStateOutput {
            name: "demo".into(),
            state: "Running".into(),
            changed: true,
            response: serde_json::json!({"status": "Success"}),
        };
        let value = serde_json::to_value(output).expect("typed output serializes");
        assert_eq!(value["state"], "Running");
        assert_eq!(value["changed"], true);
        assert!(value.get("success").is_none());
    }

    struct Step {
        method: &'static str,
        path: String,
        body: Option<serde_json::Value>,
        if_match: Option<&'static str>,
        status: u16,
        response: String,
        etag: Option<&'static str>,
    }

    impl Step {
        fn json(
            method: &'static str,
            path: &str,
            body: Option<serde_json::Value>,
            response: serde_json::Value,
        ) -> Self {
            Self {
                method,
                path: path.into(),
                body,
                if_match: None,
                status: 200,
                response: response.to_string(),
                etag: None,
            }
        }
    }

    fn sync(metadata: serde_json::Value) -> serde_json::Value {
        serde_json::json!({"type": "sync", "status": "Success", "status_code": 200, "error": "", "metadata": metadata})
    }

    fn asynchronous() -> serde_json::Value {
        serde_json::json!({
            "type": "async", "status": "Operation created", "status_code": 100, "error": "",
            "operation": "/1.0/operations/12345678-1234-1234-1234-123456789abc"
        })
    }

    fn finished(metadata: serde_json::Value) -> Step {
        Step::json(
            "GET",
            "/1.0/operations/12345678-1234-1234-1234-123456789abc/wait?timeout=120",
            None,
            sync(
                serde_json::json!({"status": "Success", "status_code": 200, "err": "", "metadata": metadata}),
            ),
        )
    }

    /// Exercise the real bounded reqwest Unix transport and the full method
    /// dispatcher. No environment override or live Incus socket is consulted.
    async fn dispatch_fixture_receipt(
        method: &str,
        args: serde_json::Value,
        steps: Vec<Step>,
        observed: bool,
    ) -> anyhow::Result<super::IncusMethodObservation> {
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("incus.sock");
        let listener = UnixListener::bind(&socket)?;
        let server = tokio::spawn(async move {
            for step in steps {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(stream.read_u8().await?);
                    anyhow::ensure!(header.len() <= 8192, "fixture request headers too large");
                }
                let header = String::from_utf8(header)?;
                let mut lines = header.split("\r\n");
                anyhow::ensure!(
                    lines.next()
                        == Some(format!("{} {} HTTP/1.1", step.method, step.path).as_str()),
                    "unexpected request: {header}"
                );
                let headers: std::collections::HashMap<_, _> = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_string()))
                    .collect();
                anyhow::ensure!(
                    headers.get("if-match").map(String::as_str) == step.if_match,
                    "wrong or absent If-Match header"
                );
                let length = headers
                    .get("content-length")
                    .map(|value| value.parse::<usize>())
                    .transpose()?
                    .unwrap_or(0);
                anyhow::ensure!(length <= 65536, "fixture request body too large");
                let mut bytes = vec![0; length];
                stream.read_exact(&mut bytes).await?;
                let body = if bytes.is_empty() {
                    None
                } else {
                    Some(serde_json::from_slice::<serde_json::Value>(&bytes)?)
                };
                anyhow::ensure!(
                    body == step.body,
                    "unexpected body: {body:?}, expected {:?}",
                    step.body
                );
                let etag = step
                    .etag
                    .map(|value| format!("ETag: {value}\r\n"))
                    .unwrap_or_default();
                let response = format!(
                    "HTTP/1.1 {} Fixture\r\nContent-Type: application/json\r\n{etag}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    step.status,
                    step.response.len(),
                    step.response
                );
                stream.write_all(response.as_bytes()).await?;
            }
            anyhow::Ok(())
        });
        let api = super::IncusApi {
            socket,
            deadline: Duration::from_secs(2),
        };
        let result = if observed {
            super::dispatch_incus_with_api_observed(&api, method, &args).await
        } else {
            super::dispatch_incus_with_api(&api, method, &args)
                .await
                .map(|result| super::IncusMethodObservation {
                    result,
                    state: None,
                })
        };
        server.await??;
        result
    }

    async fn dispatch_fixture(
        method: &str,
        args: serde_json::Value,
        steps: Vec<Step>,
    ) -> anyhow::Result<serde_json::Value> {
        Ok(dispatch_fixture_receipt(method, args, steps, false)
            .await?
            .result)
    }

    async fn dispatch_observed_fixture(
        method: &str,
        args: serde_json::Value,
        steps: Vec<Step>,
    ) -> anyhow::Result<super::IncusMethodObservation> {
        dispatch_fixture_receipt(method, args, steps, true).await
    }

    #[tokio::test]
    async fn lifecycle_methods_send_native_actions_and_await_completion() {
        for (method, action, force, expected) in [
            ("start_instance", "start", false, "Running"),
            ("stop_instance", "stop", true, "Stopped"),
            ("restart_instance", "restart", true, "Running"),
            ("freeze_instance", "freeze", false, "Frozen"),
            ("unfreeze_instance", "unfreeze", false, "Running"),
        ] {
            let result = dispatch_fixture(
                method,
                serde_json::json!({"name": "demo", "force": force}),
                vec![
                    Step::json(
                        "PUT",
                        "/1.0/instances/demo/state",
                        Some(serde_json::json!({"action": action, "force": force, "timeout": 120})),
                        asynchronous(),
                    ),
                    finished(serde_json::json!({})),
                ],
            )
            .await
            .expect("native lifecycle operation completes");
            assert_eq!(result["state"], expected);
            assert_eq!(result["changed"], true);
        }
    }

    #[tokio::test]
    async fn represented_mutation_returns_complete_sorted_native_readback() {
        let observed = dispatch_observed_fixture(
            "start_instance",
            serde_json::json!({"name": "demo"}),
            vec![
                Step::json(
                    "PUT",
                    "/1.0/instances/demo/state",
                    Some(serde_json::json!({
                        "action": "start", "force": false, "timeout": 120
                    })),
                    asynchronous(),
                ),
                finished(serde_json::json!({})),
                default_project_snapshot(vec![
                    observed_instance("zeta", "Stopped", 102),
                    observed_instance("demo", "Running", 103),
                ]),
            ],
        )
        .await
        .expect("completed mutation has an authoritative readback");
        assert_eq!(observed.result["state"], "Running");
        let state = observed
            .state
            .expect("represented mutation publishes state");
        assert_eq!(state.instances.len(), 2);
        assert_eq!(state.instances[0].name, "demo");
        assert_eq!(state.instances[0].status, "Running");
        assert_eq!(state.instances[0].devices[0].name, "root");
        assert_eq!(state.instances[0].project.as_deref(), Some("default"));
        assert_eq!(state.instances[0].location.as_deref(), Some("none"));
        assert_eq!(state.instances[1].name, "zeta");
    }

    #[tokio::test]
    async fn snapshot_method_does_not_fabricate_unmodeled_state() {
        let observed = dispatch_observed_fixture(
            "snapshot_instance",
            serde_json::json!({"name": "demo", "snapshot_name": "before"}),
            vec![
                Step::json(
                    "POST",
                    "/1.0/instances/demo/snapshots",
                    Some(serde_json::json!({"name": "before"})),
                    asynchronous(),
                ),
                finished(serde_json::json!({})),
            ],
        )
        .await
        .expect("snapshot operation completes");
        assert_eq!(observed.result["created"], true);
        assert!(observed.state.is_none());
    }

    #[tokio::test]
    async fn completed_mutation_with_failed_readback_is_an_honest_error() {
        let mut failed_readback = default_project_snapshot(Vec::new());
        failed_readback.status = 500;
        failed_readback.response = serde_json::json!({
            "type": "error", "status_code": 500, "error": "inventory unavailable"
        })
        .to_string();
        let error = dispatch_observed_fixture(
            "start_instance",
            serde_json::json!({"name": "demo"}),
            vec![
                Step::json(
                    "PUT",
                    "/1.0/instances/demo/state",
                    Some(serde_json::json!({
                        "action": "start", "force": false, "timeout": 120
                    })),
                    asynchronous(),
                ),
                finished(serde_json::json!({})),
                failed_readback,
            ],
        )
        .await
        .expect_err("native completion without readback cannot be success");
        let message = format!("{error:#}");
        assert!(message.contains("completed"));
        assert!(message.contains("reconciliation is required"));
        assert!(message.contains("inventory unavailable"));
    }

    #[test]
    fn snapshot_parser_rejects_missing_required_and_lossy_devices() {
        let mut missing = observed_instance("demo", "Running", 103);
        missing.as_object_mut().unwrap().remove("ephemeral");
        assert!(
            IncusPlugin::parse_instance_list(serde_json::to_vec(&vec![missing]).unwrap()).is_err()
        );

        let mut lossy = observed_instance("demo", "Running", 103);
        lossy["devices"]["root"]["future.provider.key"] = "must-not-disappear".into();
        let error = IncusPlugin::parse_instance_list(serde_json::to_vec(&vec![lossy]).unwrap())
            .expect_err("unknown device data cannot be silently dropped");
        assert!(error.to_string().contains("cannot preserve"));

        let mut wrong_project = observed_instance("demo", "Running", 103);
        wrong_project["project"] = "other".into();
        assert!(
            IncusPlugin::parse_instance_list(serde_json::to_vec(&vec![wrong_project]).unwrap())
                .is_err()
        );
    }

    #[test]
    fn individual_native_instance_conversion_preserves_device_maps_and_uuid() {
        let mut native = observed_instance("Chatbot3tched", "Running", 103);
        native["config"]["volatile.uuid"] = "4dece3a4-d987-44a0-b8b5-d7cb27211ed0".into();
        native.as_object_mut().unwrap().remove("project");
        let typed = IncusPlugin::instance_from_native_metadata(native.clone()).unwrap();
        assert_eq!(typed.name, "Chatbot3tched");
        assert_eq!(typed.project.as_deref(), Some("default"));
        assert_eq!(
            typed
                .config
                .as_ref()
                .unwrap()
                .get("volatile.uuid")
                .map(String::as_str),
            Some("4dece3a4-d987-44a0-b8b5-d7cb27211ed0")
        );
        assert_eq!(
            typed.devices.len(),
            native["devices"].as_object().unwrap().len()
        );
        native["devices"]["root"]["future.provider.key"] = "must-not-disappear".into();
        assert!(IncusPlugin::instance_from_native_metadata(native).is_err());
    }

    #[tokio::test]
    async fn create_sends_type_restrictions_and_root_device_in_one_native_operation() {
        let args = serde_json::json!({
            "name": "demo", "instance_type": "virtual-machine", "image": "images:debian/12",
            "profiles": [], "config": {"security.nesting": "false"},
            "devices": [{"name": "root", "device": {"type": "disk", "path": "/", "pool": "default"}}]
        });
        let body = serde_json::json!({
            "name": "demo", "type": "virtual-machine",
            "source": {"type": "image", "alias": "debian/12", "mode": "pull", "protocol": "simplestreams", "server": "https://images.linuxcontainers.org"},
            "profiles": [], "config": {"security.nesting": "false"},
            "devices": {"root": {"type": "disk", "path": "/", "pool": "default"}}
        });
        let result = dispatch_fixture(
            "create_instance",
            args,
            vec![
                Step::json("POST", "/1.0/instances", Some(body), asynchronous()),
                finished(serde_json::json!({})),
            ],
        )
        .await
        .expect("complete native creation");
        assert_eq!(result["created"], true);
    }

    fn native_instance() -> serde_json::Value {
        serde_json::json!({
            "name": "demo", "status": "Stopped", "status_code": 102, "type": "container",
            "architecture": "x86_64", "description": "retained", "ephemeral": false, "profiles": ["default"],
            "config": {"limits.cpu": "2", "user.keep": "unchanged", "volatile.base_image": "provider-owned"},
            "devices": {
                "root": {"type": "disk", "path": "/", "pool": "default"},
                "future": {"type": "future-provider-type", "custom": "must-survive"}
            },
            "expanded_devices": {"read-only": {"type": "none"}},
            "created_at": "2026-09-13T00:00:00Z"
        })
    }

    fn observed_instance(name: &str, status: &str, status_code: i64) -> serde_json::Value {
        serde_json::json!({
            "name": name, "status": status, "status_code": status_code, "type": "container",
            "architecture": "x86_64", "description": "fixture", "ephemeral": false,
            "stateful": false, "profiles": ["default"], "config": {"limits.cpu": "2"},
            "devices": {"root": {"type": "disk", "path": "/", "pool": "default"}},
            "expanded_config": {"limits.cpu": "2"},
            "expanded_devices": {"root": {"type": "disk", "path": "/", "pool": "default"}},
            "created_at": "2026-09-13T00:00:00Z", "last_used_at": "2026-09-13T00:00:00Z",
            "location": "none", "project": "default"
        })
    }

    fn default_project_snapshot(instances: Vec<serde_json::Value>) -> Step {
        Step::json(
            "GET",
            "/1.0/instances?recursion=1&project=default",
            None,
            sync(serde_json::Value::Array(instances)),
        )
    }

    async fn accept_snapshot_request(
        listener: &UnixListener,
        instances: Vec<serde_json::Value>,
    ) -> anyhow::Result<()> {
        let (mut stream, _) = listener.accept().await?;
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await?);
            anyhow::ensure!(header.len() <= 8192, "fixture request headers too large");
        }
        let header = String::from_utf8(header)?;
        anyhow::ensure!(
            header.starts_with("GET /1.0/instances?recursion=1&project=default HTTP/1.1\r\n"),
            "unexpected snapshot request: {header}"
        );
        let body = sync(serde_json::Value::Array(instances)).to_string();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
        Ok(())
    }

    fn lifecycle(action: &str, name: &str) -> Message {
        Message::Text(
            serde_json::json!({
                "type": "lifecycle",
                "timestamp": "2026-09-13T00:00:00Z",
                "metadata": {
                    "action": action,
                    "source": format!("/1.0/instances/{name}"),
                    "context": {},
                    "name": name,
                    "project": "default"
                },
                "location": "none",
                "project": "default"
            })
            .to_string(),
        )
    }

    // Tungstenite requires its concrete HTTP error response in this callback.
    #[allow(clippy::result_large_err)]
    async fn accept_event_subscription(
        listener: &UnixListener,
    ) -> anyhow::Result<tokio_tungstenite::WebSocketStream<tokio::net::UnixStream>> {
        let (stream, _) = listener.accept().await?;
        let websocket = tokio_tungstenite::accept_hdr_async(
            stream,
            |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
             response: tokio_tungstenite::tungstenite::handshake::server::Response| {
                assert_eq!(
                    request.uri().to_string(),
                    super::INCUS_LIFECYCLE_EVENTS_PATH
                );
                Ok(response)
            },
        )
        .await?;
        Ok(websocket)
    }

    #[tokio::test]
    async fn lifecycle_subscription_precedes_snapshot_and_events_replace_complete_root() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("incus.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let mut events = accept_event_subscription(&listener).await?;
            accept_snapshot_request(&listener, vec![observed_instance("parent", "Running", 103)])
                .await?;
            events.send(lifecycle("instance-created", "child")).await?;
            accept_snapshot_request(
                &listener,
                vec![
                    observed_instance("parent", "Running", 103),
                    observed_instance("child", "Stopped", 102),
                ],
            )
            .await?;
            events.send(lifecycle("instance-deleted", "child")).await?;
            accept_snapshot_request(&listener, vec![observed_instance("parent", "Running", 103)])
                .await?;
            anyhow::Ok(())
        });

        let mut observer = super::IncusLifecycleObserver::connect_on_socket(socket)
            .await
            .expect("subscribe before snapshot");
        let initial = observer.default_project_state().await.unwrap();
        assert_eq!(initial.instances.len(), 1);
        observer.wait_for_lifecycle().await.unwrap();
        let after_add = observer.default_project_state().await.unwrap();
        assert_eq!(
            after_add
                .instances
                .iter()
                .map(|instance| instance.name.as_str())
                .collect::<Vec<_>>(),
            ["child", "parent"]
        );
        observer.wait_for_lifecycle().await.unwrap();
        let after_delete = observer.default_project_state().await.unwrap();
        assert_eq!(after_delete.instances.len(), 1);
        assert_eq!(after_delete.instances[0].name, "parent");
        server.await.unwrap().unwrap();
    }

    async fn rejected_event_retains_initial_state(message: Message) -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("incus.sock");
        let listener = UnixListener::bind(&socket)?;
        let server = tokio::spawn(async move {
            let mut events = accept_event_subscription(&listener).await?;
            accept_snapshot_request(
                &listener,
                vec![observed_instance("retained", "Running", 103)],
            )
            .await?;
            // The client may close immediately on a capacity/protocol error;
            // either successful delivery or that peer close is expected here.
            let _ = events.send(message).await;
            anyhow::Ok(())
        });
        let mut observer = super::IncusLifecycleObserver::connect_on_socket(socket).await?;
        let retained = observer.default_project_state().await?;
        anyhow::ensure!(observer.wait_for_lifecycle().await.is_err());
        anyhow::ensure!(retained.instances[0].name == "retained");
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn malformed_and_oversized_events_do_not_replace_the_last_snapshot() {
        rejected_event_retains_initial_state(Message::Text("not-json".into()))
            .await
            .unwrap();
        rejected_event_retains_initial_state(Message::Text(
            "x".repeat(super::INCUS_EVENT_MESSAGE_LIMIT + 1),
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn closed_event_transport_does_not_replace_the_last_snapshot() {
        rejected_event_retains_initial_state(Message::Close(None))
            .await
            .unwrap();
    }

    fn instance_read() -> Step {
        let mut step = Step::json("GET", "/1.0/instances/demo", None, sync(native_instance()));
        step.etag = Some("\"revision-1\"");
        step
    }

    fn writable_instance() -> serde_json::Value {
        let mut instance = native_instance();
        instance.as_object_mut().unwrap().retain(|key, _| {
            matches!(
                key.as_str(),
                "architecture" | "description" | "ephemeral" | "profiles" | "config" | "devices"
            )
        });
        instance
    }

    fn instance_write(body: serde_json::Value) -> Step {
        let mut step = Step::json("PUT", "/1.0/instances/demo", Some(body), asynchronous());
        step.if_match = Some("\"revision-1\"");
        step
    }

    #[tokio::test]
    async fn modify_merges_updates_and_preserves_native_fields_with_etag() {
        let mut body = writable_instance();
        body["config"]["limits.cpu"] = "4".into();
        body["devices"]["root"]["pool"] = "new-pool".into();
        let result = dispatch_fixture(
            "modify_instance",
            serde_json::json!({
                "name": "demo", "config": {"limits.cpu": "4"},
                "devices": {"root": {"type": "disk", "path": "/", "pool": "new-pool"}}
            }),
            vec![
                instance_read(),
                instance_write(body),
                finished(serde_json::json!({})),
            ],
        )
        .await
        .expect("modify with optimistic concurrency");
        assert_eq!(result["updated"], true);
        assert_eq!(result["changes"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn device_methods_handle_root_and_preserve_unknown_siblings() {
        for method in ["add_device", "update_device", "remove_device"] {
            let name = if method == "add_device" {
                "extra"
            } else {
                "root"
            };
            let mut args = serde_json::json!({"instance_name": "demo", "device_name": name});
            let mut body = writable_instance();
            if method == "remove_device" {
                body["devices"].as_object_mut().unwrap().remove(name);
            } else {
                args["device"] =
                    serde_json::json!({"type": "disk", "path": "/data", "source": "/srv/data"});
                body["devices"][name] = args["device"].clone();
            }
            let result = dispatch_fixture(
                method,
                args,
                vec![
                    instance_read(),
                    instance_write(body),
                    finished(serde_json::json!({})),
                ],
            )
            .await
            .expect("device mutation");
            assert_eq!(result["changed"], true);
        }
        let duplicate = dispatch_fixture(
            "add_device",
            serde_json::json!({
                "instance_name": "demo", "device_name": "root",
                "device": {"type": "disk", "path": "/", "pool": "default"}
            }),
            vec![instance_read()],
        )
        .await
        .expect_err("add cannot replace an existing device");
        assert!(duplicate.to_string().contains("already exists"));
        let missing = dispatch_fixture(
            "update_device",
            serde_json::json!({
                "instance_name": "demo", "device_name": "missing",
                "device": {"type": "disk", "path": "/", "pool": "default"}
            }),
            vec![instance_read()],
        )
        .await
        .expect_err("update cannot create an absent device");
        assert!(missing.to_string().contains("does not exist"));
    }

    #[tokio::test]
    async fn snapshot_and_delete_wait_for_provider_completion() {
        let snapshot = dispatch_fixture(
            "snapshot_instance",
            serde_json::json!({"name": "demo", "snapshot_name": "before"}),
            vec![
                Step::json(
                    "POST",
                    "/1.0/instances/demo/snapshots",
                    Some(serde_json::json!({"name": "before"})),
                    asynchronous(),
                ),
                finished(serde_json::json!({})),
            ],
        )
        .await
        .expect("snapshot completes");
        assert_eq!(snapshot["created"], true);
        let deleted = dispatch_fixture(
            "delete_instance",
            serde_json::json!({"name": "demo"}),
            vec![
                instance_read(),
                Step::json("DELETE", "/1.0/instances/demo", None, asynchronous()),
                finished(serde_json::json!({})),
            ],
        )
        .await
        .expect("delete completes");
        assert_eq!(deleted["deleted"], true);
    }

    #[tokio::test]
    async fn exec_preserves_argv_and_returns_exit_status_and_captured_output() {
        let command = serde_json::json!(["/bin/tool", "literal;$(not-a-host-command)", ""]);
        let mut stdout = Step::json(
            "GET",
            "/1.0/instances/demo/logs/exec-output/exec-one.stdout",
            None,
            serde_json::Value::Null,
        );
        stdout.response = "hello\n".into();
        let mut stderr = Step::json(
            "GET",
            "/1.0/instances/demo/logs/exec-output/exec-one.stderr",
            None,
            serde_json::Value::Null,
        );
        stderr.response = "diagnostic\n".into();
        let result = dispatch_fixture("exec_instance", serde_json::json!({"name": "demo", "command": command}), vec![
            Step::json("POST", "/1.0/instances/demo/exec", Some(serde_json::json!({
                "command": command, "wait-for-websocket": false, "interactive": false, "record-output": true
            })), asynchronous()),
            finished(serde_json::json!({"return": 7, "output": {
                "1": "/1.0/instances/demo/logs/exec-output/exec-one.stdout",
                "2": "/1.0/instances/demo/logs/exec-output/exec-one.stderr"
            }})),
            stdout, stderr,
        ]).await.expect("exec return is distinct from operation completion");
        assert_eq!(result["exit_code"], 7);
        assert_eq!(result["stdout"], "hello\n");
        assert_eq!(result["stderr"], "diagnostic\n");
    }

    #[tokio::test]
    async fn provider_errors_pending_operations_and_etag_conflicts_are_not_success() {
        let mut conflict = instance_write({
            let mut body = writable_instance();
            body["config"]["limits.cpu"] = "4".into();
            body
        });
        conflict.status = 412;
        conflict.response =
            serde_json::json!({"type": "error", "error": "ETag mismatch"}).to_string();
        let error = dispatch_fixture(
            "modify_instance",
            serde_json::json!({"name": "demo", "config": {"limits.cpu": "4"}}),
            vec![instance_read(), conflict],
        )
        .await
        .expect_err("concurrent changes cannot be overwritten");
        assert!(error.to_string().contains("HTTP 412"));

        for (status, code, error) in [
            ("Running", 103, ""),
            ("Failure", 400, "cannot stop instance"),
        ] {
            let wait = Step::json(
                "GET",
                "/1.0/operations/12345678-1234-1234-1234-123456789abc/wait?timeout=120",
                None,
                sync(
                    serde_json::json!({"status": status, "status_code": code, "err": error, "metadata": {}}),
                ),
            );
            let result = dispatch_fixture(
                "stop_instance",
                serde_json::json!({"name": "demo"}),
                vec![
                    Step::json(
                        "PUT",
                        "/1.0/instances/demo/state",
                        Some(serde_json::json!({"action": "stop", "force": false, "timeout": 120})),
                        asynchronous(),
                    ),
                    wait,
                ],
            )
            .await
            .expect_err("unfinished or failed operation must not acknowledge completion");
            assert!(
                result
                    .to_string()
                    .contains(if error.is_empty() { status } else { error })
            );
        }
        let error = dispatch_fixture("delete_instance", serde_json::json!({"name": "demo"}), vec![
            instance_read(),
            Step::json("DELETE", "/1.0/instances/demo", None,
                serde_json::json!({"type": "error", "status_code": 200, "status": "Success", "error": "denied", "metadata": {}}))
        ]).await.expect_err("error envelope cannot pass as success");
        assert!(error.to_string().contains("denied"));
    }

    #[tokio::test]
    async fn forced_delete_stops_first_and_accounts_for_ephemeral_deletion() {
        for ephemeral in [false, true] {
            let mut instance = native_instance();
            instance["status"] = "Running".into();
            instance["status_code"] = 101.into();
            instance["ephemeral"] = ephemeral.into();
            let mut read = Step::json("GET", "/1.0/instances/demo", None, sync(instance));
            read.etag = Some("\"revision-1\"");
            let mut steps = vec![
                read,
                Step::json(
                    "PUT",
                    "/1.0/instances/demo/state",
                    Some(serde_json::json!({"action": "stop", "force": true, "timeout": 120})),
                    asynchronous(),
                ),
                finished(serde_json::json!({})),
            ];
            if !ephemeral {
                steps.push(Step::json(
                    "DELETE",
                    "/1.0/instances/demo",
                    None,
                    asynchronous(),
                ));
                steps.push(finished(serde_json::json!({})));
            }
            let deleted = dispatch_fixture(
                "delete_instance",
                serde_json::json!({"name": "demo"}),
                steps,
            )
            .await
            .expect("force deletion completes");
            assert_eq!(deleted["deleted"], true);
        }
    }

    #[tokio::test]
    async fn invalid_names_and_inputs_never_reach_a_socket() {
        let api = super::IncusApi {
            socket: "/nonexistent/fixture.sock".into(),
            deadline: Duration::from_millis(1),
        };
        for name in [
            "",
            ".",
            "..",
            "../other",
            "demo?project=other",
            "demo%2fstate",
            "demo#ignored",
            "demo\\state",
        ] {
            let error = super::dispatch_incus_with_api(
                &api,
                "start_instance",
                &serde_json::json!({"name": name}),
            )
            .await
            .expect_err("unsafe name");
            assert!(error.to_string().contains("invalid Incus instance name"));
        }
        for args in [
            serde_json::json!({"name": "demo", "command": []}),
            serde_json::json!({"name": "demo", "command": [""]}),
            serde_json::json!({"name": "demo", "command": ["tool", "\0"]}),
        ] {
            assert!(
                super::dispatch_incus_with_api(&api, "exec_instance", &args)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("Incus exec")
            );
        }
        let error = super::dispatch_incus_with_api(
            &api,
            "modify_instance",
            &serde_json::json!({"name": "demo", "config": {"volatile.uuid": "forged"}}),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("provider-owned"));
    }

    #[tokio::test]
    async fn provider_operation_and_exec_log_paths_cannot_escape_the_target_api() {
        let mut response = asynchronous();
        response["operation"] = "/1.0/instances/other".into();
        let error = dispatch_fixture(
            "start_instance",
            serde_json::json!({"name": "demo"}),
            vec![Step::json(
                "PUT",
                "/1.0/instances/demo/state",
                Some(serde_json::json!({"action": "start", "force": false, "timeout": 120})),
                response,
            )],
        )
        .await
        .expect_err("operation URL cannot select another privileged endpoint");
        assert!(error.to_string().contains("invalid Incus operation path"));
        let error = dispatch_fixture("exec_instance", serde_json::json!({"name": "demo", "command": ["true"]}), vec![
            Step::json("POST", "/1.0/instances/demo/exec", Some(serde_json::json!({
                "command": ["true"], "wait-for-websocket": false, "interactive": false, "record-output": true
            })), asynchronous()),
            finished(serde_json::json!({"return": 0, "output": {"1": "/1.0/instances/other/logs/private"}}))
        ]).await.expect_err("output URL cannot read another instance");
        assert!(error.to_string().contains("outside the target instance"));
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "incus",
        contract_sha256: "ac34bedf59ab5237b0a16ffc2838529015ba20afa4b7ec5a7f806e26b0231210",
        annotations_json: r####"{
"group#f3ed66c4d95a815d634303424d4231ff7b95496a9ff42bb4cdfe54f7159c46a8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f3ed66c4d95a815d634303424d4231ff7b95496a9ff42bb4cdfe54f7159c46a8","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/status"]},
"group#9ce668269f6c5d950e5bf5f02195230969f9b9869f5efa1af99279217d8f086c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ce668269f6c5d950e5bf5f02195230969f9b9869f5efa1af99279217d8f086c","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/type"]},
"group#bc40967e049300fee523a4c16b9a55540eef78c1f58393c9389b03b287611e4a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bc40967e049300fee523a4c16b9a55540eef78c1f58393c9389b03b287611e4a","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/status_code"]},
"group#981c2246e78ee7aff6ea496cc674028f4645e2caf1fb7bbcc5140ee2a22828d1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"981c2246e78ee7aff6ea496cc674028f4645e2caf1fb7bbcc5140ee2a22828d1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/image"]},
"group#451ee0830b6a3bd6599a80d7d9b77d5ee204e41ea49cbe07468abef13b4895b1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"451ee0830b6a3bd6599a80d7d9b77d5ee204e41ea49cbe07468abef13b4895b1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/storage_pool"]},
"group#68e1bac3d51fbb65596a5fdfaf243db6b62b2712ed01e3b0491e9dcfda3c6f99":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_2252","chunk_sha256":"a3741fc951d67322de8dc2f2d99a3f839af9277f211238b9628a6b690f1ae36f","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"68e1bac3d51fbb65596a5fdfaf243db6b62b2712ed01e3b0491e9dcfda3c6f99","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/profiles"]},
"group#3fdbef9f982015d64ed7bc0b11602b8894d8ab5b368132801ed6ece52f9a3f2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[80,920],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"3fdbef9f982015d64ed7bc0b11602b8894d8ab5b368132801ed6ece52f9a3f2e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/description"]},
"group#2ae716f2bb7ec4c83c93e16b790804942441ebc902391126a73bc398d10eb887":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2ae716f2bb7ec4c83c93e16b790804942441ebc902391126a73bc398d10eb887","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/architecture"]},
"group#827ade830f3359af311fa464404c88d93951737bc86bd5d70ebd1eaf628465ab":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"827ade830f3359af311fa464404c88d93951737bc86bd5d70ebd1eaf628465ab","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/ephemeral"]},
"group#10ffbcfd26a8d0e1ae93dd874d9ad5b3aafc444aff1ec7fec79036edb67ee7b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"10ffbcfd26a8d0e1ae93dd874d9ad5b3aafc444aff1ec7fec79036edb67ee7b8","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/stateful"]},
"group#e77ffb4eeed350f9e1b5e2e7207996497456dd2e68ec53284da0734e1b462ddc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e77ffb4eeed350f9e1b5e2e7207996497456dd2e68ec53284da0734e1b462ddc","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/created_at"]},
"group#4ef783e59465cfde7b8979fe789387b4c959c289509bd4a02107ddefd07670e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4ef783e59465cfde7b8979fe789387b4c959c289509bd4a02107ddefd07670e8","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/last_used_at"]},
"group#1c127681c8b09b98feb7659d3c8538bb975359f81bdcfd83e59a34e3c9e680d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c127681c8b09b98feb7659d3c8538bb975359f81bdcfd83e59a34e3c9e680d3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/location"]},
"group#e8774531f0d74c728d9a73ba1efe957a30e4466d229de0e3e1be5b3cd9b16d50":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8774531f0d74c728d9a73ba1efe957a30e4466d229de0e3e1be5b3cd9b16d50","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/project"]},
"group#f065731e091dd15ea812d8df545d44573293b782d958aa87ab548e0f68ab3330":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[170,840],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f065731e091dd15ea812d8df545d44573293b782d958aa87ab548e0f68ab3330","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config"]},
"group#76aef663aa75c43d1617b844661565c85cbce228585a0c292eef5ed61ca48142":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"76aef663aa75c43d1617b844661565c85cbce228585a0c292eef5ed61ca48142","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices"]},
"group#ae96c543f5c62eb860f041e04d36dcd266721b6d67247e9e09b1e70c8320be17":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[60,950],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ae96c543f5c62eb860f041e04d36dcd266721b6d67247e9e09b1e70c8320be17","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config"]},
"group#a9e851357a30bb15d1d1c286e036eeed0b9b4cd53521f4b28d7d29c9901cce38":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9e851357a30bb15d1d1c286e036eeed0b9b4cd53521f4b28d7d29c9901cce38","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices"]},
"group#c936ae6c2156145fb4328d346af7336c1efc3a289d0d1cfd75b3f5c460cd87be":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c936ae6c2156145fb4328d346af7336c1efc3a289d0d1cfd75b3f5c460cd87be","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/name"]},
"group#5b8e1a110d35ebcb61149f1d99fe91b1195f7ef12b083844d4d8cea57ca53419":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b8e1a110d35ebcb61149f1d99fe91b1195f7ef12b083844d4d8cea57ca53419","unstructured":"unresolved","targets":["method_input:create_instance#/methods/create_instance/args/properties/operation_id"]},
"group#33f8ecf598e2ebd07400f7e00d3445bd7fdfa2960ec4329b1ad2dadf8eaf8f83":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33f8ecf598e2ebd07400f7e00d3445bd7fdfa2960ec4329b1ad2dadf8eaf8f83","unstructured":"unresolved","targets":["method_input:create_instance#/methods/create_instance/args/properties/source_mode"]},
"group#e6e4e7729a2c5a3bb0d89c7628d0d69d3f86eedea62e4387962aab6d32be8735":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e6e4e7729a2c5a3bb0d89c7628d0d69d3f86eedea62e4387962aab6d32be8735","unstructured":"no","targets":["method_input:create_instance#/methods/create_instance/args/properties/instance_type"]},
"group#bdbaab49c17327718c9ed5bb4342056d83094b72ab2ba0f36635cf386d2a10c1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[90,910],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bdbaab49c17327718c9ed5bb4342056d83094b72ab2ba0f36635cf386d2a10c1","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/image"]},
"group#f0ef6d87b94f0b2009bfe1677ac3c6c24b0af8dee72b81cb141a905c25799215":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f0ef6d87b94f0b2009bfe1677ac3c6c24b0af8dee72b81cb141a905c25799215","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/profiles"]},
"group#d96432eabc591823981ec376d03e479744b2ae4cc53a354d4d73a8fad3f8c5fc":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_46d3d1c2d1ae4f8caddc431c_structured-v2_334","chunk_sha256":"eb6416b551585ea535f5c9a7397dd216aba671e7f76ee6855ed702ed5e90adb1","source_sha256":"993e36ff992829ab3beb02e2a207a923eaf2e08b6673a27ad9ae0b1fb56e5ad7","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LI-SaaS-baseline-resolved-profile_catalog.json","version_id":"ver_46d3d1c2d1ae4f8caddc431c"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"d96432eabc591823981ec376d03e479744b2ae4cc53a354d4d73a8fad3f8c5fc","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/config"]},
"group#ed2b8eecc1e9e342fd0982b328ea9543fa2550c6aaf0b4204909f205e931cedb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed2b8eecc1e9e342fd0982b328ea9543fa2550c6aaf0b4204909f205e931cedb","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/devices"]},
"group#a879a3d7f5f726e632c9aa5fc429bd072ab56bd4d464d6d657ceb832d44f1066":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a879a3d7f5f726e632c9aa5fc429bd072ab56bd4d464d6d657ceb832d44f1066","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/name"]},
"group#c08b61193ed1cf74d076ee74247c17bcbc80bc143a370473ef7062fe7a1ce84b":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1200","chunk_sha256":"9a384c02eaae95027bad71fbe214ff5d7aced0e7fed1c2537362b3e1aae6ef0c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c08b61193ed1cf74d076ee74247c17bcbc80bc143a370473ef7062fe7a1ce84b","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/config"]},
"group#6d2be962f696dace875eb91967fb5137ba11fdb3eb503294fab6a4741c4236bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d2be962f696dace875eb91967fb5137ba11fdb3eb503294fab6a4741c4236bc","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices"]},
"group#8555bb5227974e4595707ab7dc329c04e2c7e1fff6958072226c0eb5a2384974":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8555bb5227974e4595707ab7dc329c04e2c7e1fff6958072226c0eb5a2384974","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice/properties/name","state#/fields/instances/field_type/array/object/devices/field_type/array/object/name","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/name"]},
"group#9d749c6562b8191c87184e1e5080b5223bbe42e4291d50d68b2ec1bfa6526991":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d749c6562b8191c87184e1e5080b5223bbe42e4291d50d68b2ec1bfa6526991","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice/properties/device","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device"]},
"group#4cfbf3fed32516919ca8da829e0cb7c13840016e3c4cefd100746dcbce5677b4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4cfbf3fed32516919ca8da829e0cb7c13840016e3c4cefd100746dcbce5677b4","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/nictype","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/nictype","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/nictype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/nictype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/nictype"]},
"group#0e89d9591f050b86bd874a63f27303e5c01f52a2a2c476bd564c88293d82fb6c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e89d9591f050b86bd874a63f27303e5c01f52a2a2c476bd564c88293d82fb6c","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/network","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/network","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/network"]},
"group#83fb34e6434e54aa76b7e04869c733a9d2676a563bfc1dd6d1c6573991ee4542":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83fb34e6434e54aa76b7e04869c733a9d2676a563bfc1dd6d1c6573991ee4542","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/parent","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/parent","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/parent"]},
"group#f97868986d647461eae84ca8d7077ad54d4be5b2d86dbdcb827f61e087d705e5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f97868986d647461eae84ca8d7077ad54d4be5b2d86dbdcb827f61e087d705e5","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/name","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/name","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/name"]},
"group#2597e2720447db314d9d51c8eb71cbe94cfcd461cd4434edfe06f4e7b12856c8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2597e2720447db314d9d51c8eb71cbe94cfcd461cd4434edfe06f4e7b12856c8","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/hwaddr","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/hwaddr","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/hwaddr"]},
"group#7055268a5296349235be2954c2cdec505bcdc308cf7a7729cd6cfda4b4a966a6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7055268a5296349235be2954c2cdec505bcdc308cf7a7729cd6cfda4b4a966a6","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/host_name","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/host_name","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/host_name"]},
"group#e27fc4bb8336befb0ddf2b3fb97fa03f858049aecd1f6168aa2a6560e2b97b84":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e27fc4bb8336befb0ddf2b3fb97fa03f858049aecd1f6168aa2a6560e2b97b84","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/mtu","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/mtu","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/mtu"]},
"group#d2d86a5350e768f04f7b490cbae55cd7161a4839b6f2117d92de2baa7529c573":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d2d86a5350e768f04f7b490cbae55cd7161a4839b6f2117d92de2baa7529c573","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/boot.priority","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/boot.priority","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/boot.priority"]},
"group#f422633892f3d6b0dcd1b3a68f1bfad25effdfcde08708a1d1cefeee3b48222d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f422633892f3d6b0dcd1b3a68f1bfad25effdfcde08708a1d1cefeee3b48222d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vlan","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vlan","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vlan"]},
"group#5e05571b5e34d2744b7eee2c200b57b28b34164943ff72f0aa49fcf4e7873c77":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5e05571b5e34d2744b7eee2c200b57b28b34164943ff72f0aa49fcf4e7873c77","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vlan.tagged","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vlan.tagged","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vlan.tagged"]},
"group#1e28cd65f907ed1ab8c5a7b5a75ecfb7addbd72d181c5a48806f710f34b9a2be":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1e28cd65f907ed1ab8c5a7b5a75ecfb7addbd72d181c5a48806f710f34b9a2be","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/mode"]},
"group#e514ce596965b7caf23a6f6f6282fc40ae5215a0ed592f76a4b368a5b2d20ef2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e514ce596965b7caf23a6f6f6282fc40ae5215a0ed592f76a4b368a5b2d20ef2","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.address"]},
"group#e893621490c866cf4c9f22198d95faf769ae9288b32974b5504f57cf91e2b260":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e893621490c866cf4c9f22198d95faf769ae9288b32974b5504f57cf91e2b260","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.gateway","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.gateway","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.gateway"]},
"group#b1b65851b0ee0f255a9f50f652904bc4e1eded4dbebfb961998c7288a415099b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b1b65851b0ee0f255a9f50f652904bc4e1eded4dbebfb961998c7288a415099b","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.routes","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.routes","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.routes"]},
"group#e98234916dcb6a19e419762ad8621dd74f87df3077049e6390bfa77e4a70eba7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e98234916dcb6a19e419762ad8621dd74f87df3077049e6390bfa77e4a70eba7","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.host_address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.host_address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.host_address"]},
"group#87c10d6f7ca0ef20b9513a8b101496d61514e3ecb7e729d6e815d85c84d9393c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"87c10d6f7ca0ef20b9513a8b101496d61514e3ecb7e729d6e815d85c84d9393c","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.host_tables","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.host_tables","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.host_tables"]},
"group#7c275fa5243f1ab132d3415aecd26a2d5a30f4b1d9e9edc9aac90bb4f7f5fcc9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c275fa5243f1ab132d3415aecd26a2d5a30f4b1d9e9edc9aac90bb4f7f5fcc9","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.address"]},
"group#51740b396ef6d9a7ea397ef33d7ecf8df3531ff528058dd97d520c3a08b5dc86":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"51740b396ef6d9a7ea397ef33d7ecf8df3531ff528058dd97d520c3a08b5dc86","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.gateway","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.gateway","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.gateway"]},
"group#73d6ce399729200dcb5a308a7fefe303d9a4b9a5462268b0fadea625f5fc3115":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"73d6ce399729200dcb5a308a7fefe303d9a4b9a5462268b0fadea625f5fc3115","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.routes","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.routes","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.routes"]},
"group#b2967e57d9775123e0dffa137b208c137c9d6ecb4e348dcfcfa8eb4c5311e65e":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_531","chunk_sha256":"f931926fbc37d240d16a8902f6ff8084c7eac78fdacfd1f160e1fd51100176ef","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b2967e57d9775123e0dffa137b208c137c9d6ecb4e348dcfcfa8eb4c5311e65e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.egress","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.egress","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.egress"]},
"group#bd3a834bcad2a70fcb9c6a411cb8174c6fd6e5d226e6ab8e809860fbc3866c47":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bd3a834bcad2a70fcb9c6a411cb8174c6fd6e5d226e6ab8e809860fbc3866c47","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.ingress","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.ingress","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.ingress"]},
"group#d04af7593380828f76c6903124834d1f797e0e159c9ff367c7fed2ab1810f72a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d04af7593380828f76c6903124834d1f797e0e159c9ff367c7fed2ab1810f72a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.max","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.max","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.max"]},
"group#ef12114e02da7779fe76458f733ae06bd62bd29d62abe187525bc0ed535906ae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ef12114e02da7779fe76458f733ae06bd62bd29d62abe187525bc0ed535906ae","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.priority","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.priority","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.priority"]},
"group#792a4e9e0bbcbc8d26f75e00dca368c89afb1e0ae45cc447af3aeca8c0e94086":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"792a4e9e0bbcbc8d26f75e00dca368c89afb1e0ae45cc447af3aeca8c0e94086","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/queue.tx.length","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/queue.tx.length","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/queue.tx.length"]},
"group#a1686b8afebb6aa91b2df2f2e6bb0d7f1edc66d69f82df1212df9c4f3aad36d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a1686b8afebb6aa91b2df2f2e6bb0d7f1edc66d69f82df1212df9c4f3aad36d4","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/io.bus","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/io.bus","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/io.bus"]},
"group#90bc2e6289a0841c2efaa043821f972e471fb200bd436690baf93bd66b6e8d63":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"90bc2e6289a0841c2efaa043821f972e471fb200bd436690baf93bd66b6e8d63","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/gvrp","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/gvrp","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/gvrp"]},
"group#3bbebf77facd30c6e0bba5f36c5d032c362ea90980d02039b2f56adecdea4282":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bbebf77facd30c6e0bba5f36c5d032c362ea90980d02039b2f56adecdea4282","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/connected","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/connected","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/connected"]},
"group#813a321f5e9fdccf8bf05894433eacfeec7e946ef73d858bc07f5e1bee55120a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"813a321f5e9fdccf8bf05894433eacfeec7e946ef73d858bc07f5e1bee55120a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/acceleration","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/acceleration","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/acceleration"]},
"group#e348eb979e7b061c08cd412ece1a72525e1a71a6b622335cd68c97279b57166e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e348eb979e7b061c08cd412ece1a72525e1a71a6b622335cd68c97279b57166e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vrf","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vrf","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vrf"]},
"group#2fe659fcf5a3ae27bbdeab5da24b7234a31f76bf96710cafe7aadd80ddeaffb4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fe659fcf5a3ae27bbdeab5da24b7234a31f76bf96710cafe7aadd80ddeaffb4","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/pci"]},
"group#5d391d8655566b7546823345c54e46381e5e32c73544726de91258e5bfe20d0f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d391d8655566b7546823345c54e46381e5e32c73544726de91258e5bfe20d0f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vendorid"]},
"group#396f7ca21814bd79474d30339ef87fa73af40c0d21b28e6aed0e014e4dadf11d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"396f7ca21814bd79474d30339ef87fa73af40c0d21b28e6aed0e014e4dadf11d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/productid"]},
"group#9ca20a137edc58fd139a3ce4e579e315960375844bb262723e2deb9213074e41":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ca20a137edc58fd139a3ce4e579e315960375844bb262723e2deb9213074e41","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.mac_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.mac_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.mac_filtering"]},
"group#d7493fcfeb92036d0ec91fc4135d3826dade6dab24dab186a07726d02ddd1aa0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d7493fcfeb92036d0ec91fc4135d3826dade6dab24dab186a07726d02ddd1aa0","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.ipv4_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.ipv4_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.ipv4_filtering"]},
"group#1205201799c4fe2ad7a94efc611e6763ac3755478b9171a2c3f787712cd100a2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1205201799c4fe2ad7a94efc611e6763ac3755478b9171a2c3f787712cd100a2","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.ipv6_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.ipv6_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.ipv6_filtering"]},
"group#6163e358ad13572682bb91c41e9cda4b4a2465476f8667894d0a5f20cfababbe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6163e358ad13572682bb91c41e9cda4b4a2465476f8667894d0a5f20cfababbe","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.port_isolation","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.port_isolation","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.port_isolation"]},
"group#7f119e3f7a2234df796c0a621f45f825a58a5019d1969a1413d09e03c8530b89":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7f119e3f7a2234df796c0a621f45f825a58a5019d1969a1413d09e03c8530b89","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.acls","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.acls","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.acls"]},
"group#fcb373be0c9420ad11f384052fdcbe0061a565a08aa0ce9dfdb9921a1e4d8114":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcb373be0c9420ad11f384052fdcbe0061a565a08aa0ce9dfdb9921a1e4d8114","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/path"]},
"group#196704621e6f0e4458180130ed8a732f5d0294b21c7b91551207d19d40b577f2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"196704621e6f0e4458180130ed8a732f5d0294b21c7b91551207d19d40b577f2","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/source","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/source","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/source"]},
"group#224c3714281cddbb11008ebf2326be1c1bd0ee04279f66dac90de4d7bdd77f3d":{"direct_pii":"no","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","decisions":{"direct_pii":[990,2400],"linkable_pii":[990,2400],"secret":[970,2470]},"ip":[10,990],"pii":[40,970]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"224c3714281cddbb11008ebf2326be1c1bd0ee04279f66dac90de4d7bdd77f3d","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/source_identity","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/source_identity","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/source_identity","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/source_identity","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/source_identity"]},
"group#f5ffb8968e597b85fd3577efd345fd1ec6ea6781c36ca138888030454491c0eb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5ffb8968e597b85fd3577efd345fd1ec6ea6781c36ca138888030454491c0eb","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/pool","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/pool","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/pool"]},
"group#7715de3aa2442026c5a817090ead29529929451f4b28d60016a882b6107c4339":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7715de3aa2442026c5a817090ead29529929451f4b28d60016a882b6107c4339","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/readonly","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/readonly","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/readonly"]},
"group#16f48182cca728bb7da8e1084683f6483de6e75906fb003011cf1ee57d8b23b3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"16f48182cca728bb7da8e1084683f6483de6e75906fb003011cf1ee57d8b23b3","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/required"]},
"group#82694ab92a4d7532faa46cc1183f8b573f3cd4f5b96f291712c000aeede2898d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82694ab92a4d7532faa46cc1183f8b573f3cd4f5b96f291712c000aeede2898d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/recursive","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/recursive","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/recursive"]},
"group#7c4bd07e4c7a9eb2c4ffd2dd1bf1eb635d6662f79801aece64fb3fce5594089e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c4bd07e4c7a9eb2c4ffd2dd1bf1eb635d6662f79801aece64fb3fce5594089e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/shift","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/shift","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/shift"]},
"group#f1fbb4a1ba95c4eda084dde79b6de0f17078d3044d1c15d166bf633bd87302b0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1fbb4a1ba95c4eda084dde79b6de0f17078d3044d1c15d166bf633bd87302b0","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/size","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/size","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/size"]},
"group#9a4bd72b9a25d998c26efbbd3ae05037c34cc5c0d99e0305f2279ea2aaca6aee":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a4bd72b9a25d998c26efbbd3ae05037c34cc5c0d99e0305f2279ea2aaca6aee","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/size.state","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/size.state","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/size.state"]},
"group#4e5855edd537ee4bfad8834c52025a0caedc6c9eee76ec47d715a42f444ac130":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4e5855edd537ee4bfad8834c52025a0caedc6c9eee76ec47d715a42f444ac130","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/boot.priority","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/boot.priority","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/boot.priority"]},
"group#c68d1327418c773846ba856bcabc157dee92d535b0a53db212f26d0912307f9b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c68d1327418c773846ba856bcabc157dee92d535b0a53db212f26d0912307f9b","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.read","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.read","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.read"]},
"group#084a18615113a2e58e8f9acf4d7bbc0799f17f88a57924ec5424b0db1a3a5ed7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"084a18615113a2e58e8f9acf4d7bbc0799f17f88a57924ec5424b0db1a3a5ed7","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.write","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.write","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.write"]},
"group#7f89bab07e5d722cb6dddab4db287120d281c9da585c40cbbbf639d43962e6aa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7f89bab07e5d722cb6dddab4db287120d281c9da585c40cbbbf639d43962e6aa","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.max","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.max","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.max"]},
"group#e60b12ea8ce4879569f1c1757006d6b8214d1f559a436532a5ca1f1cdd881a90":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e60b12ea8ce4879569f1c1757006d6b8214d1f559a436532a5ca1f1cdd881a90","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/io.bus","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/io.bus","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/io.bus"]},
"group#464d186f27123c5f22d67d614da102258bbfbaadf27b67b1a50a467665953c4d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"464d186f27123c5f22d67d614da102258bbfbaadf27b67b1a50a467665953c4d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/io.cache","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/io.cache","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/io.cache"]},
"group#9c9a79c28a7a0296cb39ad33f57ca13205aacd469207e089dc3b0e63621745c6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9c9a79c28a7a0296cb39ad33f57ca13205aacd469207e089dc3b0e63621745c6","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/propagation","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/propagation","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/propagation"]},
"group#7eded7a262b4ebe4ae291592c5a06e7ddbbdced52a39de75e79b61a31f3483b7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7eded7a262b4ebe4ae291592c5a06e7ddbbdced52a39de75e79b61a31f3483b7","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/raw.mount.options","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/raw.mount.options","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/raw.mount.options"]},
"group#4ca01c0225fab12efc50b043f7b322f80aeed6b6359a5457374abe43f05e5a4f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ca01c0225fab12efc50b043f7b322f80aeed6b6359a5457374abe43f05e5a4f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/ceph.cluster_name","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/ceph.cluster_name","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/ceph.cluster_name"]},
"group#de4134aff8dee3c3f0d620470dce8db1b0986e09fa289f704a0a5b540861f302":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de4134aff8dee3c3f0d620470dce8db1b0986e09fa289f704a0a5b540861f302","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/ceph.user_name","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/ceph.user_name","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/ceph.user_name"]},
"group#38fe45b2ffad8ccb2fc575603f37a73b647eb42fed5d572ad71ce971c450243f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"38fe45b2ffad8ccb2fc575603f37a73b647eb42fed5d572ad71ce971c450243f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/wwn","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/wwn","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/wwn"]},
"group#51e0ebe5dafbedeef3b5cd24ee49bebb86260021ce59056facca0a7c5860fd6f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51e0ebe5dafbedeef3b5cd24ee49bebb86260021ce59056facca0a7c5860fd6f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/source","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/source","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/source"]},
"group#a721c5735dba66bc3cbc88bd08c4969b6e47750845b81d1913ae2922714ca337":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a721c5735dba66bc3cbc88bd08c4969b6e47750845b81d1913ae2922714ca337","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/path"]},
"group#5eb01b34755a57109af7ade2ed1bd6bb1ea24fcf270330017956cc7ee22b91d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5eb01b34755a57109af7ade2ed1bd6bb1ea24fcf270330017956cc7ee22b91d8","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/uid"]},
"group#1a6862dfa6a1ffba2e63c625d12041954740026cbc447dd4382db08eafc5a54b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a6862dfa6a1ffba2e63c625d12041954740026cbc447dd4382db08eafc5a54b","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/gid"]},
"group#22775eb0b84674382bd71d9e04c17da1e9930ddbe43307285306192965716367":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"22775eb0b84674382bd71d9e04c17da1e9930ddbe43307285306192965716367","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/mode"]},
"group#ed387f9f85d964ec8fa79abd64d5954b6175d7d58d9c2ab68ca6340fb56c1139":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed387f9f85d964ec8fa79abd64d5954b6175d7d58d9c2ab68ca6340fb56c1139","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/major","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/major","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/major"]},
"group#db431d437fad7fca6136b3a9c48a81a8295a5068073af9ceb14acc7b3c61552f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db431d437fad7fca6136b3a9c48a81a8295a5068073af9ceb14acc7b3c61552f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/minor","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/minor","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/minor"]},
"group#214003255d723a21be77ec357bc694af9f30a98db2040f836679866bb59e4143":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"214003255d723a21be77ec357bc694af9f30a98db2040f836679866bb59e4143","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/required"]},
"group#b8d5a07fc7bf3a1dd7a267c973446e9cbb0d37ef535c93d004c5fc1e1cb6a1d7":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_1054","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":820,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b8d5a07fc7bf3a1dd7a267c973446e9cbb0d37ef535c93d004c5fc1e1cb6a1d7","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/vendorid"]},
"group#35590265edad5a0056d8a1d9a0a44b8627c10626546c34e8d45c351f8eca45cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"35590265edad5a0056d8a1d9a0a44b8627c10626546c34e8d45c351f8eca45cb","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/productid"]},
"group#cb2dda8441d82f907e401b3de612802daa8df17fb48959ccf79c73197d6513cd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb2dda8441d82f907e401b3de612802daa8df17fb48959ccf79c73197d6513cd","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/busnum","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/busnum","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/busnum"]},
"group#4778f43954ad55baf007b076205f7e9359138dd267278f498c4ffdb03db47912":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4778f43954ad55baf007b076205f7e9359138dd267278f498c4ffdb03db47912","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/devnum","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/devnum","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/devnum"]},
"group#fdf5b4f7a9568cb2382ad124d698c08d47d7f99cd1be99b7526377244cfa9135":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12032","chunk_sha256":"8d30dcda30f167f7609e982c973c8ee66b24a6661c0843a5027209731ed00620","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":800,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"fdf5b4f7a9568cb2382ad124d698c08d47d7f99cd1be99b7526377244cfa9135","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/serial","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/serial","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/serial"]},
"group#b782e7f266936827e8d9483295ed9a2d67c47a53aac85605b965af3dc2498594":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1818","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":640,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b782e7f266936827e8d9483295ed9a2d67c47a53aac85605b965af3dc2498594","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/uid"]},
"group#7c11c7f178ee7089e75bcae9c6dbe3fb280e94f4ab8bf18b4f0b3f20e10fbc21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c11c7f178ee7089e75bcae9c6dbe3fb280e94f4ab8bf18b4f0b3f20e10fbc21","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/gid"]},
"group#b91dc386d50323eff04ac872c1f344861aa72a722776f601074b37c21c1ede47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b91dc386d50323eff04ac872c1f344861aa72a722776f601074b37c21c1ede47","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/mode"]},
"group#96f3917b755f5ce84b13ef972eec071c12ba3f6a536696d643ec4664eb634698":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96f3917b755f5ce84b13ef972eec071c12ba3f6a536696d643ec4664eb634698","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/required"]},
"group#8e92574fb9831601dddfaa7a75b74990b07a99e02c501a92dda89cd8db08bfda":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8e92574fb9831601dddfaa7a75b74990b07a99e02c501a92dda89cd8db08bfda","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/gputype","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/gputype","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/gputype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/gputype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/gputype"]},
"group#cca6edccedef9b7fd4b59c574cf389f50862b10dc71e5b0340b0def6b131b308":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2632","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"cca6edccedef9b7fd4b59c574cf389f50862b10dc71e5b0340b0def6b131b308","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/id","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/id","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/id"]},
"group#86cb4c9877c5bf52c00e4c47060c23a3eb7e1cf145e3e46615feb1af8dde2053":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86cb4c9877c5bf52c00e4c47060c23a3eb7e1cf145e3e46615feb1af8dde2053","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/pci"]},
"group#9bc761c7a40ab24460f464ee01bd46560aa1914109163ce0a245409d5b52c35f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9bc761c7a40ab24460f464ee01bd46560aa1914109163ce0a245409d5b52c35f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/vendorid"]},
"group#786755add28c7fb64c12cfc0a2c50b4453adef430e72b31e1d4eeeb7d957a56a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"786755add28c7fb64c12cfc0a2c50b4453adef430e72b31e1d4eeeb7d957a56a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/productid"]},
"group#cf88ac91a0a6928a5a2ef63f98f1101c546560d5747220055d13e8c93d8633b7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf88ac91a0a6928a5a2ef63f98f1101c546560d5747220055d13e8c93d8633b7","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/uid"]},
"group#3a19d15201fe2a1bd08af7c011f5c0ad96697f4c2f1052fb51c16e89756ef471":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a19d15201fe2a1bd08af7c011f5c0ad96697f4c2f1052fb51c16e89756ef471","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/gid"]},
"group#a7f27ceeb50aa5926f5e0b2f500b5a56e773e046d9819780d2772326b079e781":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a7f27ceeb50aa5926f5e0b2f500b5a56e773e046d9819780d2772326b079e781","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mode"]},
"group#1b999fc05a3e6c8514022a7de80f9d7f55ff643dff4d8fd3e96298357883f00d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1b999fc05a3e6c8514022a7de80f9d7f55ff643dff4d8fd3e96298357883f00d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mdev","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mdev","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mdev"]},
"group#c46ea4b067664461368ae4f2d864277f9acdf3333c79b53cdb02bc88053017ac":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c46ea4b067664461368ae4f2d864277f9acdf3333c79b53cdb02bc88053017ac","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.ci","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.ci","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.ci"]},
"group#d1e36605591cf5c77d9550a9829cdb0fd6111e746850fed955d1021679c37775":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1e36605591cf5c77d9550a9829cdb0fd6111e746850fed955d1021679c37775","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.gi","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.gi","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.gi"]},
"group#916f4ff2d7d2a3289ca16cfee0ac032829a9f44918ed225d6dba40ceee5c2e48":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_639","chunk_sha256":"e9e965f22fd7684a8a69c375b1e112fc7ccd300d85bf54162aa332b43d30619c","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"916f4ff2d7d2a3289ca16cfee0ac032829a9f44918ed225d6dba40ceee5c2e48","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.uuid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.uuid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.uuid"]},
"group#388288d9a9a5cc22dc8ad5530cc80324fbecdc145b3f40063788cec0747959f8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"388288d9a9a5cc22dc8ad5530cc80324fbecdc145b3f40063788cec0747959f8","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/nictype","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/nictype","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/nictype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/nictype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/nictype"]},
"group#56cbe70756724646bf08f2bb9aadf07a3440edab335cf67c5e4eefc78cf783ab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"56cbe70756724646bf08f2bb9aadf07a3440edab335cf67c5e4eefc78cf783ab","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/parent","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/parent","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/parent"]},
"group#5b21ba18220cc1055e879e1c92649111039998916e5dcbb99953a2d33cdac14e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5b21ba18220cc1055e879e1c92649111039998916e5dcbb99953a2d33cdac14e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/name","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/name","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/name"]},
"group#5d04c72aedf8e324e0296a5a9499d70718f63dddd6d1133cdf369bc741b9eb94":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1785","chunk_sha256":"9a5160e9568334e3e3a4b42f6464ce53631d4a8fb3c162af2181d8f5915bc4f9","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"5d04c72aedf8e324e0296a5a9499d70718f63dddd6d1133cdf369bc741b9eb94","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/hwaddr","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/hwaddr","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/hwaddr"]},
"group#3522a792524405b0e4b7c346055be80992c4472ff92ee934d5cd173cd33ce86a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3522a792524405b0e4b7c346055be80992c4472ff92ee934d5cd173cd33ce86a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/mtu","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/mtu","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/mtu"]},
"group#51f66725d49107fac628052e55592c175528ee7d30a654b8a4915a6dfcfb1e94":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4634","chunk_sha256":"2df5cd214f3543daf8d7275b8acd358ac8345a034515d4e6c04d8d8c068bf591","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"51f66725d49107fac628052e55592c175528ee7d30a654b8a4915a6dfcfb1e94","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/connect","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/connect","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/connect","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/connect","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/connect"]},
"group#0f49ca60b34660208ea56ed89dd594ba8abdf8c397a53d9a58f7ab9eb305a85f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0f49ca60b34660208ea56ed89dd594ba8abdf8c397a53d9a58f7ab9eb305a85f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/listen","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/listen","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/listen","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/listen","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/listen"]},
"group#a2a7c666907c65b21e7407c502d6f6dbc78bb0acc7f59f1429c4cac5c90d60c7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a2a7c666907c65b21e7407c502d6f6dbc78bb0acc7f59f1429c4cac5c90d60c7","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/bind","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/bind","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/bind","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/bind","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/bind"]},
"group#0d6e09417b8018dff24738270aabb86b1731de5ff07d1d4b6b59018682169acc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0d6e09417b8018dff24738270aabb86b1731de5ff07d1d4b6b59018682169acc","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/nat","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/nat","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/nat"]},
"group#e58585943679b23dde92a1099e2ccfcc6262ef4074cd13ed34df554a1cebcbea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e58585943679b23dde92a1099e2ccfcc6262ef4074cd13ed34df554a1cebcbea","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/proxy_protocol","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/proxy_protocol","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/proxy_protocol"]},
"group#41dbac67cc040cc93bf0c9048e482c95cfe15edaa13af18167b585ea8d0666bc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41dbac67cc040cc93bf0c9048e482c95cfe15edaa13af18167b585ea8d0666bc","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/uid"]},
"group#58e01e2388dacf575a9fc07ff54fbb2262f610764d0cef299b61a6b79a3be8f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58e01e2388dacf575a9fc07ff54fbb2262f610764d0cef299b61a6b79a3be8f8","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/gid"]},
"group#59231bc3bb6bce6e3e81d76d943a45215d3f54e66094a1845356a89845c5c8a2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"59231bc3bb6bce6e3e81d76d943a45215d3f54e66094a1845356a89845c5c8a2","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/mode"]},
"group#419ade9ffef983d93d48e30337b5bf52bc9c986b71a1ce6fe7f3b1c551aa5d03":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"419ade9ffef983d93d48e30337b5bf52bc9c986b71a1ce6fe7f3b1c551aa5d03","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/security.uid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/security.uid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/security.uid"]},
"group#5b0c6657b53ac7c2663fe9740275e1280b81f0d5644b1db83d75d9348281d16b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b0c6657b53ac7c2663fe9740275e1280b81f0d5644b1db83d75d9348281d16b","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/security.gid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/security.gid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/security.gid"]},
"group#2615f403e26c1fd4b03ed5e0529f404b223d693a13342f118ad14ac661c3822c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2615f403e26c1fd4b03ed5e0529f404b223d693a13342f118ad14ac661c3822c","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/vendorid"]},
"group#ec87630b51be1ec7a8d7238490db3dddbf8c3e48292b69b2a72ed01177a86dcd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec87630b51be1ec7a8d7238490db3dddbf8c3e48292b69b2a72ed01177a86dcd","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/productid"]},
"group#77b5e3106348b466bbcbd15324b9e2a2afc1433cda3ef3d907b4de3f17941508":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77b5e3106348b466bbcbd15324b9e2a2afc1433cda3ef3d907b4de3f17941508","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/pci"]},
"group#651eabfa02b98f4e6b2a3f1e350a7d57b402ec42c593b7a79bc573f211d96791":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"651eabfa02b98f4e6b2a3f1e350a7d57b402ec42c593b7a79bc573f211d96791","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/uid"]},
"group#1d8cd0e64da69e72bfd96af90ab77695b259231859585cfb4675265e0550d773":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d8cd0e64da69e72bfd96af90ab77695b259231859585cfb4675265e0550d773","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/gid"]},
"group#89f83b33c5dc2b2a887773c2311e2a908f341866ffeae2cbad7d883b471e986d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"89f83b33c5dc2b2a887773c2311e2a908f341866ffeae2cbad7d883b471e986d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/mode"]},
"group#dd5fc5322f2e1bb1890b873c70e3479d21773329d2f508560a4ea810017094a7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd5fc5322f2e1bb1890b873c70e3479d21773329d2f508560a4ea810017094a7","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/required"]},
"group#0573e26939825b4dc563b6e4625e2b282ff00a7364451d94cfc10189f9d5212f":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11723","chunk_sha256":"a43cf6f1d8e7041d174e480d5615e993dadfe8d25fff0f331a22aa5154ddcd4c","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0573e26939825b4dc563b6e4625e2b282ff00a7364451d94cfc10189f9d5212f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/TpmDevice/properties/path","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/path","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/path"]},
"group#846a565b319e20db0be2679f09c4ced5fe0d42f098f8b2b10afa58d9cb3dab16":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"846a565b319e20db0be2679f09c4ced5fe0d42f098f8b2b10afa58d9cb3dab16","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice/properties/pathrm","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice/properties/pathrm","method_input:update_device#/methods/update_device/args/$defs/TpmDevice/properties/pathrm","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/pathrm","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/pathrm"]},
"group#7abab1771063c28a1ffbef2d37dfb65a706f455b8c87c9e959950ac7a60b8498":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7abab1771063c28a1ffbef2d37dfb65a706f455b8c87c9e959950ac7a60b8498","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice/properties/address","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice/properties/address","method_input:update_device#/methods/update_device/args/$defs/PciDevice/properties/address","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/address","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/address"]},
"group#379ce8b0d2002c2dac0ffd799cbdeab5f78f091386a26c64d2049619e8ea9682":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_60","chunk_sha256":"116c7cce223a7a884f424c307284a2e3a9d14d0b0faf12a8c40dd5ea2a5c8766","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"379ce8b0d2002c2dac0ffd799cbdeab5f78f091386a26c64d2049619e8ea9682","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice/properties/firmware","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice/properties/firmware","method_input:update_device#/methods/update_device/args/$defs/PciDevice/properties/firmware"]},
"group#1123aa623338ca70cb18fe507382e29e28f869f6e977c0f6a37134b0b8116f87":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1123aa623338ca70cb18fe507382e29e28f869f6e977c0f6a37134b0b8116f87","unstructured":"yes","targets":["state#/fields/instances"]},
"group#7855797b3caa4f9536f817ab41f1c388a62100473ed6e169b7432c355c9bdaa9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,980],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7855797b3caa4f9536f817ab41f1c388a62100473ed6e169b7432c355c9bdaa9","unstructured":"yes","targets":["state#/fields/instances/field_type/array"]},
"group#0cd5977eb2d2d97b61e36d6ca7146c573999e1f7dd1661e22dd0f07016387ebc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[70,930],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0cd5977eb2d2d97b61e36d6ca7146c573999e1f7dd1661e22dd0f07016387ebc","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config/field_type/map"]},
"group#fafd0045b2c67f171e61994bfa60949dc528815ae9b3dd74050769e30d7fb413":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[40,960],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fafd0045b2c67f171e61994bfa60949dc528815ae9b3dd74050769e30d7fb413","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config/field_type/map/@key"]},
"group#83842abe5f0d6510d16f78ea397253939729e35aa80af642300c7549808a4f9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"83842abe5f0d6510d16f78ea397253939729e35aa80af642300c7549808a4f9f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array"]},
"group#781c7745e3d5161dbcf39fb75513eb12a75c167e2585de04572962e45c7b404b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"781c7745e3d5161dbcf39fb75513eb12a75c167e2585de04572962e45c7b404b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0"]},
"group#f03ab53cfa74256608b015d223b57e1357760b97bae91a91f507ec19b40e367b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f03ab53cfa74256608b015d223b57e1357760b97bae91a91f507ec19b40e367b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/acceleration"]},
"group#cfb7a7ba4709d17e2ef1b6768f71c17e04f29437cd9570496f83d16804c5520e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cfb7a7ba4709d17e2ef1b6768f71c17e04f29437cd9570496f83d16804c5520e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/boot.priority"]},
"group#df5d79541a17c42265743c6bb9e148af719f9f25adb9e2706aefa0bd18230fd0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df5d79541a17c42265743c6bb9e148af719f9f25adb9e2706aefa0bd18230fd0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/connected"]},
"group#451fd51765b619cedbff5110f9e2a37022bfd1489cfe5e0cbac5affa737ba07b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"451fd51765b619cedbff5110f9e2a37022bfd1489cfe5e0cbac5affa737ba07b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/gvrp"]},
"group#cd7d80b3f3916c37bd728d27e64ec4fc9d9cfe3c570a53e556cca77e76cbabfb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cd7d80b3f3916c37bd728d27e64ec4fc9d9cfe3c570a53e556cca77e76cbabfb","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/host_name"]},
"group#8d1b0b77aa120236ea584daeecf8bcbf71df4a134611e5a51a63bccc7abd432f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8d1b0b77aa120236ea584daeecf8bcbf71df4a134611e5a51a63bccc7abd432f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/hwaddr"]},
"group#cd1eb3801b23ffab06a1d446bd61bcb690895883f994dceb06bf9abc5cec0601":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cd1eb3801b23ffab06a1d446bd61bcb690895883f994dceb06bf9abc5cec0601","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/io.bus"]},
"group#9eb770efc34e4b0799e3e222922f4e7eb2b57d94178bd5a43ecb2c085019f4b3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[370,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9eb770efc34e4b0799e3e222922f4e7eb2b57d94178bd5a43ecb2c085019f4b3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.address"]},
"group#36e1ec8774fbe0336a2e4c47a88924255c391e97a824ede4c0ebe7039be649e1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"36e1ec8774fbe0336a2e4c47a88924255c391e97a824ede4c0ebe7039be649e1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.gateway"]},
"group#0bcb0a710752aee775336fa408b7e2b7c5441f717b2001356cd2ec8444668c1e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[280,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0bcb0a710752aee775336fa408b7e2b7c5441f717b2001356cd2ec8444668c1e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_address"]},
"group#19375364feb5c39548712d85451f39cac877e4b6e6ba451bc3b2ea6f97999be7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19375364feb5c39548712d85451f39cac877e4b6e6ba451bc3b2ea6f97999be7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_tables"]},
"group#265b045d0ff265f8a5b973443f4d287e4f2b00f3b520f0274d2fa8873e503ca3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"265b045d0ff265f8a5b973443f4d287e4f2b00f3b520f0274d2fa8873e503ca3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.routes"]},
"group#263bb254bbcc5391cfe59c39aab3b8b07bba27bd27913bae8b69048fedbb9dd4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_baa9c5ddd43e21cbf29d395f_structured-v3_21","chunk_sha256":"eb1204018c0f3825c417af2a229183ff082bd8ddcfae7da48737ff0b06049a06","source_sha256":"fab2956552a748c651335beb9cd6b43e3a6035abe33c783e0e887c71a4ad71d1","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/rules/rev4/ssp.sch","version_id":"ver_baa9c5ddd43e21cbf29d395f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"263bb254bbcc5391cfe59c39aab3b8b07bba27bd27913bae8b69048fedbb9dd4","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.address"]},
"group#b742eda65f4604e1c3bf2dd77f89235c68383ce7a0f07c1b9e3b39429e5eab27":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b742eda65f4604e1c3bf2dd77f89235c68383ce7a0f07c1b9e3b39429e5eab27","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.gateway"]},
"group#08a28efcd3cf616988f50b752bfd27163de6eb653705e5ae624aa6e3de26639e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"08a28efcd3cf616988f50b752bfd27163de6eb653705e5ae624aa6e3de26639e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.routes"]},
"group#b5739cbe4e19e54c5d56b0e7896b585889415db961f3d65623469c88bdf23fe9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b5739cbe4e19e54c5d56b0e7896b585889415db961f3d65623469c88bdf23fe9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.egress"]},
"group#b7e1643124b3c33fd86f68c52abe4bbeec564478309308a55779a9a3885d7046":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b7e1643124b3c33fd86f68c52abe4bbeec564478309308a55779a9a3885d7046","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.ingress"]},
"group#6b41910acb7e07eb548fba9ccaa7ce7cda9473e12a1a915748daf9bf33cbc0cb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6b41910acb7e07eb548fba9ccaa7ce7cda9473e12a1a915748daf9bf33cbc0cb","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.max"]},
"group#7035d76087e3d45bd2bd5866cb0b52c2c18d249b4baf2226794094b198385f63":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7035d76087e3d45bd2bd5866cb0b52c2c18d249b4baf2226794094b198385f63","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.priority"]},
"group#3e2170c9f465d28db43f0c45d6634e2a11b6d476176834bee8f29422c87e9830":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3e2170c9f465d28db43f0c45d6634e2a11b6d476176834bee8f29422c87e9830","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/mode"]},
"group#3b71b3d5229b180854a7a384ed9e0de932ae2c35b6bc406373aa17e9c065ebae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3b71b3d5229b180854a7a384ed9e0de932ae2c35b6bc406373aa17e9c065ebae","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/mtu"]},
"group#603aa67200d432845efbb233f7a36647d591d053d781c9c2e8ad6e4c2dbc6c11":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"603aa67200d432845efbb233f7a36647d591d053d781c9c2e8ad6e4c2dbc6c11","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/name"]},
"group#f27416f28b8c371cf1d2bfd3c46931e04a2870df00cdeb921a115254669d7e71":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f27416f28b8c371cf1d2bfd3c46931e04a2870df00cdeb921a115254669d7e71","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/network"]},
"group#6251766cc5473cc23db27b549b0fd11a3b0158d0d74e3a7046baf054988267d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6251766cc5473cc23db27b549b0fd11a3b0158d0d74e3a7046baf054988267d8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/parent"]},
"group#2a4aa1f9b9bfe355818adb05197171bc9eaef9c976d802d30cabba89bed8631f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a4aa1f9b9bfe355818adb05197171bc9eaef9c976d802d30cabba89bed8631f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/pci"]},
"group#a51f6290619a660d57c87240c91f7cc418625803e282e22d7155d2a862bc0d95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a51f6290619a660d57c87240c91f7cc418625803e282e22d7155d2a862bc0d95","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/productid"]},
"group#5d3202a3127866f55eb379c560f6f829664bc96f53c92e64fe81502d30463daf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d3202a3127866f55eb379c560f6f829664bc96f53c92e64fe81502d30463daf","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/queue.tx.length"]},
"group#1b007e9c000cdf3362238ebabd05c474ecc1b538e5f8c8a8b017047d03f23272":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b007e9c000cdf3362238ebabd05c474ecc1b538e5f8c8a8b017047d03f23272","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.acls"]},
"group#f574ffd263e6644872f8899e70ed8a7d0425f1f204e7badf5ddcfa3ec6726478":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f574ffd263e6644872f8899e70ed8a7d0425f1f204e7badf5ddcfa3ec6726478","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv4_filtering"]},
"group#cf1e47379f334017ebfe9637bbee4aec35a6206dc460ba039ec28045175a4ec7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cf1e47379f334017ebfe9637bbee4aec35a6206dc460ba039ec28045175a4ec7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv6_filtering"]},
"group#2895c3170446502dd6ebcc55cd55d9ec3cb9bd2d0cd7e5e2fefb8292e27546e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2895c3170446502dd6ebcc55cd55d9ec3cb9bd2d0cd7e5e2fefb8292e27546e0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.mac_filtering"]},
"group#1d6647072ce59177e124f38d8adb4e3b08d3b86f931346fd94980e8d039f25c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1d6647072ce59177e124f38d8adb4e3b08d3b86f931346fd94980e8d039f25c0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.port_isolation"]},
"group#2afbd9449f5c2c742c03eda9d1d6a0b1d4c4d0d36a9fd0f0455cdc3681e73a48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2afbd9449f5c2c742c03eda9d1d6a0b1d4c4d0d36a9fd0f0455cdc3681e73a48","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/type"]},
"group#d283ad2b3998353bf85cf42127e7eab64fd086fcf270ee1172c38fe5a78870fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d283ad2b3998353bf85cf42127e7eab64fd086fcf270ee1172c38fe5a78870fa","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vendorid"]},
"group#cca9768f5a4fd2d30a27c84d73fe8137d1d3f50a212c4fad5d7efbc74b05438e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cca9768f5a4fd2d30a27c84d73fe8137d1d3f50a212c4fad5d7efbc74b05438e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vlan"]},
"group#2efa70783c1d9a881a874cec1fb80691757e3437f0165e4639149902f575249a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2efa70783c1d9a881a874cec1fb80691757e3437f0165e4639149902f575249a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vlan.tagged"]},
"group#acac91dfe93b2ac124c3e8089dde75140329f59d60b0d53a11b2499f37a39ed2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"acac91dfe93b2ac124c3e8089dde75140329f59d60b0d53a11b2499f37a39ed2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vrf"]},
"group#c6e73a803a357f0364f96b73c0a7cf1c68fea7952bca7f9385526e49f7686d32":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c6e73a803a357f0364f96b73c0a7cf1c68fea7952bca7f9385526e49f7686d32","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1"]},
"group#6886f5fdd533b9e4e61b069dfada231d155937517fd8a2b280e30966a1a56a9e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6886f5fdd533b9e4e61b069dfada231d155937517fd8a2b280e30966a1a56a9e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/boot.priority"]},
"group#db3b934d95248c67bc38c2471bdbe19c224c7b2e038a237e3ed13e5f35d38197":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"db3b934d95248c67bc38c2471bdbe19c224c7b2e038a237e3ed13e5f35d38197","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/ceph.cluster_name"]},
"group#ec66f48df65024b9b75d693d76e46ab931151ce45e38ea21034579332448da71":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[310,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec66f48df65024b9b75d693d76e46ab931151ce45e38ea21034579332448da71","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/ceph.user_name"]},
"group#f8fb941ad5af8d0228f4bdb847b0e3fdd7ecbf7c911c51670fedca584f7f7c84":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f8fb941ad5af8d0228f4bdb847b0e3fdd7ecbf7c911c51670fedca584f7f7c84","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/io.bus"]},
"group#b2f025c0c77f64da88f1c28da49440e5e5cddd4fb8b9361960d818a4a1f3674b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b2f025c0c77f64da88f1c28da49440e5e5cddd4fb8b9361960d818a4a1f3674b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/io.cache"]},
"group#91aa1012e7d476e69ead5e19dca72d9facc11417a90673143e8d900fedbca8b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"91aa1012e7d476e69ead5e19dca72d9facc11417a90673143e8d900fedbca8b2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.max"]},
"group#c380e755d96a007792cfafcc4ba86a812650663f4f7e620336c3678c982936c5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c380e755d96a007792cfafcc4ba86a812650663f4f7e620336c3678c982936c5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.read"]},
"group#9fbbe90f39ee5fe84d98510b7a5c32ce2943db898c60c3beafda077f60f4f091":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fbbe90f39ee5fe84d98510b7a5c32ce2943db898c60c3beafda077f60f4f091","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.write"]},
"group#c92d6126cc8fdae825c5632ae5a77abe4dafcf7ea78796f1d679ebbace3e0223":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[30,970],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c92d6126cc8fdae825c5632ae5a77abe4dafcf7ea78796f1d679ebbace3e0223","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/path"]},
"group#4f688f68c19f0f2448ab64bd7e976f47e90f69905edec6e3050c8a97b98a5c9e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f688f68c19f0f2448ab64bd7e976f47e90f69905edec6e3050c8a97b98a5c9e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/pool"]},
"group#aff5aab1aa9859fe64b38090385e3a6e5dc85371f558c0e870ef7838b72ec254":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aff5aab1aa9859fe64b38090385e3a6e5dc85371f558c0e870ef7838b72ec254","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/propagation"]},
"group#65e50cac73f5a093d17ee355128781f965cbf2c18ec7c8e502ecdd5f22f2f0c9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"65e50cac73f5a093d17ee355128781f965cbf2c18ec7c8e502ecdd5f22f2f0c9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/raw.mount.options"]},
"group#7a80820ef1a0567d2e0f0696f1a9e400b4c92fd5adc0c83f35c95370e1095b80":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7a80820ef1a0567d2e0f0696f1a9e400b4c92fd5adc0c83f35c95370e1095b80","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/readonly"]},
"group#5f59ffdcc276ad48852d8d54e579395509324ee032841551c10b6b0f7ac1f816":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5f59ffdcc276ad48852d8d54e579395509324ee032841551c10b6b0f7ac1f816","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/recursive"]},
"group#201002b3373fe09c0b67c3e9680b369893ef5abb93c3773b0fe6679ea3e46ea8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"201002b3373fe09c0b67c3e9680b369893ef5abb93c3773b0fe6679ea3e46ea8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/required"]},
"group#2ee2ffaeb0f8768984ae95011141a0d7d182483ab73597dafda155d33bf2ac13":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2ee2ffaeb0f8768984ae95011141a0d7d182483ab73597dafda155d33bf2ac13","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/shift"]},
"group#b6fc7474e03f6e9f24f9915228f0d342fdda5d6ca77697d817232366240e2f77":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6fc7474e03f6e9f24f9915228f0d342fdda5d6ca77697d817232366240e2f77","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/size"]},
"group#482e9add63fb0d3dc2706e9726c0ecf95f0ca1469e26f5be1820584c388d9cd8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"482e9add63fb0d3dc2706e9726c0ecf95f0ca1469e26f5be1820584c388d9cd8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/size.state"]},
"group#92cc46f703446bab8336feabd97a344d7bbb564c2eaf582ae60a15560c286031":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92cc46f703446bab8336feabd97a344d7bbb564c2eaf582ae60a15560c286031","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/source"]},
"group#3a7b92b93b2f346a809780d1d3324d6541f48a2fef78dd660debc94939d6818f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a7b92b93b2f346a809780d1d3324d6541f48a2fef78dd660debc94939d6818f","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/type"]},
"group#c18c170fbd48e16428f7542086238e1aee61a6ccddd37970978f73ac3d6bc257":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c18c170fbd48e16428f7542086238e1aee61a6ccddd37970978f73ac3d6bc257","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/wwn"]},
"group#daa810769a7943eec7d5b38b698c8e17dea5c391fb7d864ce1a20b8c88734679":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"daa810769a7943eec7d5b38b698c8e17dea5c391fb7d864ce1a20b8c88734679","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10"]},
"group#fcf67357fc9923a077afb2ffc2e92a935f59308f8f55c47976a85567c43c8858":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[60,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcf67357fc9923a077afb2ffc2e92a935f59308f8f55c47976a85567c43c8858","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/firmware"]},
"group#3c5ea60bdcbbfd956c54bae8729ee99615a06004bb96bf82f2dbe1df6ad6d4ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c5ea60bdcbbfd956c54bae8729ee99615a06004bb96bf82f2dbe1df6ad6d4ae","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/type"]},
"group#61f19623c7035855e7d0434b7b2a7ceb75da8a05a0499ddd73cea1ac146bcb0a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61f19623c7035855e7d0434b7b2a7ceb75da8a05a0499ddd73cea1ac146bcb0a","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/11"]},
"group#534d7f71e7a49d21f42a1c87f29f88afa610a488621a620c49678eef02575dca":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_51bbe785b2ad7aa5ac3087e7_structured-v3_3","chunk_sha256":"37fc7a2d98959d949c67fb5e8620a871bfde8c730604f6db5711aa018e2a3b20","source_sha256":"36c920396bcadbb6d764bbf0dc3c9f464830912aed8f3b189120463bc679bc2b","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/content/rev5/resources/xml/fedramp_values.xml","version_id":"ver_51bbe785b2ad7aa5ac3087e7"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"534d7f71e7a49d21f42a1c87f29f88afa610a488621a620c49678eef02575dca","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/11/object/type"]},
"group#db2e559611887c6b4c8e11011e48808c1f6e9220cb2f54afbf9c444ccb3988a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,990],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"db2e559611887c6b4c8e11011e48808c1f6e9220cb2f54afbf9c444ccb3988a6","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2"]},
"group#62c7ddda436e707d4f0f46f5d166f57781df8cc4ef836028921ca1200c6abfe9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62c7ddda436e707d4f0f46f5d166f57781df8cc4ef836028921ca1200c6abfe9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/gid"]},
"group#4acc80e76263fb61948e452863e5fa1ca4b5f6df290e1b81aec95ab80ccabf49":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4acc80e76263fb61948e452863e5fa1ca4b5f6df290e1b81aec95ab80ccabf49","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/major"]},
"group#74e7afa355e145175c0e37efa633f42a82d9596dc13f766795833f439042f376":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74e7afa355e145175c0e37efa633f42a82d9596dc13f766795833f439042f376","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/minor"]},
"group#e3b0923c423e651766db328ef61cd79260a60cc7ff2abc603faa73f4cc4bcb1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3b0923c423e651766db328ef61cd79260a60cc7ff2abc603faa73f4cc4bcb1e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/mode"]},
"group#c38b447cf7674b49d5a75ef02599c49f0a002d273874bdfbdf037535b10377d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c38b447cf7674b49d5a75ef02599c49f0a002d273874bdfbdf037535b10377d6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/path"]},
"group#d04ba59e7efd732ca46dc613d427de55f80065cac5ce6bdbaecac85d25c41cf3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d04ba59e7efd732ca46dc613d427de55f80065cac5ce6bdbaecac85d25c41cf3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/required"]},
"group#4974cff0d4dea1f28e6c55bccb065639146d458eadf2f1f338ab3dd3af1259e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4974cff0d4dea1f28e6c55bccb065639146d458eadf2f1f338ab3dd3af1259e4","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/source"]},
"group#d5d2c4b9e87a6540a3005836d763cb4e1cab066b0479bdbb1fcd05942bf4da16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5d2c4b9e87a6540a3005836d763cb4e1cab066b0479bdbb1fcd05942bf4da16","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/type"]},
"group#19961854eb11b983b3ad01d6f861aae8b34c68f20e51ab1e818337e5113e1944":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"19961854eb11b983b3ad01d6f861aae8b34c68f20e51ab1e818337e5113e1944","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/uid"]},
"group#7f7e622a2ddb7e71262a08b711bd890f93477a5bff2bff8e92caff2f712a83ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f7e622a2ddb7e71262a08b711bd890f93477a5bff2bff8e92caff2f712a83ad","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3"]},
"group#97f34a0cdd7414374a789ae922bc6d37b72e880f62eb5008025ae80d0fff73c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,1000],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97f34a0cdd7414374a789ae922bc6d37b72e880f62eb5008025ae80d0fff73c6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/gid"]},
"group#79950c9ae25e948225594eee1e7340f5dce2fc243a119b98498829ae4019babd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79950c9ae25e948225594eee1e7340f5dce2fc243a119b98498829ae4019babd","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/major"]},
"group#e6c8d3501ed70e1e1416c70a167a320c8de7f020e79f374d65289b68d4aeee11":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6c8d3501ed70e1e1416c70a167a320c8de7f020e79f374d65289b68d4aeee11","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/minor"]},
"group#23893de37215de5e98c593a302569a11e5289dafe60cdf3bc5594f9240e61dac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23893de37215de5e98c593a302569a11e5289dafe60cdf3bc5594f9240e61dac","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/mode"]},
"group#5f7ea6cc1e2f81ec9c10beb3e537fd168b896e3525100302136f5d6221d8c1a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f7ea6cc1e2f81ec9c10beb3e537fd168b896e3525100302136f5d6221d8c1a8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/path"]},
"group#8a423b39aab8886cb03c3266e191527f3778241dec6f95dbcced57eb94ee74ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a423b39aab8886cb03c3266e191527f3778241dec6f95dbcced57eb94ee74ef","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/required"]},
"group#208ca553159b383f6a0dd44062b4360adce44ddac7f872fa02d6ffb3ca61609a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"208ca553159b383f6a0dd44062b4360adce44ddac7f872fa02d6ffb3ca61609a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/source"]},
"group#291b31fd911ae141f45434f2e6d83e96bbcca209487ff7138d82d2b0f4138028":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"291b31fd911ae141f45434f2e6d83e96bbcca209487ff7138d82d2b0f4138028","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/type"]},
"group#0f4af4e290954499e85bdfd5ca641bec705d5809cdae214bf71fa49ebc11a713":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_54","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":660,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"0f4af4e290954499e85bdfd5ca641bec705d5809cdae214bf71fa49ebc11a713","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/uid"]},
"group#61f1d19a4d0970b05240a5cb68286ebb24bd65a1dcc8353f797d122786b80779":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61f1d19a4d0970b05240a5cb68286ebb24bd65a1dcc8353f797d122786b80779","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4"]},
"group#3dd03fa08ce22edba8339902cfeac8f43a94eee92a7a6684ce51b5786e295f26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3dd03fa08ce22edba8339902cfeac8f43a94eee92a7a6684ce51b5786e295f26","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/busnum"]},
"group#4d919e23ee7f215303b8386da4f7efd25c586aa5ccdaf9320f70ce55fb6f1c5d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4d919e23ee7f215303b8386da4f7efd25c586aa5ccdaf9320f70ce55fb6f1c5d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/devnum"]},
"group#0b684fe6b346dd73e9b495b9fb8947cbdd18b3942d1b7d56074b873c8f45470b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,1000],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0b684fe6b346dd73e9b495b9fb8947cbdd18b3942d1b7d56074b873c8f45470b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/gid"]},
"group#d8db5486020ba8fa9c0a483a966d75262694a3f019e09aca8cdd1ab4ce5eb2e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8db5486020ba8fa9c0a483a966d75262694a3f019e09aca8cdd1ab4ce5eb2e1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/mode"]},
"group#3598dc9999a66ba3c5f55f32fc1f3a5440729f8056ba5e07350a3e8274e0b4e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3598dc9999a66ba3c5f55f32fc1f3a5440729f8056ba5e07350a3e8274e0b4e0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/productid"]},
"group#7e19db9b82c93847035b9c645d59952e6e587a1d44651019702c66cdbf5f2040":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e19db9b82c93847035b9c645d59952e6e587a1d44651019702c66cdbf5f2040","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/required"]},
"group#32aecd23741f85f690640bb70a7d429e94fad082c8082707b662fe2a76de75e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"32aecd23741f85f690640bb70a7d429e94fad082c8082707b662fe2a76de75e3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/serial"]},
"group#dd37284cf86ad424ece6d6743f0a4e818383739c87872f9c4e2de523dbe4ba5e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd37284cf86ad424ece6d6743f0a4e818383739c87872f9c4e2de523dbe4ba5e","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/type"]},
"group#ec4f4d33e95c8abb818af0c857dc4f878c35b18b87dbc053953c4f7b5f2d3bc7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ec4f4d33e95c8abb818af0c857dc4f878c35b18b87dbc053953c4f7b5f2d3bc7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/uid"]},
"group#4fb290a3058984649d5f6b80eb7cf5d3cc084512a83666626346f352a74596c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fb290a3058984649d5f6b80eb7cf5d3cc084512a83666626346f352a74596c9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/vendorid"]},
"group#4d0b86a286a9494f28294cf147c9b78485803086d3fe82d5fac02b20c5fe077f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4d0b86a286a9494f28294cf147c9b78485803086d3fe82d5fac02b20c5fe077f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5"]},
"group#40298c7c0c8f538bc00aadaa03d6b19143e1f1c9e29a3107df2c6e428bc3ca8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40298c7c0c8f538bc00aadaa03d6b19143e1f1c9e29a3107df2c6e428bc3ca8c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/gid"]},
"group#d830dd5eb9793f0a387aa01dc9b443389e4c626bab77b102899d023a1038d1e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d830dd5eb9793f0a387aa01dc9b443389e4c626bab77b102899d023a1038d1e9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/id"]},
"group#96c4f3fe0cb0ea93608a4e0aeea723db749fc894eb63c3361362e6f06994ede0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96c4f3fe0cb0ea93608a4e0aeea723db749fc894eb63c3361362e6f06994ede0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mdev"]},
"group#f2e48d55f689cacb6c53633ad08d53ae01b3a4401be2ed83a9e88945139a567b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2e48d55f689cacb6c53633ad08d53ae01b3a4401be2ed83a9e88945139a567b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.ci"]},
"group#f3d6e2229a77f56295abf322df9b903b8bdeb15441cc04604a654b2ca76dcffe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3d6e2229a77f56295abf322df9b903b8bdeb15441cc04604a654b2ca76dcffe","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.gi"]},
"group#784c2548fcda7bc80b299b3894c9a1cf6098afd99644e19b3227c91c43233e8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"784c2548fcda7bc80b299b3894c9a1cf6098afd99644e19b3227c91c43233e8c","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.uuid"]},
"group#0585e2fc7171576c4bd7d48af9f692f6c8972516a005033dac107a386e038ab5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0585e2fc7171576c4bd7d48af9f692f6c8972516a005033dac107a386e038ab5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mode"]},
"group#d5e94931d3c3cab4ad0fa2af88c59d60bffdb37889dc697146ed14c1b42fec80":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5e94931d3c3cab4ad0fa2af88c59d60bffdb37889dc697146ed14c1b42fec80","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/pci"]},
"group#b9f2492c2368128a3cb17c9d14c47b80ac54cb56b51975e4101b286a3de0af6b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9f2492c2368128a3cb17c9d14c47b80ac54cb56b51975e4101b286a3de0af6b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/productid"]},
"group#f6f66012d6f02d6593854a2ba17fac4ca60d49f0f30d8afa2b69d7d271020986":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6f66012d6f02d6593854a2ba17fac4ca60d49f0f30d8afa2b69d7d271020986","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/type"]},
"group#824fb68324767d038f440d6a8c6be9637e36d09d66e20ea3e59d99eb241aaca3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,1000],"pii":[160,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"824fb68324767d038f440d6a8c6be9637e36d09d66e20ea3e59d99eb241aaca3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/uid"]},
"group#9d5fb8b844ce1b3acd1facf420c5d471baa3e71acee69d95e088d77948eddcf9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9d5fb8b844ce1b3acd1facf420c5d471baa3e71acee69d95e088d77948eddcf9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/vendorid"]},
"group#525e0303f9407e6a5d5070a49b22402b90cf481c0c227a2c531e81dc153ac7d4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"525e0303f9407e6a5d5070a49b22402b90cf481c0c227a2c531e81dc153ac7d4","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6"]},
"group#0caba4236673aa594492ca3f36af1e75d40c16ffa568d898420cb35c5fa60673":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0caba4236673aa594492ca3f36af1e75d40c16ffa568d898420cb35c5fa60673","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/hwaddr"]},
"group#2cdff9300ab4a98768c0491881b1e52bbd04e8db95058b62c5021eabc8efe2e3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cdff9300ab4a98768c0491881b1e52bbd04e8db95058b62c5021eabc8efe2e3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/mtu"]},
"group#4b18768951fd58f653574df0ebccf1a94a4c11f6565d1af76e2ff014a4e70b94":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b18768951fd58f653574df0ebccf1a94a4c11f6565d1af76e2ff014a4e70b94","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/name"]},
"group#2596e728032421e96bceeefac9588d44fb2b826390d8651321e40b5c3aee4e62":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2596e728032421e96bceeefac9588d44fb2b826390d8651321e40b5c3aee4e62","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/parent"]},
"group#a314655e60a381b4c102ebf0f1cbb8522a4bbcc326d8c63edd658567d7b5b6fb":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a314655e60a381b4c102ebf0f1cbb8522a4bbcc326d8c63edd658567d7b5b6fb","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/type"]},
"group#e2b211c8852e0f6cf39924cbc8244f5cfd9b4d972575b4661b9d9a17a1ed3022":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e2b211c8852e0f6cf39924cbc8244f5cfd9b4d972575b4661b9d9a17a1ed3022","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7"]},
"group#35b3724d34dde48626e67b87b4c6e159c8dc0c595f014c45b1e2d20234a02814":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35b3724d34dde48626e67b87b4c6e159c8dc0c595f014c45b1e2d20234a02814","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/gid"]},
"group#d0d2ea6830a7a79526605b644d60accb2f13de132aba6d5a628a7aea8446e01f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d0d2ea6830a7a79526605b644d60accb2f13de132aba6d5a628a7aea8446e01f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/mode"]},
"group#e320d4b0d47e31e866178a634baf3d86305510093deab908dcacef2c11f78103":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e320d4b0d47e31e866178a634baf3d86305510093deab908dcacef2c11f78103","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/nat"]},
"group#cab1cfead9490e8e47322b8904f9da4047013921dbd1f862b324ef7202580f7f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cab1cfead9490e8e47322b8904f9da4047013921dbd1f862b324ef7202580f7f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/proxy_protocol"]},
"group#f9ced7ec1c1501f1ae385cfff2aea6bfa6fce473b7eb8058a16bdd8a1fb61c54":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9ced7ec1c1501f1ae385cfff2aea6bfa6fce473b7eb8058a16bdd8a1fb61c54","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/security.gid"]},
"group#cbc70240b7878485332186ff0b11cb36bc771beedda9a363c6f1d3c7111dfcee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,1000],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cbc70240b7878485332186ff0b11cb36bc771beedda9a363c6f1d3c7111dfcee","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/security.uid"]},
"group#ef4684a3ae103648a72cda72fec680c338c6ff98fb3c3610baf6a4136fcebecd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef4684a3ae103648a72cda72fec680c338c6ff98fb3c3610baf6a4136fcebecd","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/type"]},
"group#e2b7d9622ac6e214ac01d8a97cba49fc35002553ce80666ec840045c34de51b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e2b7d9622ac6e214ac01d8a97cba49fc35002553ce80666ec840045c34de51b8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/uid"]},
"group#d78ef93ac5bae13550d3b9a2cd65c4c87415ef5d982a16b3bd1abf1a330048db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d78ef93ac5bae13550d3b9a2cd65c4c87415ef5d982a16b3bd1abf1a330048db","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8"]},
"group#13f0965f3819859fc78ddbe4bcb1bd676bde331d5f1a807cd987e9fc9ba434c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"13f0965f3819859fc78ddbe4bcb1bd676bde331d5f1a807cd987e9fc9ba434c3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/gid"]},
"group#5023843679fd04f3407d0d5cfacd80d97dd328522b719b6f79c24d1f96ed13c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5023843679fd04f3407d0d5cfacd80d97dd328522b719b6f79c24d1f96ed13c0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/mode"]},
"group#535de3ce3ffdb4c68edda5d802e60612eb05c46a8f8e92231955f0188d463f43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"535de3ce3ffdb4c68edda5d802e60612eb05c46a8f8e92231955f0188d463f43","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/pci"]},
"group#4a2556708f604c90abe510f94f89797f66356ae00dc226ab7435378014f30519":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4a2556708f604c90abe510f94f89797f66356ae00dc226ab7435378014f30519","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/productid"]},
"group#5fc2336d0a3b7a325a86dccaafc58eaa17a9b1cd6a58f3c6fae95fc181fa89ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fc2336d0a3b7a325a86dccaafc58eaa17a9b1cd6a58f3c6fae95fc181fa89ac","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/required"]},
"group#bd730fae56d3ed375d9e0346abb2742c5285e1d3e2b50d2e197ae36e4553a617":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd730fae56d3ed375d9e0346abb2742c5285e1d3e2b50d2e197ae36e4553a617","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/type"]},
"group#7d18bc4ea6bb4232876f897dd85c76ac540370bf42c0d91a07854e38a49101e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7d18bc4ea6bb4232876f897dd85c76ac540370bf42c0d91a07854e38a49101e7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/uid"]},
"group#1cf794dc80db008c2846bd129a6c81d17ae28b32578a581fec3be41511b2a34a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1cf794dc80db008c2846bd129a6c81d17ae28b32578a581fec3be41511b2a34a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/vendorid"]},
"group#b634ca1699247fcdd8a8262e98dfd808eeee33aa3b6d006b49580e8f54d9c27b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b634ca1699247fcdd8a8262e98dfd808eeee33aa3b6d006b49580e8f54d9c27b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9"]},
"group#ce8369174957e37f711948c855df44d3b57623ccc1f5c2fcc48338c830ed0aca":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce8369174957e37f711948c855df44d3b57623ccc1f5c2fcc48338c830ed0aca","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/type"]},
"group#f6b5c6c7293f1195a6cd29f4c0747bc568b59efa35082b75e3af99d7a3c51b79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[60,940],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6b5c6c7293f1195a6cd29f4c0747bc568b59efa35082b75e3af99d7a3c51b79","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config/field_type/map"]},
"group#332dd1b5381062066d9b14c54d75379c657babc10ea1afa7faf63f8e8270a9d4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"structural_metadata","ip":[20,980],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"332dd1b5381062066d9b14c54d75379c657babc10ea1afa7faf63f8e8270a9d4","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config/field_type/map/@key"]},
"group#12bfb60667da61bf52a236b90ef4a4467aeaf1217a11174c5549f262be15bf71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"12bfb60667da61bf52a236b90ef4a4467aeaf1217a11174c5549f262be15bf71","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array"]},
"group#4cd334b6b85d836a6584b9852ef7ee4bb8475202c613a7431bedb11589ff8933":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4cd334b6b85d836a6584b9852ef7ee4bb8475202c613a7431bedb11589ff8933","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0"]},
"group#5a894dce26391cf29b9e7c5e478ad03f9e536aa1b7f5236131077d970555d533":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a894dce26391cf29b9e7c5e478ad03f9e536aa1b7f5236131077d970555d533","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/acceleration"]},
"group#60cddbe8e8e3675e4484da919a9ee560714b8af26331775721f3c2db1e085f55":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60cddbe8e8e3675e4484da919a9ee560714b8af26331775721f3c2db1e085f55","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/boot.priority"]},
"group#bb6da1cdd8107d653924c8830a7e69336a9a2abafe87bac78cd0a2b4dcee4498":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb6da1cdd8107d653924c8830a7e69336a9a2abafe87bac78cd0a2b4dcee4498","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/connected"]},
"group#891aa0a0050738b84478fba4dd5a77ac00316ae1421640e3f862763cdf8b6593":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"891aa0a0050738b84478fba4dd5a77ac00316ae1421640e3f862763cdf8b6593","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/gvrp"]},
"group#222306a12c80e81cfdfe9afedf09183f7f952124d6712f512a2455600ff8d872":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"222306a12c80e81cfdfe9afedf09183f7f952124d6712f512a2455600ff8d872","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/host_name"]},
"group#6f4ce0d7a25010bc41421d63b6621fbe7584ddc1c97042570c0d5ef77e31d762":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[280,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6f4ce0d7a25010bc41421d63b6621fbe7584ddc1c97042570c0d5ef77e31d762","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/hwaddr"]},
"group#dc9e9791f5091f0c588b0ac76ff256d3baa2e7e5c12944cf02aaa80be0c64a86":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1179","chunk_sha256":"cce6d6d9d362dc29230a480cd7e76105ebadb8aec1ddfe59eef80ea41d5cff35","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"dc9e9791f5091f0c588b0ac76ff256d3baa2e7e5c12944cf02aaa80be0c64a86","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/io.bus"]},
"group#640b5c9b9e74076cf48fec94798f9b566511a55e2e88e113990cd56fc2d3eff0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[340,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"640b5c9b9e74076cf48fec94798f9b566511a55e2e88e113990cd56fc2d3eff0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.address"]},
"group#45abb2318ce046358359cc8bd782c3843ab48045c9b2cd86eb4a51e3ae9bf780":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"45abb2318ce046358359cc8bd782c3843ab48045c9b2cd86eb4a51e3ae9bf780","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.gateway"]},
"group#73e02ba33b7d4a0a7062ded877d8e7defeda0d34444a4a34ef3acebf70c09750":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73e02ba33b7d4a0a7062ded877d8e7defeda0d34444a4a34ef3acebf70c09750","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_address"]},
"group#561d5900916bbea80c9bb8be2d9f5cf1c709e12295e27b4e8741ddd1119609e9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"561d5900916bbea80c9bb8be2d9f5cf1c709e12295e27b4e8741ddd1119609e9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_tables"]},
"group#bd9d4ef7df8191fbad4c98bdebfc26db2d3c6aa8d533ba701aa965aa9da7d6fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bd9d4ef7df8191fbad4c98bdebfc26db2d3c6aa8d533ba701aa965aa9da7d6fd","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.routes"]},
"group#6f534961e2e71626c8008604c7861005671b065b3547644d8875b4d47accd147":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f534961e2e71626c8008604c7861005671b065b3547644d8875b4d47accd147","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.address"]},
"group#ae6be897462a1e661fdf8a6e965ad11f3b4a836a646937751d39b0173b4071b9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ae6be897462a1e661fdf8a6e965ad11f3b4a836a646937751d39b0173b4071b9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.gateway"]},
"group#8a6b4e380203ec76426ecbc320298bdd41e5b1f4c0be602d859c6e507853b7c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8a6b4e380203ec76426ecbc320298bdd41e5b1f4c0be602d859c6e507853b7c6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.routes"]},
"group#c2c3c296f93c2a32a244e743f6442f2ec2ab829e33d7ecc0f63fe907bdda0814":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c2c3c296f93c2a32a244e743f6442f2ec2ab829e33d7ecc0f63fe907bdda0814","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.egress"]},
"group#eeb9a9310db5ca4d5b492ea5e05c1fe9105662726d4d708576f6e01650a424f7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eeb9a9310db5ca4d5b492ea5e05c1fe9105662726d4d708576f6e01650a424f7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.ingress"]},
"group#f1098cc26bd6aaa978ccc702e11b9fd9fa6c69cb67f2227e8a27f0db636418ac":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f1098cc26bd6aaa978ccc702e11b9fd9fa6c69cb67f2227e8a27f0db636418ac","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.max"]},
"group#070de065879a8733087f338d82af2e5baf1ec388c850fd159332c626d3ef333c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"070de065879a8733087f338d82af2e5baf1ec388c850fd159332c626d3ef333c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.priority"]},
"group#4b6297580cf694d38cad6ff90775cccd769f5743c8c61c4007e58a58f33b1013":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4b6297580cf694d38cad6ff90775cccd769f5743c8c61c4007e58a58f33b1013","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/mode"]},
"group#5612a2ba774f9572bc147740d502b7047a40a75ddb18dd39b3b6af4de3d0d593":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5612a2ba774f9572bc147740d502b7047a40a75ddb18dd39b3b6af4de3d0d593","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/mtu"]},
"group#a9b0d1314ef2991390e8f5bba02a78ce7e1c4488b80ba563edc511826896f513":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a9b0d1314ef2991390e8f5bba02a78ce7e1c4488b80ba563edc511826896f513","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/name"]},
"group#9a90c2ed4cbca18728d0a05ef84acdd5d811124a111e395b7447d6db08a672b2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a90c2ed4cbca18728d0a05ef84acdd5d811124a111e395b7447d6db08a672b2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/network"]},
"group#7d4c168fc7a8621ff55481a0307855a5a75eedc2fe7f5dd3a67a68d987009516":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d4c168fc7a8621ff55481a0307855a5a75eedc2fe7f5dd3a67a68d987009516","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/parent"]},
"group#38d8ad6a60f78504d205840e5cc7c86b5690ba85b60505294a447d558841d9ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38d8ad6a60f78504d205840e5cc7c86b5690ba85b60505294a447d558841d9ca","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/pci"]},
"group#ad2c344fdc23e6a74ef0fd7fa2efb1d68463aa14e777f177580d717cda3462c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad2c344fdc23e6a74ef0fd7fa2efb1d68463aa14e777f177580d717cda3462c2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/productid"]},
"group#383f19b8287f47cf36d8061bde11735ebfdc10731a7e76572ec55ca8fc3c97cf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"383f19b8287f47cf36d8061bde11735ebfdc10731a7e76572ec55ca8fc3c97cf","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/queue.tx.length"]},
"group#fbda872e03a7b1a1fbbd90f027ce7d7e3ddfe7b3a6168086f75347cbd1b25ac8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbda872e03a7b1a1fbbd90f027ce7d7e3ddfe7b3a6168086f75347cbd1b25ac8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.acls"]},
"group#593e8bcc2e895348912aa15541bbe8936b42312c56f610e5816a38824b0dfcc8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"593e8bcc2e895348912aa15541bbe8936b42312c56f610e5816a38824b0dfcc8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv4_filtering"]},
"group#99c8c0cc4b47def47531249eeb6b552a15d84bd10e346496e0585cc68656aa50":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"99c8c0cc4b47def47531249eeb6b552a15d84bd10e346496e0585cc68656aa50","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv6_filtering"]},
"group#dc327de9094bfbfbda5c954e4264f2e22b24558114c7b4bf4a46ac9724e28dfa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dc327de9094bfbfbda5c954e4264f2e22b24558114c7b4bf4a46ac9724e28dfa","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.mac_filtering"]},
"group#fb0461710c71d353b74dee373efd2ac3d3ba475418f2a1c0ead2402e9c8f5760":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fb0461710c71d353b74dee373efd2ac3d3ba475418f2a1c0ead2402e9c8f5760","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.port_isolation"]},
"group#0428ee52b1c85a511c8a156ff70bb43dce631f531500d9fd524ce104e7da0bc0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0428ee52b1c85a511c8a156ff70bb43dce631f531500d9fd524ce104e7da0bc0","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/type"]},
"group#418e87e01201524fedb638aa778056132d4138f7274a5a2405d8aa5600829962":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"418e87e01201524fedb638aa778056132d4138f7274a5a2405d8aa5600829962","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vendorid"]},
"group#8894953aa7dca59fea6065d686c07f66e16cc9c153033209c477c0a5c9ac1814":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8894953aa7dca59fea6065d686c07f66e16cc9c153033209c477c0a5c9ac1814","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vlan"]},
"group#6da26c40afdf003f3e172bfa5cc1ef3c1fa155686f3a5a3c83fb636925c1dff8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6da26c40afdf003f3e172bfa5cc1ef3c1fa155686f3a5a3c83fb636925c1dff8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vlan.tagged"]},
"group#5079a600807b4ef563ff44f5c35347d953ee1c6ac5917dd54ff5d7f4d5e16f84":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5079a600807b4ef563ff44f5c35347d953ee1c6ac5917dd54ff5d7f4d5e16f84","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vrf"]},
"group#bd0cc7ae6c1543313ce414d0677b2edae2fd9299ffd50a584bbdff55ac85a898":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bd0cc7ae6c1543313ce414d0677b2edae2fd9299ffd50a584bbdff55ac85a898","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1"]},
"group#f3f48ebcc209e192414675ac877dab44c6b6de8352594424ef465e3aef32e1e5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f3f48ebcc209e192414675ac877dab44c6b6de8352594424ef465e3aef32e1e5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/boot.priority"]},
"group#40d62dc02b0168f711b158c780dd149999b942aa168987124ce2e5688baab4c7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"40d62dc02b0168f711b158c780dd149999b942aa168987124ce2e5688baab4c7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/ceph.cluster_name"]},
"group#7498b3a952c3232bb3b6d4eac1fb65356a052c6257db07ce7d873ad4046dd635":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"7498b3a952c3232bb3b6d4eac1fb65356a052c6257db07ce7d873ad4046dd635","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/ceph.user_name"]},
"group#b55733557b3388ff640b22ab6569190e5d7b8ccde2582e5e5b1fc1dd6030e1e0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b55733557b3388ff640b22ab6569190e5d7b8ccde2582e5e5b1fc1dd6030e1e0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/io.bus"]},
"group#90b8462d71b36267ea9761f689997d8b43db255c23d0da413eca1aa15c4fccfc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"90b8462d71b36267ea9761f689997d8b43db255c23d0da413eca1aa15c4fccfc","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/io.cache"]},
"group#c94c48b3bc52cfce453e477288970a141eccaa262236704f1c461204e2751132":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c94c48b3bc52cfce453e477288970a141eccaa262236704f1c461204e2751132","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.max"]},
"group#289e82bf493d254f2ebd585f1d1e570b6ac60634af4eb14174056e2d8fabfc19":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"289e82bf493d254f2ebd585f1d1e570b6ac60634af4eb14174056e2d8fabfc19","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.read"]},
"group#8133a6206861343b818c0896c31c136026487c5682718e4e62d190d8e1907e53":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8133a6206861343b818c0896c31c136026487c5682718e4e62d190d8e1907e53","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.write"]},
"group#4915e89302c682a4cf0b3691ac7470aabde1851840821cfe535f647965fbffcb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4915e89302c682a4cf0b3691ac7470aabde1851840821cfe535f647965fbffcb","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/path"]},
"group#f4c8c30d77017f95e9b8e48803b5272832106e48688374f5f1c8ec42bcd95c56":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f4c8c30d77017f95e9b8e48803b5272832106e48688374f5f1c8ec42bcd95c56","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/pool"]},
"group#7753a378ca96669702a0716a6ad8779176e08726753d1139a9f3961e6cc920d6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7753a378ca96669702a0716a6ad8779176e08726753d1139a9f3961e6cc920d6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/propagation"]},
"group#da2648f04de28e2aa698b1bb8652fedd39227a306a81433a5235149b9b81fa46":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"da2648f04de28e2aa698b1bb8652fedd39227a306a81433a5235149b9b81fa46","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/raw.mount.options"]},
"group#756ececc9372fa64e976493bb95641d52e9712bcc85327bee34a92e1b3bc82be":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"756ececc9372fa64e976493bb95641d52e9712bcc85327bee34a92e1b3bc82be","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/readonly"]},
"group#c6e5b2a831b88aa53ea63c5d2c6b09366db41c70c1a56a104d124115ad061192":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6e5b2a831b88aa53ea63c5d2c6b09366db41c70c1a56a104d124115ad061192","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/recursive"]},
"group#e4aad0b851e520912dc2216416a74d0a7941e0e73f55c998b91f95676fe3a117":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4aad0b851e520912dc2216416a74d0a7941e0e73f55c998b91f95676fe3a117","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/required"]},
"group#d98274ff9eb9cec5ef70a1bc483fbe14cd8f225747daddd788de8e21a46fdf42":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d98274ff9eb9cec5ef70a1bc483fbe14cd8f225747daddd788de8e21a46fdf42","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/shift"]},
"group#6036811bc18001be4a1ab05c50fb17cc355fb0c8587cad3633dffaf0d24c0cb1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6036811bc18001be4a1ab05c50fb17cc355fb0c8587cad3633dffaf0d24c0cb1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/size"]},
"group#e4e453219f1cb6e409af78bbd5e21a1616dd713fbec553e00a89a9cfd267b1a7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e4e453219f1cb6e409af78bbd5e21a1616dd713fbec553e00a89a9cfd267b1a7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/size.state"]},
"group#ede4e368e4e03425fa7304f3c783666b9c64be7eb7cd2b3138f85e015d8bd284":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ede4e368e4e03425fa7304f3c783666b9c64be7eb7cd2b3138f85e015d8bd284","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/source"]},
"group#d1fae19da3fedee82210af0d0074efcb078c7165953a8327eb0a2b5f177a9365":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1fae19da3fedee82210af0d0074efcb078c7165953a8327eb0a2b5f177a9365","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/type"]},
"group#f47196323b5b42f0c412f38f7801134fd55ed105c27e0a0ce0d9ce772398922b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f47196323b5b42f0c412f38f7801134fd55ed105c27e0a0ce0d9ce772398922b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/wwn"]},
"group#e33a0a65aa37321397781b652837b675a30b79b6fccb7983dd9e23c5a66a49a1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e33a0a65aa37321397781b652837b675a30b79b6fccb7983dd9e23c5a66a49a1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10"]},
"group#4f433cde9f6f08ac4f39a20b2cb6467f51f6d73a41397d3309bcd1b9190184e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[60,950],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f433cde9f6f08ac4f39a20b2cb6467f51f6d73a41397d3309bcd1b9190184e8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/firmware"]},
"group#6e7fd46d4a3cb008cb3d9644c34d5aa0cf23e1a4974853949997eb23e87010c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e7fd46d4a3cb008cb3d9644c34d5aa0cf23e1a4974853949997eb23e87010c7","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/type"]},
"group#c347014c13593ce440dfbaec2bc3dc0ffe775f1f229e5a88a50f334f7fdff825":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c347014c13593ce440dfbaec2bc3dc0ffe775f1f229e5a88a50f334f7fdff825","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/11"]},
"group#63d1f854043d06c0ce609ca7103e853adb719b7858f6582e83002d5a10f14129":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63d1f854043d06c0ce609ca7103e853adb719b7858f6582e83002d5a10f14129","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/11/object/type"]},
"group#dbd87c9bf562c4bb530680d01f128cd39ff8060eb873f5fc684d1432231ff4a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dbd87c9bf562c4bb530680d01f128cd39ff8060eb873f5fc684d1432231ff4a3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2"]},
"group#ea59c109e97e330e18fd707a75e8200af999bfb64889782ff937939ede661cba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea59c109e97e330e18fd707a75e8200af999bfb64889782ff937939ede661cba","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/gid"]},
"group#3cd816aa78b2992f26463541cad0ae6e19b99b16d7b205a8f85a58202a558d18":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cd816aa78b2992f26463541cad0ae6e19b99b16d7b205a8f85a58202a558d18","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/major"]},
"group#c8f4b05f1d441ffde369a4fa18ba452c68680c0ef50d888e7bd37314089b3548":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8f4b05f1d441ffde369a4fa18ba452c68680c0ef50d888e7bd37314089b3548","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/minor"]},
"group#a7d001b022bd62679061993b95c2f8c2b6727a398f3d1391f2110ccb69de4f73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7d001b022bd62679061993b95c2f8c2b6727a398f3d1391f2110ccb69de4f73","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/mode"]},
"group#59184bdb3818e20d1c2f3fcaab72799ba7b9780f148d5c7412e5b63eb34966df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59184bdb3818e20d1c2f3fcaab72799ba7b9780f148d5c7412e5b63eb34966df","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/path"]},
"group#957523e98129bd4a2923dbaa8a1028d97d4b35ed35adc49fc50de936b7d55086":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"957523e98129bd4a2923dbaa8a1028d97d4b35ed35adc49fc50de936b7d55086","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/required"]},
"group#3dc9a610c3f8a070b3a19a5c50ad2187503c3841e5c80213efb31d16c8208236":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dc9a610c3f8a070b3a19a5c50ad2187503c3841e5c80213efb31d16c8208236","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/source"]},
"group#44c2e98734fcb8a692c22b795eed4d0089e4f481eeb48f6917f9b355cf494547":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44c2e98734fcb8a692c22b795eed4d0089e4f481eeb48f6917f9b355cf494547","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/type"]},
"group#889d2689fd8587a180a6f28e0d92208b5f1a44c079e4d9df35ec93923d5e65e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"889d2689fd8587a180a6f28e0d92208b5f1a44c079e4d9df35ec93923d5e65e2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/uid"]},
"group#b704ebb69af55e60b76c3553ef72b7471cc8c1478ffab375e4804e9cd1d84e66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b704ebb69af55e60b76c3553ef72b7471cc8c1478ffab375e4804e9cd1d84e66","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3"]},
"group#0c0cf0b9b4da16f3eaa4047966aa07f69fb979f294aa28dbb44a79a77c60e0b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0c0cf0b9b4da16f3eaa4047966aa07f69fb979f294aa28dbb44a79a77c60e0b3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/gid"]},
"group#71b3fc0a2ffec2bca2a8f2e4ef5ffab575033c41ea67f25203d7570157df3531":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71b3fc0a2ffec2bca2a8f2e4ef5ffab575033c41ea67f25203d7570157df3531","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/major"]},
"group#242d14411a29ad0e629e87d868eae51bd7bd577e0d5c315899eed46ccba2e6de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"242d14411a29ad0e629e87d868eae51bd7bd577e0d5c315899eed46ccba2e6de","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/minor"]},
"group#ce8b31f8c5b5386ec0fc1e963a32ee27d04693c67c898f47854f453e206e02de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ce8b31f8c5b5386ec0fc1e963a32ee27d04693c67c898f47854f453e206e02de","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/mode"]},
"group#678d54d475d0bd7b68d4eb7b89c729a4892a6e447b75d5f40bb08eb2c7d731f2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"678d54d475d0bd7b68d4eb7b89c729a4892a6e447b75d5f40bb08eb2c7d731f2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/path"]},
"group#ad784b891a64a90295f2e5e346569a61711b578e5bb137346b85c30f3c081a3b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad784b891a64a90295f2e5e346569a61711b578e5bb137346b85c30f3c081a3b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/required"]},
"group#5d177ad62e84abcbe76561af48ae64dac0aa0960bfd23d38d17fdee0619475d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d177ad62e84abcbe76561af48ae64dac0aa0960bfd23d38d17fdee0619475d5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/source"]},
"group#6df90b00ac341fd3f96d3def6231d4148410198cb644723d1fef9246741d79c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6df90b00ac341fd3f96d3def6231d4148410198cb644723d1fef9246741d79c6","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/type"]},
"group#3061308fc4d379126a39a9ef50964bb7ca2d1d10aee21f3d95154d12647891e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[20,990],"pii":[80,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3061308fc4d379126a39a9ef50964bb7ca2d1d10aee21f3d95154d12647891e3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/uid"]},
"group#2ec6e93f38ad148efd351e8a6c992015e928cd045b906090ab26c4ade1bfb321":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ec6e93f38ad148efd351e8a6c992015e928cd045b906090ab26c4ade1bfb321","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4"]},
"group#af28f4dba58a60c1fd9a09bee25c06066aa1d3f36023256407c7da2122a194e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"af28f4dba58a60c1fd9a09bee25c06066aa1d3f36023256407c7da2122a194e8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/busnum"]},
"group#a3c8eac8446de3fe91a8850efa49707cbc19672d7dd758a018b2faec34d43e6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a3c8eac8446de3fe91a8850efa49707cbc19672d7dd758a018b2faec34d43e6d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/devnum"]},
"group#7af8465d7f3af5ddad6485a75b084f72806431f24428c155fdd89e44801689c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7af8465d7f3af5ddad6485a75b084f72806431f24428c155fdd89e44801689c8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/gid"]},
"group#19f497c03d7ffb04dbef8db9b575fd00518853c4909a0ea064443d11ea775931":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19f497c03d7ffb04dbef8db9b575fd00518853c4909a0ea064443d11ea775931","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/mode"]},
"group#228d0a0ac4f80b798647a7f30c9f40484b5105b158ed2f16b909751536501a20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"228d0a0ac4f80b798647a7f30c9f40484b5105b158ed2f16b909751536501a20","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/productid"]},
"group#7fe215ce68c376b9ec992adfa5a893ae6b9f7782a4d60119140bb9966b75906e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7fe215ce68c376b9ec992adfa5a893ae6b9f7782a4d60119140bb9966b75906e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/required"]},
"group#476d05d1e60fa8a24560159444c6dfd20c08a855ede54a9983a821f41c31d6b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"476d05d1e60fa8a24560159444c6dfd20c08a855ede54a9983a821f41c31d6b8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/serial"]},
"group#0b4ea8f394da7af58e6809113b083f5589e716b3cf283dc8b57460bfe931925b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b4ea8f394da7af58e6809113b083f5589e716b3cf283dc8b57460bfe931925b","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/type"]},
"group#969839209aa22b4414f2db5ee3c587f588245245cdc3e9e042b5c40983191dbe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"969839209aa22b4414f2db5ee3c587f588245245cdc3e9e042b5c40983191dbe","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/uid"]},
"group#44941e201859a828102403fece954dee0e49554e49141e28596d4d28a8b00dad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"44941e201859a828102403fece954dee0e49554e49141e28596d4d28a8b00dad","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/vendorid"]},
"group#4e21ea88262ef5958e4a2b998954f3761a7b87e7aa8b60d9126b1d06c63ce502":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e21ea88262ef5958e4a2b998954f3761a7b87e7aa8b60d9126b1d06c63ce502","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5"]},
"group#4db98b247abedb6cdf8e304306b4aa43fae0be1835184317707ba20dc02e2b55":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4db98b247abedb6cdf8e304306b4aa43fae0be1835184317707ba20dc02e2b55","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/gid"]},
"group#282a4760fcda39678755e331b30c24b3b65dba1c8a367c1241ff9ff6d758573b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"282a4760fcda39678755e331b30c24b3b65dba1c8a367c1241ff9ff6d758573b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/id"]},
"group#2636576d617b4e56fb1575b174638dca8e298647929ffdcb0dc2cccda94d1a9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2636576d617b4e56fb1575b174638dca8e298647929ffdcb0dc2cccda94d1a9e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mdev"]},
"group#9f47b016d5b207eef05976383bbc4bc3b3c096c5cb0253c1ce00a6fe3dc7e8a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f47b016d5b207eef05976383bbc4bc3b3c096c5cb0253c1ce00a6fe3dc7e8a4","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.ci"]},
"group#053e22709fcdb5fd48c7ff36e77b5a1ca78c8817780be97f82d85d5beedeb9dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"053e22709fcdb5fd48c7ff36e77b5a1ca78c8817780be97f82d85d5beedeb9dd","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.gi"]},
"group#2951e23a5a3d08a6864c6a647bdfddac2b7220d9589108555fb6fbd4622f25d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2951e23a5a3d08a6864c6a647bdfddac2b7220d9589108555fb6fbd4622f25d8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.uuid"]},
"group#35313897083f1f201bd177faaaa90d201762277e25d2d11727deccc75d8b9a4a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35313897083f1f201bd177faaaa90d201762277e25d2d11727deccc75d8b9a4a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mode"]},
"group#e4ca4617bdbbfdd6991493651ac87a348d0ba0fa4bbde247ef8c4236cf32b2c1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4ca4617bdbbfdd6991493651ac87a348d0ba0fa4bbde247ef8c4236cf32b2c1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/pci"]},
"group#c34aec78a462a0122bc7146b43242e4d4c65208a7ac88c00c0beec410487424f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c34aec78a462a0122bc7146b43242e4d4c65208a7ac88c00c0beec410487424f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/productid"]},
"group#b7b6e51ca48bf2058bae128f1a08002fac393cb17064c5611a843e2ffddcc5bf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7b6e51ca48bf2058bae128f1a08002fac393cb17064c5611a843e2ffddcc5bf","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/type"]},
"group#99af790d977baa734afbbb37b3b6424cb549f6546a692326445ea60c2a73b716":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"99af790d977baa734afbbb37b3b6424cb549f6546a692326445ea60c2a73b716","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/uid"]},
"group#d5764714962f179773ff60d222b796e003e9f104d0a785d70228b587fdecf9ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5764714962f179773ff60d222b796e003e9f104d0a785d70228b587fdecf9ca","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/vendorid"]},
"group#1023cc2c51b638d72d9dd4b22858e1c580faeb0c2d770df1c82c3d0569440443":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1023cc2c51b638d72d9dd4b22858e1c580faeb0c2d770df1c82c3d0569440443","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6"]},
"group#4092814cf5a453d8231db346e3637f582b0f3848e5ca1375e7799f58e51cabfb":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_631","chunk_sha256":"2db60a89088f9ea75387bb5adf2bbad1135d5f40f1f6d045f2bd5c554a449591","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"4092814cf5a453d8231db346e3637f582b0f3848e5ca1375e7799f58e51cabfb","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/hwaddr"]},
"group#270cd4f8e45d15ca32fbd38333122668bd7434ab32f3bec276db6b7b69ee8d3d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"270cd4f8e45d15ca32fbd38333122668bd7434ab32f3bec276db6b7b69ee8d3d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/mtu"]},
"group#16351c6f249ddce2160dfcdf83ebe1113287a8281d08065bcc28d5c9dd22c9d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16351c6f249ddce2160dfcdf83ebe1113287a8281d08065bcc28d5c9dd22c9d0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/name"]},
"group#6d6d84185952daad78d8c5506d6165a9c701ebaf7cad12c98ced5a068d4a1f39":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d6d84185952daad78d8c5506d6165a9c701ebaf7cad12c98ced5a068d4a1f39","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/parent"]},
"group#d9549942fda2383711f2d43ffe3e7c52624285f56732a11568f619cfd0df48ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9549942fda2383711f2d43ffe3e7c52624285f56732a11568f619cfd0df48ca","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/type"]},
"group#76e9ff40e2b5e24a6015d0666d676d884145ca0a31ded40cfd329330bc51ff0a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"76e9ff40e2b5e24a6015d0666d676d884145ca0a31ded40cfd329330bc51ff0a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7"]},
"group#7c3d45963e992ded38666ebc3f68ce0f2a53ed44d2585a1b18d49ba72d18a838":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c3d45963e992ded38666ebc3f68ce0f2a53ed44d2585a1b18d49ba72d18a838","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/gid"]},
"group#b04e921e2899476c04874a1828a40fec1f7850924e4a71aa7d349bf2e66c6cda":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b04e921e2899476c04874a1828a40fec1f7850924e4a71aa7d349bf2e66c6cda","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/mode"]},
"group#beb3b733659ce446a477d1f9c28f4aa399b11741a6933969a9835b5eeb523e10":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"beb3b733659ce446a477d1f9c28f4aa399b11741a6933969a9835b5eeb523e10","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/nat"]},
"group#096d548deb2f1a1bef56276a28c992a94067aeb268aeb738db76972c34b94eec":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"096d548deb2f1a1bef56276a28c992a94067aeb268aeb738db76972c34b94eec","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/proxy_protocol"]},
"group#40a2b424cb657dec690dac9696b689a5c96224528f3b1fd1e692758da4336d7d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40a2b424cb657dec690dac9696b689a5c96224528f3b1fd1e692758da4336d7d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/security.gid"]},
"group#70d96589898070cfa6759bf548718dcc03a935a2dc6dce105d08be4b95cd008d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[260,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70d96589898070cfa6759bf548718dcc03a935a2dc6dce105d08be4b95cd008d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/security.uid"]},
"group#98029cd9781823ffe688563b13620a32822d6ef5da5cc316e9de18c2fa544ca6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98029cd9781823ffe688563b13620a32822d6ef5da5cc316e9de18c2fa544ca6","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/type"]},
"group#549bc3e117f55ac5edadd81ccb2c00ea300ba024fd9ed8588c914b3411278c21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"549bc3e117f55ac5edadd81ccb2c00ea300ba024fd9ed8588c914b3411278c21","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/uid"]},
"group#0a9512f67341e6f02f73b7bca098263fc6dc23b3e3356e08da41def2e421bba0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0a9512f67341e6f02f73b7bca098263fc6dc23b3e3356e08da41def2e421bba0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8"]},
"group#35e40c9463f65a7cba7566e081728c92dc29a5a376d34370d9cd773bcbfc3796":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35e40c9463f65a7cba7566e081728c92dc29a5a376d34370d9cd773bcbfc3796","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/gid"]},
"group#2226516e59f40a715a586628f0195e05779c23589bc0c628865dc071750f41c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2226516e59f40a715a586628f0195e05779c23589bc0c628865dc071750f41c3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/mode"]},
"group#4fdcd6300408be5651b46c5f02ace35eb4f2dead25b316f8f1b351a5d2d47bc9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fdcd6300408be5651b46c5f02ace35eb4f2dead25b316f8f1b351a5d2d47bc9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/pci"]},
"group#268f5432cbe572cdb0cf6b53d13924f09225ee8b7881e35ec5817f394b9692c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"268f5432cbe572cdb0cf6b53d13924f09225ee8b7881e35ec5817f394b9692c3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/productid"]},
"group#39445bfe2204e2f5b97c413cf0c407fc9a2dbb019cd99d99ad6633dd787e882c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39445bfe2204e2f5b97c413cf0c407fc9a2dbb019cd99d99ad6633dd787e882c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/required"]},
"group#cfabcbff8bf6a1f8b80b539a7dc676bc91f554292b61f183c268eded03707257":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfabcbff8bf6a1f8b80b539a7dc676bc91f554292b61f183c268eded03707257","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/type"]},
"group#153f5f5b18cccc62faa8f8d25c0537beba5d7ffecf61721ed9d9c0ce875eac76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,1000],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"153f5f5b18cccc62faa8f8d25c0537beba5d7ffecf61721ed9d9c0ce875eac76","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/uid"]},
"group#6340dafdc086faca58a8d2433fdcdd7d332596e5b0cfe47804bb4233d79f4c9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6340dafdc086faca58a8d2433fdcdd7d332596e5b0cfe47804bb4233d79f4c9b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/vendorid"]},
"group#9aebaa36bf8849b6a6c6ebd16acc864905c57838529d187afd37746d7550b809":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9aebaa36bf8849b6a6c6ebd16acc864905c57838529d187afd37746d7550b809","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9"]},
"group#dc1ef903590d6ed29d658f9d7e14de5fa762d6f2708e7b63860c99c41845585f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc1ef903590d6ed29d658f9d7e14de5fa762d6f2708e7b63860c99c41845585f","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/type"]},
"group#fff339df6a4017889481eb47f8c0a2917cb30d907152fde4f41700320d44dfbd":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fff339df6a4017889481eb47f8c0a2917cb30d907152fde4f41700320d44dfbd","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/name"]},
"group#ee8b5d564b1aca77d22aa1b47e3d348e341a01ada8cf9183c7f2de79822c2fb2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee8b5d564b1aca77d22aa1b47e3d348e341a01ada8cf9183c7f2de79822c2fb2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/profiles/field_type/array"]},
"group#481bae34b2b7bb4d1ccee1d81b1eff2082e32a090c6a9db453b002efe0b4705e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[50,970],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"481bae34b2b7bb4d1ccee1d81b1eff2082e32a090c6a9db453b002efe0b4705e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args"]},
"group#81691ddbd926b64583268733578a1a29dcffecf6a246d10c93e837dbf30aab23":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[50,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81691ddbd926b64583268733578a1a29dcffecf6a246d10c93e837dbf30aab23","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device","method_input:create_instance#/methods/create_instance/args/$defs/Device","method_input:update_device#/methods/update_device/args/$defs/Device"]},
"group#aba0c5580bde62fb9787d4c2f45965a4105caef18434a4ac72428c0b9352efb4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11089","chunk_sha256":"16e33e344daf97305af285e1ba787d8d15c90c95013a4b6d82e55e7e7a4a292f","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":680,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"aba0c5580bde62fb9787d4c2f45965a4105caef18434a4ac72428c0b9352efb4","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/0","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/0","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/0"]},
"group#db0f91ff5c37e9e61ca8dd0d88d19feaadee784d2275c4fe302545ff3c3c65ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db0f91ff5c37e9e61ca8dd0d88d19feaadee784d2275c4fe302545ff3c3c65ef","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/0/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/0/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/0/properties/type"]},
"group#3712a412b23ea3c06d519a1bfc84bac14c42841abb2f3dbab3ae5ad15aa20331":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3712a412b23ea3c06d519a1bfc84bac14c42841abb2f3dbab3ae5ad15aa20331","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/1","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/1","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/1"]},
"group#31ace3625cb9ca0fd7767bc59e025dbbc11d110906982c548cca7b5954a263cf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31ace3625cb9ca0fd7767bc59e025dbbc11d110906982c548cca7b5954a263cf","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/1/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/1/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/1/properties/type"]},
"group#65944b5712985676c283badfe339dfcf2a27708ce9293f60321b747e444151c2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65944b5712985676c283badfe339dfcf2a27708ce9293f60321b747e444151c2","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/10","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/10","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/10"]},
"group#80fb4146c7dc67d18c5aa5105e5734375804df991052b6ae56b10773dfcbd985":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80fb4146c7dc67d18c5aa5105e5734375804df991052b6ae56b10773dfcbd985","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/10/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/10/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/10/properties/type"]},
"group#2062de8a8fb3f7d4d9761d067c299248bcf82b8dcb4609c5c51d79f727975342":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"2062de8a8fb3f7d4d9761d067c299248bcf82b8dcb4609c5c51d79f727975342","unstructured":"no","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/11","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/11","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/11"]},
"group#a9e6fcc6e86ed2a4fe22a346f0f793b175c1eb024cbeb6ba78fef609d4d7895a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9e6fcc6e86ed2a4fe22a346f0f793b175c1eb024cbeb6ba78fef609d4d7895a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/11/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/11/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/11/properties/type"]},
"group#f152ae9551cb5d390533c54740504d6fe7556020cd51897200a305b24f48d816":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f152ae9551cb5d390533c54740504d6fe7556020cd51897200a305b24f48d816","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/2","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/2","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/2"]},
"group#8080de042dcf0ca5a692d0afd71d6b530de8bcadbcd672546394c0966bfae385":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8080de042dcf0ca5a692d0afd71d6b530de8bcadbcd672546394c0966bfae385","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/2/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/2/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/2/properties/type"]},
"group#07f7eab622568ed2966b5814b597003feb901468a686d81b7354a483740acbe8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07f7eab622568ed2966b5814b597003feb901468a686d81b7354a483740acbe8","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/3","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/3","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/3"]},
"group#cca921943ef3008ecc978c65b7a569a901e0c1629d25111dd768075affc69026":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cca921943ef3008ecc978c65b7a569a901e0c1629d25111dd768075affc69026","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/3/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/3/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/3/properties/type"]},
"group#0463958154e292c001d62622fae331657d29bb129724778ef8572204d1c99048":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1421","chunk_sha256":"05f847afe51467dc367eb480776da7b094dd284ec79738137e52df25bf08203a","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0463958154e292c001d62622fae331657d29bb129724778ef8572204d1c99048","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/4","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/4","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/4"]},
"group#b0f8a7b5fadda75297f0bbc7f6cf433fa8ec00c5d37ac433994258f30fb1d8d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0f8a7b5fadda75297f0bbc7f6cf433fa8ec00c5d37ac433994258f30fb1d8d9","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/4/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/4/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/4/properties/type"]},
"group#aa33e874c21747be641770aaa25842b2b1091ff1be594648fbe9746de4758f5f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa33e874c21747be641770aaa25842b2b1091ff1be594648fbe9746de4758f5f","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/5","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/5","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/5"]},
"group#84c9ce6e9c3f29636d101ff02775c931ee7413197b141c0270c041a2104b704b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84c9ce6e9c3f29636d101ff02775c931ee7413197b141c0270c041a2104b704b","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/5/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/5/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/5/properties/type"]},
"group#af032f205d91053c8681b8760130b450742710a740e677805b7e4393a0a3b937":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af032f205d91053c8681b8760130b450742710a740e677805b7e4393a0a3b937","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/6","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/6","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/6"]},
"group#b894169f0d02fbf6a1a503ae6bf0a296e849f1e019eee5c74c1c5e42fee800b6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b894169f0d02fbf6a1a503ae6bf0a296e849f1e019eee5c74c1c5e42fee800b6","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/6/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/6/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/6/properties/type"]},
"group#71efa897348c540e05ad2a9ffa5b7be59171a68ddbb5054d81b09822da28008f":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1419","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"71efa897348c540e05ad2a9ffa5b7be59171a68ddbb5054d81b09822da28008f","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/7","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/7","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/7"]},
"group#8e5d30a782f3aa59fe670cf94e24bb69eb8897b055b06d1a41d712acf17219ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e5d30a782f3aa59fe670cf94e24bb69eb8897b055b06d1a41d712acf17219ec","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/7/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/7/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/7/properties/type"]},
"group#011e39a35d5feea3fbed58ac6a9808978e92a88f7bda440fac6d909834ffa36b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"011e39a35d5feea3fbed58ac6a9808978e92a88f7bda440fac6d909834ffa36b","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/8","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/8","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/8"]},
"group#c5e1746c05aa1f4d2c37704bf5b04ff904975cbe68554c473f624cf7103be2fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5e1746c05aa1f4d2c37704bf5b04ff904975cbe68554c473f624cf7103be2fe","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/8/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/8/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/8/properties/type"]},
"group#3900874c763479783460ad9edc5d903610eac349782239deeda5c01eb939e56e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3900874c763479783460ad9edc5d903610eac349782239deeda5c01eb939e56e","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/9","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/9","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/9"]},
"group#16d9e4462e49bed20b690057f7d8dd4242d8a08a1cf6555672b714fefa814acc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16d9e4462e49bed20b690057f7d8dd4242d8a08a1cf6555672b714fefa814acc","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/9/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/9/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/9/properties/type"]},
"group#359fd39cfc89aa90dfdc37d8176ef9f0edb0c795bcc7c0bc5c4bbaf5cef515d5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"359fd39cfc89aa90dfdc37d8176ef9f0edb0c795bcc7c0bc5c4bbaf5cef515d5","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice","method_input:update_device#/methods/update_device/args/$defs/DiskDevice"]},
"group#94cfe0a7e62216a2b838d9402f4eb68bd4a0c3bde0854540dd9203c7275d883b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94cfe0a7e62216a2b838d9402f4eb68bd4a0c3bde0854540dd9203c7275d883b","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice","method_input:update_device#/methods/update_device/args/$defs/GpuDevice"]},
"group#90915545eda1873cd94c4a17d40c52e765b54a915d58e3f4006c2a1c78148c28":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90915545eda1873cd94c4a17d40c52e765b54a915d58e3f4006c2a1c78148c28","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice"]},
"group#3e49d569d01b22c40e50658a7598e94d8f7bda1b727067af78534302400f41e2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e49d569d01b22c40e50658a7598e94d8f7bda1b727067af78534302400f41e2","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice","method_input:update_device#/methods/update_device/args/$defs/NicDevice"]},
"group#e5e248b1ea519cfef9765dab9cf4412ae917203d245ae98a3fb8bb151e9eaef5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e5e248b1ea519cfef9765dab9cf4412ae917203d245ae98a3fb8bb151e9eaef5","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice","method_input:update_device#/methods/update_device/args/$defs/PciDevice"]},
"group#d73ef1f90ef8bef64741e4649521028261020fb67382a703a8313afbab929287":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d73ef1f90ef8bef64741e4649521028261020fb67382a703a8313afbab929287","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice"]},
"group#4380240a2f0a96ccb91cf0006d8fdc1356c42fd1c1da852563d8ae7792745ac8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4380240a2f0a96ccb91cf0006d8fdc1356c42fd1c1da852563d8ae7792745ac8","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice","method_input:update_device#/methods/update_device/args/$defs/TpmDevice"]},
"group#66dcc493604214c7efbec374039caaccf6f6c70d07fd45823c7f75cb79b945e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66dcc493604214c7efbec374039caaccf6f6c70d07fd45823c7f75cb79b945e8","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice","method_input:update_device#/methods/update_device/args/$defs/UnixDevice"]},
"group#53571a906e7c74b9ab9833ec842142baa39399329d265eba4f5fd1be64a5e202":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53571a906e7c74b9ab9833ec842142baa39399329d265eba4f5fd1be64a5e202","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice"]},
"group#dbc34cd5560ec81bf603b9aaab8d196c14d34af514745431f4db10898a913b2b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbc34cd5560ec81bf603b9aaab8d196c14d34af514745431f4db10898a913b2b","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice","method_input:update_device#/methods/update_device/args/$defs/UsbDevice"]},
"group#53d2b117bcedceeb8aa777214fca467a7e3a18c792078ed8e32a7873ac2b3923":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53d2b117bcedceeb8aa777214fca467a7e3a18c792078ed8e32a7873ac2b3923","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/device"]},
"group#9ef165ac73feaecf21c2cf1e9270bee43fc465ec7edbc31e29f83a168fd5c8ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ef165ac73feaecf21c2cf1e9270bee43fc465ec7edbc31e29f83a168fd5c8ef","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/device_name"]},
"group#f8b88974deda9ea3ae3fe0441d782fae38ea4f4fd3372ce233907b246ecca34d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8b88974deda9ea3ae3fe0441d782fae38ea4f4fd3372ce233907b246ecca34d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/instance_name"]},
"group#cc4499eca8a4baf89ce35d9ac7d83690f023c0a1d4e1c09361b379b8148eee04":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cc4499eca8a4baf89ce35d9ac7d83690f023c0a1d4e1c09361b379b8148eee04","unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns"]},
"group#01437b887a87023e33e1aaa2b959445a167aa5f98341b30d07539da8a792dd49":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"01437b887a87023e33e1aaa2b959445a167aa5f98341b30d07539da8a792dd49","unstructured":"no","targets":["method_result:add_device#/methods/add_device/returns/properties/changed"]},
"group#4a4db5d89b48737aec52bea0707281659f2a1af0b7dec3d1cccb0adae4b2390a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a4db5d89b48737aec52bea0707281659f2a1af0b7dec3d1cccb0adae4b2390a","unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/device_name"]},
"group#79b82a15bc8342395080aea6f21cb0c06439eb75b34282774d72ab7363d4551b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79b82a15bc8342395080aea6f21cb0c06439eb75b34282774d72ab7363d4551b","unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/instance_name"]},
"group#6c85de4dffa76090d270e2fa15b53936d28893c05884d35cfb4420dbf0a05741":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"arbitrary_content","ip":[30,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c85de4dffa76090d270e2fa15b53936d28893c05884d35cfb4420dbf0a05741","unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/response"]},
"group#9ee3547aa5f2080069dc1629760fe8f0971e98993dfe9926b91c67490293f1ce":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9ee3547aa5f2080069dc1629760fe8f0971e98993dfe9926b91c67490293f1ce","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args"]},
"group#683651e845a7a32c2266a82470a21e85ae319b3d8cf31d0c9f4090c1a9a6ca8d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"683651e845a7a32c2266a82470a21e85ae319b3d8cf31d0c9f4090c1a9a6ca8d","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice"]},
"group#d6cf8fbb91f9e36301460e838633195e0565358a6f73367fc8c1fe773e73d1d5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6cf8fbb91f9e36301460e838633195e0565358a6f73367fc8c1fe773e73d1d5","unstructured":"no","targets":["method_input:create_instance#/methods/create_instance/args/additionalProperties"]},
"group#1a5cdbd88d3e976ab00e6933a68a920e167d0065a24dc1eae3e44939d7993992":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c65e0a452fd7407e03ac48fc_structured-v3_75","chunk_sha256":"02ac7782d3b2849f66198dbb512120af2858b89094289bc7d7fd8b5b6cf457ea","source_sha256":"1741492ee076bc7eee19f5091908673014e049839449e1429de0fb279a2279b3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/catalog.cleaned.json","version_id":"ver_c65e0a452fd7407e03ac48fc"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":820,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"1a5cdbd88d3e976ab00e6933a68a920e167d0065a24dc1eae3e44939d7993992","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/config/additionalProperties"]},
"group#fb99d480672700e26d9c4a3f945f0d61b9f9afbd07b51d57809c218516b1908c":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1823","chunk_sha256":"e3c33a0b431d678bf62ebcb020e48e9b3eea85862f3b9c6459e74d3b33251682","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fb99d480672700e26d9c4a3f945f0d61b9f9afbd07b51d57809c218516b1908c","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/devices/items"]},
"group#e422cf4854f1a20135213fd39f61708228b4bdb2da3af21ae89e492b6a08a4ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e422cf4854f1a20135213fd39f61708228b4bdb2da3af21ae89e492b6a08a4ea","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/profiles/items"]},
"group#5f512be38b8dc0a6e8b6f75a1190805a97db7113724c7518d7aa20437938d78f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5f512be38b8dc0a6e8b6f75a1190805a97db7113724c7518d7aa20437938d78f","unstructured":"unresolved","targets":["method_result:create_instance#/methods/create_instance/returns"]},
"group#8cec5bbe0ffd573f8f31a99b938e5972607d3872523fe7de22de2d67b3606909":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2512","chunk_sha256":"c68874696e980ae11fa340966f1ccc5f68cb74df5ace19eb27c6e26bd0665a12","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":530,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8cec5bbe0ffd573f8f31a99b938e5972607d3872523fe7de22de2d67b3606909","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/changes"]},
"group#112f1fbf2f0b74dde7625d839ef323b822a895651b1c109b5cfa3099cf99ecad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[30,970],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"112f1fbf2f0b74dde7625d839ef323b822a895651b1c109b5cfa3099cf99ecad","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/changes/items"]},
"group#10d978a9ba74c981b8cfee0dbc01399737d371626f644cb0040fc8471c7a4750":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"10d978a9ba74c981b8cfee0dbc01399737d371626f644cb0040fc8471c7a4750","unstructured":"no","targets":["method_result:create_instance#/methods/create_instance/returns/properties/created"]},
"group#80706812a4109d18c7b69aa25e3ba893864a314d29051246a8777f3287ad52d7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"80706812a4109d18c7b69aa25e3ba893864a314d29051246a8777f3287ad52d7","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/name"]},
"group#ea084dbe028936d2a98ba761d318bc14eca08e7df1d2b3ac88612838b44636ab":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":760,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"ea084dbe028936d2a98ba761d318bc14eca08e7df1d2b3ac88612838b44636ab","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/native_uuid"]},
"group#12c4727136601983df32ea50f887a5acd2deab0de48b2506aedff02b029546cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"12c4727136601983df32ea50f887a5acd2deab0de48b2506aedff02b029546cf","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/operation_id"]},
"group#ab50d25e05566fd5b2bda1e3f142c39f9c6e430809f1e941350b624b58e36b96":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ab50d25e05566fd5b2bda1e3f142c39f9c6e430809f1e941350b624b58e36b96","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/phase"]},
"group#9263c3feb9f4ed7d8d27c4c115f5d377d1e43f52dbb9294c4d0516732b63ee4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9263c3feb9f4ed7d8d27c4c115f5d377d1e43f52dbb9294c4d0516732b63ee4f","unstructured":"no","targets":["method_result:create_instance#/methods/create_instance/returns/properties/replayed"]},
"group#536b25be20b74ef2d1089b95a9a17352ca385fdafe1861bf4adeca6fa7343642":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"536b25be20b74ef2d1089b95a9a17352ca385fdafe1861bf4adeca6fa7343642","unstructured":"yes","targets":["method_input:delete_instance#/methods/delete_instance/args"]},
"group#0e743fdc78083913b6d16fc8529d444da00f414bba850a708b8019132570246c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e743fdc78083913b6d16fc8529d444da00f414bba850a708b8019132570246c","unstructured":"yes","targets":["method_input:delete_instance#/methods/delete_instance/args/properties/name"]},
"group#c800388f5007e14ccd9dc31072653d85bc9257bfdb06cb1986b51121258d6bba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c800388f5007e14ccd9dc31072653d85bc9257bfdb06cb1986b51121258d6bba","unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns"]},
"group#eb34bcf4aef6b571bc5fe92321ac0da26c1717648a77c7d437131928fbeef58e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"eb34bcf4aef6b571bc5fe92321ac0da26c1717648a77c7d437131928fbeef58e","unstructured":"no","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/deleted"]},
"group#be27d052c94585f1eab58a5b1b0a323f3f37460ffa04d9ff56f08d042799d58b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be27d052c94585f1eab58a5b1b0a323f3f37460ffa04d9ff56f08d042799d58b","unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/name"]},
"group#3794d09df2801df494dc6d32b6afd98b391677e87fd4468bde3a83eb09e760aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[30,970],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3794d09df2801df494dc6d32b6afd98b391677e87fd4468bde3a83eb09e760aa","unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/response"]},
"group#c069864cbb2864c6517d57c89f1282d8493731dee4ef480840b241914d6bc8b1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[40,960],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c069864cbb2864c6517d57c89f1282d8493731dee4ef480840b241914d6bc8b1","unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args"]},
"group#81de81de81c262d789b93ffbf8a462a257c7dc8b164c1369f4a0195d8d3ea314":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[60,940],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"81de81de81c262d789b93ffbf8a462a257c7dc8b164c1369f4a0195d8d3ea314","unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/command"]},
"group#c83707c501004b9e8f9df215792dde55aa375a29a791c0d7884fb950b02f0abb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[50,950],"pii":[370,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c83707c501004b9e8f9df215792dde55aa375a29a791c0d7884fb950b02f0abb","unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/command/items"]},
"group#c71a79f861ce727db8b185f4da1039ad052fe0baf2f0fa710e293d036abf6559":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c71a79f861ce727db8b185f4da1039ad052fe0baf2f0fa710e293d036abf6559","unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/name"]},
"group#886d06b2cac79c8cb06a710ed20b1b1ea72f40de9085a47c22dc585bf9afffbd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[50,960],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"886d06b2cac79c8cb06a710ed20b1b1ea72f40de9085a47c22dc585bf9afffbd","unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns"]},
"group#bd5c872266c50a8039dab2dd9b8df4f93949f63370b28f56b276957102deb807":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"bd5c872266c50a8039dab2dd9b8df4f93949f63370b28f56b276957102deb807","unstructured":"no","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/completed"]},
"group#92b35ad4b84a8ad6da901c6759d06f440936b0077eb460dcac5154b9691a32ed":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"92b35ad4b84a8ad6da901c6759d06f440936b0077eb460dcac5154b9691a32ed","unstructured":"no","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/exit_code"]},
"group#b1129976a1e4a17a9ab15795f911b552fbe54a67a660dd6f5ad9d68bd13e2544":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[20,980],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1129976a1e4a17a9ab15795f911b552fbe54a67a660dd6f5ad9d68bd13e2544","unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/name"]},
"group#0e2dbf62cf0250dd869893eaace59c20cbf53288ad31acca2019fe3d3c74f819":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[100,900],"pii":[410,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e2dbf62cf0250dd869893eaace59c20cbf53288ad31acca2019fe3d3c74f819","unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/response"]},
"group#9c093d36acb0c107c6f949d5a39bcf2cb6d8b72035c4db310bf1ee5d82d319a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[80,920],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"9c093d36acb0c107c6f949d5a39bcf2cb6d8b72035c4db310bf1ee5d82d319a3","unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/stderr"]},
"group#31ce51e9c385295a85d0be749b285bafc3b576d01d3d8795c60f34b04e7ad9db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[120,880],"pii":[430,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31ce51e9c385295a85d0be749b285bafc3b576d01d3d8795c60f34b04e7ad9db","unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/stdout"]},
"group#d85f16bf4fb8fc594b80ebe741a9175f6e65f100f6c755022de1996f17417525":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d85f16bf4fb8fc594b80ebe741a9175f6e65f100f6c755022de1996f17417525","unstructured":"yes","targets":["method_input:freeze_instance#/methods/freeze_instance/args"]},
"group#c12ad7d99a81000f25ebacf431571971c962ce3c407a1e2ba784bace006e165b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c12ad7d99a81000f25ebacf431571971c962ce3c407a1e2ba784bace006e165b","unstructured":"yes","targets":["method_input:freeze_instance#/methods/freeze_instance/args/properties/name"]},
"group#6ec00554df114510d781476693f36441fad7ca8ff53111fdc1030bd78a515c21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,970],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6ec00554df114510d781476693f36441fad7ca8ff53111fdc1030bd78a515c21","unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns"]},
"group#c581694514fe82a2d010ff8196413679049e130df6cdc2f69ad948e5e6debce9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c581694514fe82a2d010ff8196413679049e130df6cdc2f69ad948e5e6debce9","unstructured":"no","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/changed"]},
"group#8b3300c9efc647db7bd750b94d9a040b0494bd102a2e05d20bebd563bf211465":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8b3300c9efc647db7bd750b94d9a040b0494bd102a2e05d20bebd563bf211465","unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/name"]},
"group#be2f6cd13b0fac64f545656ed14d73ee0b54ae9d6ddb212b38c0df98774186dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[40,960],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be2f6cd13b0fac64f545656ed14d73ee0b54ae9d6ddb212b38c0df98774186dd","unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/response"]},
"group#b8f11dd267fb9b839f88d8fedcb4b303c0be76b7b4258c780f79d08ade82b344":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b8f11dd267fb9b839f88d8fedcb4b303c0be76b7b4258c780f79d08ade82b344","unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/state"]},
"group#cb1e6de9d4b15770e1fb9b862c79dcc1d51b3a21905a62317314e8d8482949c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[50,950],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cb1e6de9d4b15770e1fb9b862c79dcc1d51b3a21905a62317314e8d8482949c5","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args"]},
"group#76fe05b5bb80fe31944bb669671b41d76719a7ec621c325fb68b2a5e91d50a41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[70,940],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"76fe05b5bb80fe31944bb669671b41d76719a7ec621c325fb68b2a5e91d50a41","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/config/additionalProperties"]},
"group#e35cc505bbbb263238d8c652131790ec84db26ec5cf59f9f9e37a95357753606":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e35cc505bbbb263238d8c652131790ec84db26ec5cf59f9f9e37a95357753606","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices/additionalProperties"]},
"group#380675771aebc07100289b16d2e06278f7bdd17dfcda97947d03b192714f010f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[40,960],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"380675771aebc07100289b16d2e06278f7bdd17dfcda97947d03b192714f010f","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices/additionalProperties/additionalProperties"]},
"group#530d0206d18e8d9f432282fb1769878f19988b063d0ba34d6a54bf7039552f3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"530d0206d18e8d9f432282fb1769878f19988b063d0ba34d6a54bf7039552f3f","unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns"]},
"group#e00d8010042e2c2e0258ca383f651528526efed59e45fde3d7b67bdd68bc9945":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e00d8010042e2c2e0258ca383f651528526efed59e45fde3d7b67bdd68bc9945","unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/changes"]},
"group#eef5a476738dbb6799cb5173209c008f721cbe12e7dda5ccba51e5a38a10d5a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[40,960],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eef5a476738dbb6799cb5173209c008f721cbe12e7dda5ccba51e5a38a10d5a5","unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/changes/items"]},
"group#45aa37e45a7437d3fd3e39aa8d785241ae96f59a50d714a4f00e20e66711f664":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"45aa37e45a7437d3fd3e39aa8d785241ae96f59a50d714a4f00e20e66711f664","unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/name"]},
"group#1cd0e4d1ff7b83554d12c48b6df3b0a2326a1f9ebc268f73e369b3f52fe38f58":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1cd0e4d1ff7b83554d12c48b6df3b0a2326a1f9ebc268f73e369b3f52fe38f58","unstructured":"no","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/updated"]},
"group#b79309d55d9af9a54316c49d4e24f93f4ec0030eeee86ff5cb0200b340591aac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b79309d55d9af9a54316c49d4e24f93f4ec0030eeee86ff5cb0200b340591aac","unstructured":"unresolved","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args"]},
"group#65bfbe5c0dc911d8021355443426de662d24239bf8155ad52d16ecfd6f0793ae":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65bfbe5c0dc911d8021355443426de662d24239bf8155ad52d16ecfd6f0793ae","unstructured":"no","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args/additionalProperties"]},
"group#d5ff2db07ead12e50d1b79354ea91593d126901cebec87f6b626a2f25865b3dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5ff2db07ead12e50d1b79354ea91593d126901cebec87f6b626a2f25865b3dd","unstructured":"yes","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args/properties/operation_id"]},
"group#76c751f55c3bc6e60c1f233fe49544aab248d4fe0d69faec94fcf03dc43f5f92":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"76c751f55c3bc6e60c1f233fe49544aab248d4fe0d69faec94fcf03dc43f5f92","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns"]},
"group#85692c0988fb64fe62f48e12f006f072e8f28b1123db219b25d0232a77649237":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"85692c0988fb64fe62f48e12f006f072e8f28b1123db219b25d0232a77649237","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/changes"]},
"group#2f17d0d5248d472c27ed1c8812cb269c35fee803477f3490bb52e8b1573f474a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f17d0d5248d472c27ed1c8812cb269c35fee803477f3490bb52e8b1573f474a","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/changes/items"]},
"group#1fe0a4ea341352c058527ca6a5c6989b5af75c6fb07fd5c29f2b215247722e44":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1fe0a4ea341352c058527ca6a5c6989b5af75c6fb07fd5c29f2b215247722e44","unstructured":"no","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/created"]},
"group#405757cbd2bd7a191def21c0f4989ca35cc0c5113c2c10dd80a43d31af5fad18":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[20,980],"pii":[140,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"405757cbd2bd7a191def21c0f4989ca35cc0c5113c2c10dd80a43d31af5fad18","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/name"]},
"group#860ad9e02444bfea50ec98fdb870679a0efe3f1886058ddc1faeaab0d6d49600":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"860ad9e02444bfea50ec98fdb870679a0efe3f1886058ddc1faeaab0d6d49600","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/native_uuid"]},
"group#642a877ab7f390c8b54399bfb77e64521c21d59f2661c14894aefdb2237bbc7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"642a877ab7f390c8b54399bfb77e64521c21d59f2661c14894aefdb2237bbc7e","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/operation_id"]},
"group#2446065cfc29adc8604112dc84b2cd479d54443a42a136134a1350aca923bf01":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2446065cfc29adc8604112dc84b2cd479d54443a42a136134a1350aca923bf01","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/phase"]},
"group#d7ba98609f9059269c1952e733b21a062dfc71a3cf4cae4af549c7f9a4a7c7ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d7ba98609f9059269c1952e733b21a062dfc71a3cf4cae4af549c7f9a4a7c7ca","unstructured":"no","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/replayed"]},
"group#ae70feeac9f862f33d9ac22c91416f43af5686f7bff614c912231b5eb7b5c0c3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ae70feeac9f862f33d9ac22c91416f43af5686f7bff614c912231b5eb7b5c0c3","unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args"]},
"group#9585fee54380d9f8b5b661b4d21529f7d18843f16a8dd88fba4e9306180eed22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9585fee54380d9f8b5b661b4d21529f7d18843f16a8dd88fba4e9306180eed22","unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args/properties/device_name"]},
"group#711da2d9a26e71942ba0c96db043be4466014849ccf26c9a3b67aadca1a0b646":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"711da2d9a26e71942ba0c96db043be4466014849ccf26c9a3b67aadca1a0b646","unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args/properties/instance_name"]},
"group#9b66a05c2a101394a85874561fcbfdf8539fe8cdccf731edef576fa1dfde2b66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9b66a05c2a101394a85874561fcbfdf8539fe8cdccf731edef576fa1dfde2b66","unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns"]},
"group#04e763eedcb4b1d2036e9fc9a5491aa6cd0d0d90b3da132f6b8444bcd3fa432a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"04e763eedcb4b1d2036e9fc9a5491aa6cd0d0d90b3da132f6b8444bcd3fa432a","unstructured":"no","targets":["method_result:remove_device#/methods/remove_device/returns/properties/changed"]},
"group#6c913717aedf6fffd2611d2bafc4d003d93b8920a93c4f3e2a189f3836df0cdd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c913717aedf6fffd2611d2bafc4d003d93b8920a93c4f3e2a189f3836df0cdd","unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/device_name"]},
"group#8df3b3000787c15c8d13ed9628008aa182727bb58e5587ededc305d902be958d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8df3b3000787c15c8d13ed9628008aa182727bb58e5587ededc305d902be958d","unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/instance_name"]},
"group#c88167abff9ebed7a76aa055699a7ced79299e41d9fe1ded56f4454fbebb1abe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c88167abff9ebed7a76aa055699a7ced79299e41d9fe1ded56f4454fbebb1abe","unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/response"]},
"group#c97d15b62e3af5ea9c4e2c371b38b351d03cb89ea484f13e396b278f5d6c5f5d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c97d15b62e3af5ea9c4e2c371b38b351d03cb89ea484f13e396b278f5d6c5f5d","unstructured":"yes","targets":["method_input:restart_instance#/methods/restart_instance/args"]},
"group#4e31e06e3154e69a0ad579e21263b5dc8e1ca56d1421e0185b71976a2c0e8c3e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4e31e06e3154e69a0ad579e21263b5dc8e1ca56d1421e0185b71976a2c0e8c3e","unstructured":"no","targets":["method_input:restart_instance#/methods/restart_instance/args/properties/force"]},
"group#aa4350ed6e4ece95221564e281958a5b448c0d231730b7112d2143fd5b133cd6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa4350ed6e4ece95221564e281958a5b448c0d231730b7112d2143fd5b133cd6","unstructured":"yes","targets":["method_input:restart_instance#/methods/restart_instance/args/properties/name"]},
"group#b6a61e2589858fde631d59c8e379232c9712a91070c23d829e28b58bd1988080":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6a61e2589858fde631d59c8e379232c9712a91070c23d829e28b58bd1988080","unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns"]},
"group#ea48880590547ca01af18203ebc6ee75a1419b896c7c7fe9354f91c4f6fbf0ce":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ea48880590547ca01af18203ebc6ee75a1419b896c7c7fe9354f91c4f6fbf0ce","unstructured":"no","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/changed"]},
"group#5ac3a5f269b9c163fc0ece2c13f7573840007e75d6b05f1a3a992760ea2ed913":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ac3a5f269b9c163fc0ece2c13f7573840007e75d6b05f1a3a992760ea2ed913","unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/name"]},
"group#e2205db08c1cab758420f3b778781d0256c3c1cfaf84cf6cafb071f1bdc7b5bf":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[30,970],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2205db08c1cab758420f3b778781d0256c3c1cfaf84cf6cafb071f1bdc7b5bf","unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/response"]},
"group#03e3d0ff7061995ff7ce2ed53942fb3ba8d6b9100102aff458eff8b7616c8389":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"03e3d0ff7061995ff7ce2ed53942fb3ba8d6b9100102aff458eff8b7616c8389","unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/state"]},
"group#530205493221020ce9df98a1055f2a377ec783449f9aade8c32622199efaaea4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"530205493221020ce9df98a1055f2a377ec783449f9aade8c32622199efaaea4","unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args"]},
"group#52f10d23da5cc6d1fa4fc9019cec46f2481b3b79c3308237fa7088bc987269a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52f10d23da5cc6d1fa4fc9019cec46f2481b3b79c3308237fa7088bc987269a0","unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args/properties/name"]},
"group#0de9beb5a0f5fb2cfaa8a3fd72bb5230e892b9f3d3d323376775f068120b018d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0de9beb5a0f5fb2cfaa8a3fd72bb5230e892b9f3d3d323376775f068120b018d","unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args/properties/snapshot_name"]},
"group#0471ad88dd69abc07d80c68a0c94bfadbf3e5f58e2fadb931c8e59644f14f174":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0471ad88dd69abc07d80c68a0c94bfadbf3e5f58e2fadb931c8e59644f14f174","unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns"]},
"group#1ab9128d8828e0d1721987713531d4e64bbf1f745c8909556b3e9ff8fe54a8ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1ab9128d8828e0d1721987713531d4e64bbf1f745c8909556b3e9ff8fe54a8ca","unstructured":"no","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/created"]},
"group#07a745f764cfaf72351bb01aa1fc7ec77bec25a2720b5103c1089c67f2fea8ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07a745f764cfaf72351bb01aa1fc7ec77bec25a2720b5103c1089c67f2fea8ee","unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/name"]},
"group#6b7bd8136fb80349ef753e689e4d623ce6be556ff0c1d3218684c75276ff3578":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b7bd8136fb80349ef753e689e4d623ce6be556ff0c1d3218684c75276ff3578","unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/response"]},
"group#a59ce5f353b4b71771d917a5b3ab59b99a96cab9196b520b91776337f7cf040d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a59ce5f353b4b71771d917a5b3ab59b99a96cab9196b520b91776337f7cf040d","unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/snapshot_name"]},
"group#0b867d31678b03059a046d9e764f14930383e54e259d37e7f434357d960e719c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b867d31678b03059a046d9e764f14930383e54e259d37e7f434357d960e719c","unstructured":"yes","targets":["method_input:start_instance#/methods/start_instance/args"]},
"group#f87f1afb34f16892daa4fb60d6683c9229d7bf050e5141fd6094c30db104244c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f87f1afb34f16892daa4fb60d6683c9229d7bf050e5141fd6094c30db104244c","unstructured":"yes","targets":["method_input:start_instance#/methods/start_instance/args/properties/name"]},
"group#cc960827e0d5fef9ef6d8fb41db23fd9c98e038cf1280bcca759f8c4a18593e8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cc960827e0d5fef9ef6d8fb41db23fd9c98e038cf1280bcca759f8c4a18593e8","unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns"]},
"group#a1c628876110f8feccb234d106354627ed54f1a69d43741d6cfa20d7cf5e56fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a1c628876110f8feccb234d106354627ed54f1a69d43741d6cfa20d7cf5e56fb","unstructured":"no","targets":["method_result:start_instance#/methods/start_instance/returns/properties/changed"]},
"group#762f649853ab6b75180841244a84dae49a3f31a15dd0ace5bbed1b3aa6705259":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"762f649853ab6b75180841244a84dae49a3f31a15dd0ace5bbed1b3aa6705259","unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/name"]},
"group#ea1bbbddf97a4396b2f3a9ecdc26534ba81a64407246277abe136c95c692d312":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea1bbbddf97a4396b2f3a9ecdc26534ba81a64407246277abe136c95c692d312","unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/response"]},
"group#fd2a0c7dfb76d05eae3495828d1394424b23076d3e44c2c902bd59b690838dc9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"fd2a0c7dfb76d05eae3495828d1394424b23076d3e44c2c902bd59b690838dc9","unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/state"]},
"group#5e63d186a7f742ec827770975221c1bb80a465f03bb2e2aea15e3573caefa7b8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5e63d186a7f742ec827770975221c1bb80a465f03bb2e2aea15e3573caefa7b8","unstructured":"yes","targets":["method_input:stop_instance#/methods/stop_instance/args"]},
"group#d351b8a5d127cce83ea37b2ea5ff3dc0bc6eea66a7b8680661cc58b5fcb22959":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d351b8a5d127cce83ea37b2ea5ff3dc0bc6eea66a7b8680661cc58b5fcb22959","unstructured":"no","targets":["method_input:stop_instance#/methods/stop_instance/args/properties/force"]},
"group#21a4868fd9902e63a4aff1fcae70ba238f00a6af4c262e14a2ad1c9d61460a19":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21a4868fd9902e63a4aff1fcae70ba238f00a6af4c262e14a2ad1c9d61460a19","unstructured":"yes","targets":["method_input:stop_instance#/methods/stop_instance/args/properties/name"]},
"group#aaca5e2d2a78b8317b0fb127766e9152b351fe771e9a0eca72363da52072531b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[20,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aaca5e2d2a78b8317b0fb127766e9152b351fe771e9a0eca72363da52072531b","unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns"]},
"group#df95d92b6b5eb9d7c0537d4572166748d08782176283326ecbdefd7d40aebd43":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"df95d92b6b5eb9d7c0537d4572166748d08782176283326ecbdefd7d40aebd43","unstructured":"no","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/changed"]},
"group#f515ab0b82a7263b41e58e1a659fb064605cd67fc0bf38b3e56cd5869a4cdb3a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f515ab0b82a7263b41e58e1a659fb064605cd67fc0bf38b3e56cd5869a4cdb3a","unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/name"]},
"group#49952cf3f936f101435a822ce88541bf895e1c47c97cc4f417584100af816a62":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49952cf3f936f101435a822ce88541bf895e1c47c97cc4f417584100af816a62","unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/response"]},
"group#4e722e03fb4d7d9775f24e51d51362497a5b75e621f8f6afcf19be54c440d55e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4e722e03fb4d7d9775f24e51d51362497a5b75e621f8f6afcf19be54c440d55e","unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/state"]},
"group#801e1e4208d05e16a33667367466e072bb5bab48581f0e05b55c07b1affbccde":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"801e1e4208d05e16a33667367466e072bb5bab48581f0e05b55c07b1affbccde","unstructured":"yes","targets":["method_input:unfreeze_instance#/methods/unfreeze_instance/args"]},
"group#2556858299ca24517493e79bcb1a69c469568e2592f543af953ee281c798856b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2556858299ca24517493e79bcb1a69c469568e2592f543af953ee281c798856b","unstructured":"yes","targets":["method_input:unfreeze_instance#/methods/unfreeze_instance/args/properties/name"]},
"group#3da9b4850ef051def44ffb78d1c63782dc35cd48d36c230dd57aa4858c1989ed":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3da9b4850ef051def44ffb78d1c63782dc35cd48d36c230dd57aa4858c1989ed","unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns"]},
"group#d08e9d887261c67ea52872c38aad107c1a7ae0c42d6099da59c95a5357e13433":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_da35d48538d90cd7c9e7716b_structured-v3_799","chunk_sha256":"a84fe29cfd528f03c25e755697df9ff59afaddea68e0ef367f4e6c27195acf0b","source_sha256":"0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json","version_id":"ver_da35d48538d90cd7c9e7716b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"d08e9d887261c67ea52872c38aad107c1a7ae0c42d6099da59c95a5357e13433","unstructured":"no","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/changed"]},
"group#d7c3b9c17b80cff96a60430594335d0e35d22993928664245d994f5de96d9307":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7c3b9c17b80cff96a60430594335d0e35d22993928664245d994f5de96d9307","unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/name"]},
"group#ad4e9bf84d3e4eded878057bb096442e1d288b1c6330e694533cb6eb1439f49b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad4e9bf84d3e4eded878057bb096442e1d288b1c6330e694533cb6eb1439f49b","unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/response"]},
"group#298f1dc50bea38c546e669f87f8749c39c09b48a890d3cebe06e7052ce1c1054":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"298f1dc50bea38c546e669f87f8749c39c09b48a890d3cebe06e7052ce1c1054","unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/state"]},
"group#4e9173aa0b12125ec630b88072b0ed855dc3c9b0fa3cf469c02aa84c9616d859":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e9173aa0b12125ec630b88072b0ed855dc3c9b0fa3cf469c02aa84c9616d859","unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args"]},
"group#9460ff9bb0c7d6cbbe5d4c1ce43ab21255283f0ffbb6b7198adf349b1699d6a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9460ff9bb0c7d6cbbe5d4c1ce43ab21255283f0ffbb6b7198adf349b1699d6a5","unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/device"]},
"group#c9c4736a9693329f31ddf51eb75555f82dcdafe4050d2562615b369f08dba80d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9c4736a9693329f31ddf51eb75555f82dcdafe4050d2562615b369f08dba80d","unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/device_name"]},
"group#755e8c119ab07b6fdd21a2df0348c0b0d6ce46a92590d663128714b0906dd0ca":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"755e8c119ab07b6fdd21a2df0348c0b0d6ce46a92590d663128714b0906dd0ca","unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/instance_name"]},
"group#aa10a8637f9c85ba029485147343075bab1fd86425bf397644e9611e4ccde064":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"aa10a8637f9c85ba029485147343075bab1fd86425bf397644e9611e4ccde064","unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns"]},
"group#34fb825caa6fcd7c258911e9b31b3ce29ef6b2e02536348c4691b08197617435":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"34fb825caa6fcd7c258911e9b31b3ce29ef6b2e02536348c4691b08197617435","unstructured":"no","targets":["method_result:update_device#/methods/update_device/returns/properties/changed"]},
"group#8379b2426a08184bd6a9dda5c552e7f6e6b7d255a47505b0fbc23fd2552571a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8379b2426a08184bd6a9dda5c552e7f6e6b7d255a47505b0fbc23fd2552571a5","unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/device_name"]},
"group#7076e7a1adc2d807275d59a385ad966b792760676ed149456efe5ca7cb220672":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7076e7a1adc2d807275d59a385ad966b792760676ed149456efe5ca7cb220672","unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/instance_name"]},
"group#fd58344e81881bf5fce38e2040377ec1a38733c3dc7ac6e9e3d7e3317cc19e44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[30,970],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd58344e81881bf5fce38e2040377ec1a38733c3dc7ac6e9e3d7e3317cc19e44","unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/response"]}
}"####,
    }
}
// End source-owned Jev field context.
