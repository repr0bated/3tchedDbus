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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bd9bf6a34fd06de2c97b16945465cbd1fd28ddb6e3b2493c42a91f3b0290fc98","st":[64,960,1],"unstructured":"no","semantic_type_hint":"status"} */ /// Instance status: "Running", "Stopped", "Frozen"
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96b5d52cdf41ed6d0c660465039a0083424566d43ea1993eda84401d72da669c","st":[19,990,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// Instance type: "container" or "virtual-machine"
    #[serde(rename = "type")]
    pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a5582466a8596a6b121cd1ef12c300a643a5dbe6d53aba503797fbbcce4ba667","st":[64,520,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Numeric status code from the Incus API (read-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<i64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19ebebd47ab1275d3eba503e57ceeee220d40afc2da3a673bde86872a0db1c75","st":[57,820,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Source image reference, used only at creation time (`incus init <image>`).
    /// Not part of the official `InstancePut`; derived from config on read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e315407a87a1de582d8b71477bfb7c2c2d771f401682f0c13f4b6b1e91667009","st":[57,830,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Preferred storage pool used during initial creation (creation hint only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_pool: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_2252","chunk_sha256":"a3741fc951d67322de8dc2f2d99a3f839af9277f211238b9628a6b690f1ae36f","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"813cf67e93cab54121484241fca2a88ab88e1210755463c8b601426d4f9d33fd","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Applied profiles (e.g. ["default"])
    #[serde(default)]
    pub profiles: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[80,920],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"5decafcbfea4f6d8b90a9a48cb68801c8fcc9e25b62969c25525fe6ea15b65e4","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ /// Human-readable description
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"40467d375032ed8ac4c7606b59614b1389d825044e0eccbd02527174b38e88d1","st":[66,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// CPU architecture (e.g. "x86_64")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4904056df73e778571e22d8ec525d28f9b0f13de65d6e61bf1ab2fd1a4caf0d5","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Delete instance on shutdown
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2d21df913f086d41c7cb87a4ed6ce7affb5c637f61cb4db3eccac18fbbc03833","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether saved state exists on disk
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stateful: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"6894cec6ce35c2b53352fdc87daf19f9c8186106af8a19a8903621ca56af39fe","st":[68,960,1],"unstructured":"unresolved","semantic_type_hint":"timestamp"} */ /// Creation timestamp (ISO8601)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"34c697e033f553fdc8e1a036dc94c69543c9dcc0afa2e18f5b43403d9a94a975","st":[68,1000,3],"unstructured":"unresolved","semantic_type_hint":"timestamp"} */ /// Last start timestamp (ISO8601)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51126e1eb6660dd656ee68bb31f57a9f695b9a9ed4492549bda7629acd1bb83e","st":[28,340,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Cluster member location ("none" on single-node)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"848edda5320d5074bc87199441a2a18e762e6d533f7871eed9e64af5e725f007","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Incus project name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[170,840],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"388ae3ce2fc1a7d1aab6e7e7fc7ae6d7e5e7000c692f23f39a08fdb157cc477a","st":[35,970,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Instance configuration key-value pairs (`InstancePut.config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b030f993d2280e2434bde8263fc5cc316857580c8626740a46881cef5d5e119b","st":[3,920,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Typed device definitions (`InstancePut.devices`). Proxy sockets, NICs,
    /// disks, GPUs, etc. are all variants of [`Device`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<NamedDevice>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[60,950],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"09515bbd3527d8d85e7b3130e59b0e294f6ae2f5c85cc7acd449158df1c685c8","st":[35,960,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Expanded (profile-merged) config, read-only (`Instance.expanded_config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expanded_config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e06d7c90fb607623f4d4772731af065196ee4326f504f4c7f4db301b9f25a50c","st":[3,940,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Expanded (profile-merged) devices, read-only (`Instance.expanded_devices`).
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"38ad1ce7aac42a1600c17755868a76e2f1ad9ffec7679561cf837769a8b37d5f","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Server assigned; omit or leave empty. Caller naming is rejected.
    #[serde(default)]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c327912c245758039198dfda95aceac9d1a2b6c7091f679624e21febb6087265","st":[74,960,3],"unstructured":"unresolved","semantic_type_hint":"uuid"} */ /// Caller-generated canonical UUID, pinned to the authenticated request.
    pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"618bf0d09575b1612dc30cf4989948183d29a4e691c5806e1ac46fabe42d6e33","st":[19,940,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Explicit source: image (default) or empty.
    #[serde(default = "default_source_mode")]
    pub source_mode: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bced02d54be73915052868700de8c51846b8ac78e0a40efedc9c323a123108ff","st":[19,990,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// Instance type: container or virtual-machine
    #[serde(default = "default_instance_type")]
    pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[90,910],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b1d7f722de035ffb39318e1dfe9ef2764e427161e31d902dac9b5d8c5d2de6d","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Local image alias/fingerprint, local:<alias>, or images:<alias>.
    #[serde(default)]
    pub image: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e90eb1b781a49a3cfd9b558fbada719d6ebba9034d70776191fee831783759ac","st":[3,950,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Profile names to apply
    #[serde(default)]
    pub profiles: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_46d3d1c2d1ae4f8caddc431c_structured-v2_334","chunk_sha256":"eb6416b551585ea535f5c9a7397dd216aba671e7f76ee6855ed702ed5e90adb1","source_sha256":"993e36ff992829ab3beb02e2a207a923eaf2e08b6673a27ad9ae0b1fb56e5ad7","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LI-SaaS-baseline-resolved-profile_catalog.json","version_id":"ver_46d3d1c2d1ae4f8caddc431c"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"29a9863b4117aeb08af7cd417d6753878bda1ad9e8d6ad0b54d33f541ad6cc45","st":[35,970,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Configuration key-value pairs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a784e243ba80f37e33d001b514c1eafd208ca0f6056582eb370216997d2898e","st":[3,900,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Device definitions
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

// These are guest resource limits and inert labels. All provider, security,
// host integration and OP-DBUS ownership keys are authored by the server.
fn generic_config_key(key: &str) -> bool {
    matches!(key, "limits.cpu" | "limits.memory" | "limits.processes" | "user.comment")
        || key.starts_with("user.label.")
}

fn runtime_tmpfs() -> serde_json::Value {
    serde_json::json!({"type":"disk","source":"tmpfs:","path":"/run"})
}

fn generic_root(pool: &str) -> serde_json::Value {
    serde_json::json!({"type":"disk","path":"/","pool":pool})
}

/// Only the durable allocation owner submits this body. The daemon's default
/// profile identifies the native storage pool. Do not inherit its devices,
/// networking, configuration or any caller-selected profile.
pub async fn native_creation_body(input: &CreateInstanceInput) -> Result<serde_json::Value> {
    anyhow::ensure!(input.name.is_empty(), "name is server assigned; omit name for ID-N creation");
    anyhow::ensure!(matches!(input.instance_type.as_str(), "container" | "virtual-machine"),
                    "invalid Incus instance type");
    anyhow::ensure!(input.profiles.is_empty(), "generic workloads cannot select Incus profiles");
    let source = match input.source_mode.as_str() {
        "image" => image_source(&input.image)?,
        "empty" if input.image.is_empty() => serde_json::json!({"type":"none"}),
        _ => anyhow::bail!("source_mode must be image with image, or empty without image"),
    };
    let mut config = input.config.clone().unwrap_or_default();
    anyhow::ensure!(config.keys().all(|key| generic_config_key(key)),
                    "unsupported generic workload configuration");
    if input.instance_type == "container" {
        config.insert("security.privileged".into(), "false".into());
        config.insert("security.nesting".into(), "false".into());
        config.insert("security.idmap.isolated".into(), "true".into());
    }
    config.insert("boot.autostart".into(), "false".into());
    let profile = IncusApi::local().call("GET", "/1.0/profiles/default", None, None).await?;
    let disk = &profile["devices"]["root"];
    let pool = disk["pool"].as_str().context("default Incus profile has no managed root pool")?;
    validate_segment(pool, "storage pool name")?;
    anyhow::ensure!(disk["type"] == "disk" && disk["path"] == "/" && disk.get("source").is_none(),
                    "default Incus root is not a managed root disk");
    let root = generic_root(pool);
    let mut devices = BTreeMap::new();
    for named in &input.devices {
        let device = serde_json::to_value(named.device.to_incus_map())?;
        anyhow::ensure!((named.name == "root" && device == root)
                        || (named.name == "runtime-run" && device == runtime_tmpfs()
                            && input.instance_type == "container"),
                        "unsupported generic workload device");
        anyhow::ensure!(devices.insert(named.name.clone(), device).is_none(),
                        "duplicate Incus device name");
    }
    devices.insert("root".to_string(), root);
    Ok(serde_json::json!({"type":input.instance_type,"source":source,
        "profiles":[],"config":config,"devices":devices,"ephemeral":false}))
}

/// Verify the effective native definition as well as requested changes. This
/// also fences old privileged or profile-backed workloads at start and exec.
pub fn validate_generic_workload(raw: &serde_json::Value, intent: &serde_json::Value) -> Result<()> {
    validate_generic_definition(intent, "config", "devices")?;
    validate_generic_definition(raw, "expanded_config", "expanded_devices")?;
    anyhow::ensure!(
        raw["type"] == intent["type"] && raw["expanded_devices"]["root"] == intent["devices"]["root"],
        "workload type or root differs from its creation record"
    );
    Ok(())
}

fn validate_generic_definition(raw: &serde_json::Value, config_key: &str, devices_key: &str) -> Result<()> {
    anyhow::ensure!(raw["profiles"] == serde_json::json!([]), "generic workload inherits profiles");
    let container = raw["type"] == "container";
    anyhow::ensure!(container || raw["type"] == "virtual-machine", "unknown native workload type");
    let config = raw[config_key].as_object().context("workload config is absent")?;
    for (key, value) in config {
        let server_owned = IncusPlugin::is_read_only_config_key(key) ||
            matches!(key.as_str(), "user.opdbus.creation_operation" | "user.opdbus.creation_digest");
        let isolation = match key.as_str() {
            "boot.autostart" => value == "false",
            "security.privileged" | "security.nesting" => container && value == "false",
            "security.idmap.isolated" => container && value == "true",
            _ => false,
        };
        anyhow::ensure!(server_owned || isolation || generic_config_key(key),
                        "unsupported effective native workload configuration");
    }
    anyhow::ensure!(!container || raw[config_key]["security.idmap.isolated"] == "true",
                    "generic container lacks isolated ID mapping");
    let devices = raw[devices_key].as_object().context("workload devices are absent")?;
    let root = devices.get("root").context("workload root is absent")?;
    let pool = root["pool"].as_str().context("workload root lacks a managed storage pool")?;
    validate_segment(pool, "storage pool name")?;
    anyhow::ensure!(*root == generic_root(pool) &&
        devices.iter().all(|(name, device)| name == "root" ||
            (container && name == "runtime-run" && *device == runtime_tmpfs())),
        "unsafe effective native workload devices");
    Ok(())
}

pub fn validate_generic_change(method: &str, args: &serde_json::Value, container: bool) -> Result<()> {
    match method {
        "modify_instance" => {
            let input: ModifyInstanceInput = serde_json::from_value(args.clone())?;
            if let Some(config) = input.config {
                anyhow::ensure!(config.keys().all(|key| generic_config_key(key)),
                                "unsupported generic workload configuration");
            }
            if let Some(devices) = input.devices {
                for (name, device) in devices {
                    anyhow::ensure!(container && name == "runtime-run" && serde_json::to_value(device)? == runtime_tmpfs(),
                                    "only the guest runtime tmpfs can be changed");
                }
            }
        }
        "add_device" | "update_device" | "remove_device" => {
            anyhow::ensure!(container && args["device_name"] == "runtime-run", "only the guest runtime tmpfs can be changed");
            if method != "remove_device" {
                anyhow::ensure!(args["device"] == runtime_tmpfs(),
                                "only the guest runtime tmpfs can be changed");
            }
        }
        _ => {}
    }
    Ok(())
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8b221aff00792ebe88ec9da68af34389a7aa6b53570df213629e10c813c63e04","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Instance name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1200","chunk_sha256":"9a384c02eaae95027bad71fbe214ff5d7aced0e7fed1c2537362b3e1aae6ef0c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"baf09c06ac62c812ca06d6dfc7fcaa46bd785b49131f5d67b93b37bca04628ba","st":[35,950,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Configuration updates
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0e4d09ff7973a2ff6ebed26b3e4982ea308e91a71928993c1899e6cc67d81e5","st":[35,740,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Device updates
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
"group#bd9bf6a34fd06de2c97b16945465cbd1fd28ddb6e3b2493c42a91f3b0290fc98":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bd9bf6a34fd06de2c97b16945465cbd1fd28ddb6e3b2493c42a91f3b0290fc98","st":[64,960,1],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/status"]},
"group#96b5d52cdf41ed6d0c660465039a0083424566d43ea1993eda84401d72da669c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96b5d52cdf41ed6d0c660465039a0083424566d43ea1993eda84401d72da669c","st":[19,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/type"]},
"group#a5582466a8596a6b121cd1ef12c300a643a5dbe6d53aba503797fbbcce4ba667":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a5582466a8596a6b121cd1ef12c300a643a5dbe6d53aba503797fbbcce4ba667","st":[64,520,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/status_code"]},
"group#19ebebd47ab1275d3eba503e57ceeee220d40afc2da3a673bde86872a0db1c75":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19ebebd47ab1275d3eba503e57ceeee220d40afc2da3a673bde86872a0db1c75","st":[57,820,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/image"]},
"group#e315407a87a1de582d8b71477bfb7c2c2d771f401682f0c13f4b6b1e91667009":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e315407a87a1de582d8b71477bfb7c2c2d771f401682f0c13f4b6b1e91667009","st":[57,830,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/storage_pool"]},
"group#813cf67e93cab54121484241fca2a88ab88e1210755463c8b601426d4f9d33fd":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_2252","chunk_sha256":"a3741fc951d67322de8dc2f2d99a3f839af9277f211238b9628a6b690f1ae36f","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"813cf67e93cab54121484241fca2a88ab88e1210755463c8b601426d4f9d33fd","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/profiles"]},
"group#5decafcbfea4f6d8b90a9a48cb68801c8fcc9e25b62969c25525fe6ea15b65e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[80,920],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"5decafcbfea4f6d8b90a9a48cb68801c8fcc9e25b62969c25525fe6ea15b65e4","st":[14,960,1],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/description"]},
"group#40467d375032ed8ac4c7606b59614b1389d825044e0eccbd02527174b38e88d1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"40467d375032ed8ac4c7606b59614b1389d825044e0eccbd02527174b38e88d1","st":[66,470,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/architecture"]},
"group#4904056df73e778571e22d8ec525d28f9b0f13de65d6e61bf1ab2fd1a4caf0d5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4904056df73e778571e22d8ec525d28f9b0f13de65d6e61bf1ab2fd1a4caf0d5","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/ephemeral"]},
"group#2d21df913f086d41c7cb87a4ed6ce7affb5c637f61cb4db3eccac18fbbc03833":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2d21df913f086d41c7cb87a4ed6ce7affb5c637f61cb4db3eccac18fbbc03833","st":[1,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/stateful"]},
"group#6894cec6ce35c2b53352fdc87daf19f9c8186106af8a19a8903621ca56af39fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"6894cec6ce35c2b53352fdc87daf19f9c8186106af8a19a8903621ca56af39fe","st":[68,960,1],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/created_at"]},
"group#34c697e033f553fdc8e1a036dc94c69543c9dcc0afa2e18f5b43403d9a94a975":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"34c697e033f553fdc8e1a036dc94c69543c9dcc0afa2e18f5b43403d9a94a975","st":[68,1000,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/last_used_at"]},
"group#51126e1eb6660dd656ee68bb31f57a9f695b9a9ed4492549bda7629acd1bb83e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51126e1eb6660dd656ee68bb31f57a9f695b9a9ed4492549bda7629acd1bb83e","st":[28,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/location"]},
"group#848edda5320d5074bc87199441a2a18e762e6d533f7871eed9e64af5e725f007":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"848edda5320d5074bc87199441a2a18e762e6d533f7871eed9e64af5e725f007","st":[57,790,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/project"]},
"group#388ae3ce2fc1a7d1aab6e7e7fc7ae6d7e5e7000c692f23f39a08fdb157cc477a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[170,840],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"388ae3ce2fc1a7d1aab6e7e7fc7ae6d7e5e7000c692f23f39a08fdb157cc477a","st":[35,970,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config"]},
"group#b030f993d2280e2434bde8263fc5cc316857580c8626740a46881cef5d5e119b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b030f993d2280e2434bde8263fc5cc316857580c8626740a46881cef5d5e119b","st":[3,920,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices"]},
"group#09515bbd3527d8d85e7b3130e59b0e294f6ae2f5c85cc7acd449158df1c685c8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[60,950],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"09515bbd3527d8d85e7b3130e59b0e294f6ae2f5c85cc7acd449158df1c685c8","st":[35,960,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config"]},
"group#e06d7c90fb607623f4d4772731af065196ee4326f504f4c7f4db301b9f25a50c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e06d7c90fb607623f4d4772731af065196ee4326f504f4c7f4db301b9f25a50c","st":[3,940,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices"]},
"group#38ad1ce7aac42a1600c17755868a76e2f1ad9ffec7679561cf837769a8b37d5f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"38ad1ce7aac42a1600c17755868a76e2f1ad9ffec7679561cf837769a8b37d5f","st":[57,930,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/name"]},
"group#c327912c245758039198dfda95aceac9d1a2b6c7091f679624e21febb6087265":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c327912c245758039198dfda95aceac9d1a2b6c7091f679624e21febb6087265","st":[74,960,3],"unstructured":"unresolved","targets":["method_input:create_instance#/methods/create_instance/args/properties/operation_id"]},
"group#618bf0d09575b1612dc30cf4989948183d29a4e691c5806e1ac46fabe42d6e33":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"618bf0d09575b1612dc30cf4989948183d29a4e691c5806e1ac46fabe42d6e33","st":[19,940,3],"unstructured":"unresolved","targets":["method_input:create_instance#/methods/create_instance/args/properties/source_mode"]},
"group#bced02d54be73915052868700de8c51846b8ac78e0a40efedc9c323a123108ff":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bced02d54be73915052868700de8c51846b8ac78e0a40efedc9c323a123108ff","st":[19,990,3],"unstructured":"no","targets":["method_input:create_instance#/methods/create_instance/args/properties/instance_type"]},
"group#8b1d7f722de035ffb39318e1dfe9ef2764e427161e31d902dac9b5d8c5d2de6d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[90,910],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b1d7f722de035ffb39318e1dfe9ef2764e427161e31d902dac9b5d8c5d2de6d","st":[57,920,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/image"]},
"group#e90eb1b781a49a3cfd9b558fbada719d6ebba9034d70776191fee831783759ac":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e90eb1b781a49a3cfd9b558fbada719d6ebba9034d70776191fee831783759ac","st":[3,950,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/profiles"]},
"group#29a9863b4117aeb08af7cd417d6753878bda1ad9e8d6ad0b54d33f541ad6cc45":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_46d3d1c2d1ae4f8caddc431c_structured-v2_334","chunk_sha256":"eb6416b551585ea535f5c9a7397dd216aba671e7f76ee6855ed702ed5e90adb1","source_sha256":"993e36ff992829ab3beb02e2a207a923eaf2e08b6673a27ad9ae0b1fb56e5ad7","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LI-SaaS-baseline-resolved-profile_catalog.json","version_id":"ver_46d3d1c2d1ae4f8caddc431c"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"29a9863b4117aeb08af7cd417d6753878bda1ad9e8d6ad0b54d33f541ad6cc45","st":[35,970,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/config"]},
"group#5a784e243ba80f37e33d001b514c1eafd208ca0f6056582eb370216997d2898e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a784e243ba80f37e33d001b514c1eafd208ca0f6056582eb370216997d2898e","st":[3,900,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/devices"]},
"group#8b221aff00792ebe88ec9da68af34389a7aa6b53570df213629e10c813c63e04":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8b221aff00792ebe88ec9da68af34389a7aa6b53570df213629e10c813c63e04","st":[57,940,3],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/name"]},
"group#baf09c06ac62c812ca06d6dfc7fcaa46bd785b49131f5d67b93b37bca04628ba":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1200","chunk_sha256":"9a384c02eaae95027bad71fbe214ff5d7aced0e7fed1c2537362b3e1aae6ef0c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"baf09c06ac62c812ca06d6dfc7fcaa46bd785b49131f5d67b93b37bca04628ba","st":[35,950,3],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/config"]},
"group#f0e4d09ff7973a2ff6ebed26b3e4982ea308e91a71928993c1899e6cc67d81e5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0e4d09ff7973a2ff6ebed26b3e4982ea308e91a71928993c1899e6cc67d81e5","st":[35,740,3],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices"]},
"group#172d464853ed31a3e9a4dfc76361ff7823f6303fa8e7b7556824a09482b7a286":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"172d464853ed31a3e9a4dfc76361ff7823f6303fa8e7b7556824a09482b7a286","st":[57,930,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice/properties/name","state#/fields/instances/field_type/array/object/devices/field_type/array/object/name","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/name"]},
"group#cce783e8e7fe676a244d97733f36d6f4f9e099b0815fc38030750790c6abb76c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cce783e8e7fe676a244d97733f36d6f4f9e099b0815fc38030750790c6abb76c","st":[65,910,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice/properties/device","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device"]},
"group#39f8c5a50da7f422948ed690990a358b28a72f5557199857f96b8203eed2a3c5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"39f8c5a50da7f422948ed690990a358b28a72f5557199857f96b8203eed2a3c5","st":[19,980,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/nictype","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/nictype","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/nictype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/nictype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/nictype"]},
"group#ad9fdce053fe52936ca1a1e0579b1f5261334237ac6d1e34bb4e81ad0dbe9fb8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad9fdce053fe52936ca1a1e0579b1f5261334237ac6d1e34bb4e81ad0dbe9fb8","st":[57,880,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/network","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/network","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/network"]},
"group#29a0d6edbae44a5a72cd82da55d260b435fa86b897de1ef2e5f4558a257771e4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29a0d6edbae44a5a72cd82da55d260b435fa86b897de1ef2e5f4558a257771e4","st":[57,760,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/parent","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/parent","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/parent"]},
"group#49dc8041e57129cf37c9acfa1be8ed676221194dcb34f31d77dac453fea2f19d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49dc8041e57129cf37c9acfa1be8ed676221194dcb34f31d77dac453fea2f19d","st":[57,590,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/name","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/name","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/name"]},
"group#9aa7d405fa3e2626c93bf86de26e4678aa356c0f39124bc3db9a11be22c59730":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9aa7d405fa3e2626c93bf86de26e4678aa356c0f39124bc3db9a11be22c59730","st":[34,980,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/hwaddr","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/hwaddr","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/hwaddr"]},
"group#22f4b715480a795b796ffbda75f132633f7560558140a517626c0e00a1066a8c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22f4b715480a795b796ffbda75f132633f7560558140a517626c0e00a1066a8c","st":[28,950,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/host_name","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/host_name","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/host_name"]},
"group#7caf8012623abec1a4bccd3a80afb81152a8dac69650faa87861ab6b10526eea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7caf8012623abec1a4bccd3a80afb81152a8dac69650faa87861ab6b10526eea","st":[62,540,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/mtu","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/mtu","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/mtu"]},
"group#f9726fb04f69581816a586c36f770d1c0f61eb7303ebcc60b5ccd9906783ebcf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9726fb04f69581816a586c36f770d1c0f61eb7303ebcc60b5ccd9906783ebcf","st":[29,270,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/boot.priority","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/boot.priority","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/boot.priority"]},
"group#2a8ee355ed1f1d4d696535a8ec92f5c355bf2751ff35968ba9e6bb7d1393663f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a8ee355ed1f1d4d696535a8ec92f5c355bf2751ff35968ba9e6bb7d1393663f","st":[41,210,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vlan","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vlan","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vlan"]},
"group#73a8389b13b6ea14760692b654168cdb0a4fcdc31914b6f2514fb21d1d1490fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"73a8389b13b6ea14760692b654168cdb0a4fcdc31914b6f2514fb21d1d1490fb","st":[1,440,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vlan.tagged","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vlan.tagged","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vlan.tagged"]},
"group#34691d8e3d047ff9cfe926fc4ab9fbfc3194e20c3daabe0122068d0d4d3cbae3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"34691d8e3d047ff9cfe926fc4ab9fbfc3194e20c3daabe0122068d0d4d3cbae3","st":[66,350,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/mode"]},
"group#16202e8f4f3ecd783adfed0b1b92c3f6bece698aa10ec2fd40415fd9c4d6654a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16202e8f4f3ecd783adfed0b1b92c3f6bece698aa10ec2fd40415fd9c4d6654a","st":[31,960,1],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.address"]},
"group#ab77668df20fc6afa28c72fb868dfcb8cdf9f8357fa2fd83141623b34c6f23eb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ab77668df20fc6afa28c72fb868dfcb8cdf9f8357fa2fd83141623b34c6f23eb","st":[31,930,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.gateway","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.gateway","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.gateway"]},
"group#e4354675981e00abf310eeaf8581c64fe81ee526f840b39fd4c6265e3da88eab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e4354675981e00abf310eeaf8581c64fe81ee526f840b39fd4c6265e3da88eab","st":[66,530,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.routes","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.routes","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.routes"]},
"group#fbd2ced12f385aa96eeb95368e752826a98d47456726ad746e52a250e5bd5eae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbd2ced12f385aa96eeb95368e752826a98d47456726ad746e52a250e5bd5eae","st":[39,530,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.host_address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.host_address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.host_address"]},
"group#7dcda5a25f90257b9f50003a92d4ecce7e6e67c2dada0861da8b1b2d134fb2d5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7dcda5a25f90257b9f50003a92d4ecce7e6e67c2dada0861da8b1b2d134fb2d5","st":[66,490,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.host_tables","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.host_tables","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.host_tables"]},
"group#be33205054c8e55826c552c131171dec0e9e00ce54cf8f9ff8bfeb805db7944b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be33205054c8e55826c552c131171dec0e9e00ce54cf8f9ff8bfeb805db7944b","st":[31,960,1],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.address"]},
"group#910548e21bb1b51dd5864bc4f8d7729b23a15eda378a9c8d844d066c21ff60a1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"910548e21bb1b51dd5864bc4f8d7729b23a15eda378a9c8d844d066c21ff60a1","st":[31,950,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.gateway","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.gateway","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.gateway"]},
"group#e99816e4cbf7d504e36f02017f84e54245b52c0335196e6a84e8f179d987f086":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e99816e4cbf7d504e36f02017f84e54245b52c0335196e6a84e8f179d987f086","st":[66,380,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.routes","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.routes","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.routes"]},
"group#bd5152cf1144a6d8193ded8ba0da801983c3c46e8eaf97429c5ab14e091084e8":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_531","chunk_sha256":"f931926fbc37d240d16a8902f6ff8084c7eac78fdacfd1f160e1fd51100176ef","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"bd5152cf1144a6d8193ded8ba0da801983c3c46e8eaf97429c5ab14e091084e8","st":[36,500,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.egress","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.egress","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.egress"]},
"group#17b7284512075b7cf8cfd3a5a64eb200f6573758b88f6a6d7c7ff78ff13d8653":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"17b7284512075b7cf8cfd3a5a64eb200f6573758b88f6a6d7c7ff78ff13d8653","st":[36,470,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.ingress","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.ingress","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.ingress"]},
"group#126e80783c90f04918a341d3e58d4ee96080c0bc41599ebff61e0e9d9b2c99f8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"126e80783c90f04918a341d3e58d4ee96080c0bc41599ebff61e0e9d9b2c99f8","st":[36,360,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.max","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.max","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.max"]},
"group#56489f9aa959d9a0c22e1824200ce0f1dab1ba7cf64a4cdf562b51177e4be659":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"56489f9aa959d9a0c22e1824200ce0f1dab1ba7cf64a4cdf562b51177e4be659","st":[70,240,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.priority","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.priority","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.priority"]},
"group#83429d023bb80b23a207fe56d1e7d8382eea6fcbd9ee00d63f68254970d49d17":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"83429d023bb80b23a207fe56d1e7d8382eea6fcbd9ee00d63f68254970d49d17","st":[8,650,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/queue.tx.length","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/queue.tx.length","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/queue.tx.length"]},
"group#29d555248b86734829e161c0d7e89922c53651712a0a0980c26e69d9c5c8431b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29d555248b86734829e161c0d7e89922c53651712a0a0980c26e69d9c5c8431b","st":[70,430,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/io.bus","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/io.bus","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/io.bus"]},
"group#eebb41f31a518ac355aa181b63d3d99c55b7ce8aa61ca4af935622fe9c720d46":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eebb41f31a518ac355aa181b63d3d99c55b7ce8aa61ca4af935622fe9c720d46","st":[70,370,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/gvrp","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/gvrp","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/gvrp"]},
"group#6b55463bf282e045575f24850a1f5eb39561eeb93c13d09ef04308d881212104":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b55463bf282e045575f24850a1f5eb39561eeb93c13d09ef04308d881212104","st":[70,420,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/connected","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/connected","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/connected"]},
"group#e680c6d804b324b308c86a4ac802912d59fecb0ba95df3f334e944b86145af51":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e680c6d804b324b308c86a4ac802912d59fecb0ba95df3f334e944b86145af51","st":[70,440,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/acceleration","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/acceleration","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/acceleration"]},
"group#e496f89464591e60946321419560c97d8ba6c6972ad123cd8ea5830da2c94528":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e496f89464591e60946321419560c97d8ba6c6972ad123cd8ea5830da2c94528","st":[57,420,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vrf","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vrf","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vrf"]},
"group#9f178e076a7cfcb35a64b4e3112d98ece6906f37bfdc6f5169fe9ccfa3fb3951":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f178e076a7cfcb35a64b4e3112d98ece6906f37bfdc6f5169fe9ccfa3fb3951","st":[57,620,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/pci"]},
"group#da89c5a101591e759548a0373ba21ba4107cef32bd76e33a0f1d6c7193b8443c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da89c5a101591e759548a0373ba21ba4107cef32bd76e33a0f1d6c7193b8443c","st":[24,390,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vendorid"]},
"group#0a46574d34e56a0769242ec316d800c87d36bf4ccb6fee400b3e63f25fe296a9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0a46574d34e56a0769242ec316d800c87d36bf4ccb6fee400b3e63f25fe296a9","st":[24,530,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/productid"]},
"group#69d7e00fe4dbb889243695a39431dc4e051b38ee0032b613c0509272986dd9fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"69d7e00fe4dbb889243695a39431dc4e051b38ee0032b613c0509272986dd9fd","st":[1,600,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.mac_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.mac_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.mac_filtering"]},
"group#2cfaf7cfddbed092ccc9a4133da5dfaa978ced35a1a0d77278ecb15cc5adbb9b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2cfaf7cfddbed092ccc9a4133da5dfaa978ced35a1a0d77278ecb15cc5adbb9b","st":[1,530,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.ipv4_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.ipv4_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.ipv4_filtering"]},
"group#500a909aa238975c917dbd7c1c2d66a52ead9f48f0be519b7a920b0aa6b609f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"500a909aa238975c917dbd7c1c2d66a52ead9f48f0be519b7a920b0aa6b609f1","st":[1,560,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.ipv6_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.ipv6_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.ipv6_filtering"]},
"group#5cab3e7235b9b348a97b66a6f44d94275d6817291d569f790744898f845a5ab2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5cab3e7235b9b348a97b66a6f44d94275d6817291d569f790744898f845a5ab2","st":[1,490,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.port_isolation","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.port_isolation","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.port_isolation"]},
"group#9209ee31a619e395b1d5600e56b8587f6134a569fab6903b73051e974efa377e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9209ee31a619e395b1d5600e56b8587f6134a569fab6903b73051e974efa377e","st":[70,440,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.acls","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.acls","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.acls"]},
"group#2308e821f26ea520be3c883c043f1897bde2ae3b8788983c79fff1467091768d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2308e821f26ea520be3c883c043f1897bde2ae3b8788983c79fff1467091768d","st":[22,900,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/path"]},
"group#896f1e433d8d8c8f47c82c5cdd39a6c3233ad32ca3fef9cc688c5cd85c77de40":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"896f1e433d8d8c8f47c82c5cdd39a6c3233ad32ca3fef9cc688c5cd85c77de40","st":[22,360,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/source","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/source","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/source"]},
"group#4efd6b9259c060a3097654456134b1e6e7f03ab05a2fe16a32e17d8262f9110d":{"direct_pii":"no","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","decisions":{"direct_pii":[990,2400],"linkable_pii":[990,2400],"secret":[970,2470]},"ip":[10,990],"pii":[40,970]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"4efd6b9259c060a3097654456134b1e6e7f03ab05a2fe16a32e17d8262f9110d","st":[26,910,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/source_identity","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/source_identity","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/source_identity","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/source_identity","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/source_identity"]},
"group#ecd7f790bb061c726a167852f84df1ced974e50abda56649ba198b00362d2152":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecd7f790bb061c726a167852f84df1ced974e50abda56649ba198b00362d2152","st":[57,760,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/pool","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/pool","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/pool"]},
"group#d7091e537f1c79b27d332e7b95055b1cf6303fc444610eb6e9e53918fc76cf89":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d7091e537f1c79b27d332e7b95055b1cf6303fc444610eb6e9e53918fc76cf89","st":[1,770,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/readonly","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/readonly","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/readonly"]},
"group#95ca8d96e1d5cdce014771e1edcb50460f5968574bf59bccbda207dd3a2bdc41":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"95ca8d96e1d5cdce014771e1edcb50460f5968574bf59bccbda207dd3a2bdc41","st":[1,730,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/required"]},
"group#9371f646f027560892a32adc86babb81f126ef495db5826f86c91580ae2219d0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9371f646f027560892a32adc86babb81f126ef495db5826f86c91580ae2219d0","st":[1,540,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/recursive","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/recursive","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/recursive"]},
"group#e12733084571af2b5d4698ca0c493770ce48affd4937387be150fe2575dcb9e0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e12733084571af2b5d4698ca0c493770ce48affd4937387be150fe2575dcb9e0","st":[70,450,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/shift","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/shift","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/shift"]},
"group#9397135166d329f1266ed369249e4339a0c907824ca5878800c8601b84a6de7f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9397135166d329f1266ed369249e4339a0c907824ca5878800c8601b84a6de7f","st":[62,940,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/size","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/size","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/size"]},
"group#61f89d5cc14edeb6430f298fe9d8aa0c0fc8cf369fb595f402020e88f1f991fa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61f89d5cc14edeb6430f298fe9d8aa0c0fc8cf369fb595f402020e88f1f991fa","st":[62,570,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/size.state","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/size.state","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/size.state"]},
"group#1922540e4b2f8a87723755e7ed95216ef48bb581530837dfb3cc1a2a97a3a608":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1922540e4b2f8a87723755e7ed95216ef48bb581530837dfb3cc1a2a97a3a608","st":[29,380,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/boot.priority","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/boot.priority","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/boot.priority"]},
"group#dd27fc870de99f2e291c922822791e7dffc5313d37cc0e7bbe9ac7d399660421":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd27fc870de99f2e291c922822791e7dffc5313d37cc0e7bbe9ac7d399660421","st":[36,480,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.read","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.read","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.read"]},
"group#223591a81919edbf3b03f2761c92199e0117d5bcf292f8e7ba25696aa02d19ac":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"223591a81919edbf3b03f2761c92199e0117d5bcf292f8e7ba25696aa02d19ac","st":[36,490,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.write","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.write","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.write"]},
"group#f304ab291b4dc961d708a67df9902fb509d5346c620f99bebf8835789566cc7f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f304ab291b4dc961d708a67df9902fb509d5346c620f99bebf8835789566cc7f","st":[36,340,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.max","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.max","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.max"]},
"group#76edbaa0ba1ab4f60b8c9907ba27a70f32c54350418493f8cc8bd8121f13ee3a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"76edbaa0ba1ab4f60b8c9907ba27a70f32c54350418493f8cc8bd8121f13ee3a","st":[66,540,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/io.bus","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/io.bus","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/io.bus"]},
"group#a8728d68897ec79eda4d72609d990d0a3c0ac6bc8ea738e19fcf42ca5c2a89ab":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a8728d68897ec79eda4d72609d990d0a3c0ac6bc8ea738e19fcf42ca5c2a89ab","st":[70,350,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/io.cache","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/io.cache","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/io.cache"]},
"group#fab9349c608011aed178fc5207d31d854dd807676e110543ffd5922fb9ff1829":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fab9349c608011aed178fc5207d31d854dd807676e110543ffd5922fb9ff1829","st":[66,480,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/propagation","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/propagation","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/propagation"]},
"group#1ca1588d1027f6576e20105bf01d9a91d8c9ef180dd4a2665dc5f36341420558":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1ca1588d1027f6576e20105bf01d9a91d8c9ef180dd4a2665dc5f36341420558","st":[66,750,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/raw.mount.options","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/raw.mount.options","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/raw.mount.options"]},
"group#2aa9939133745edcf603beecf6cd01c1be6cacc305717e372e1b92e205b1c9cb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2aa9939133745edcf603beecf6cd01c1be6cacc305717e372e1b92e205b1c9cb","st":[57,390,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/ceph.cluster_name","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/ceph.cluster_name","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/ceph.cluster_name"]},
"group#32d1f432f25ceb564aa5ffc220bdeb0d41957f7b819710865e44f054a5bb6bd3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32d1f432f25ceb564aa5ffc220bdeb0d41957f7b819710865e44f054a5bb6bd3","st":[73,800,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/ceph.user_name","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/ceph.user_name","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/ceph.user_name"]},
"group#071fa721cbbe4c0f7e1f04ef0d0a08b83edbc1906f91cc24fb78c1129ff0d05e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"071fa721cbbe4c0f7e1f04ef0d0a08b83edbc1906f91cc24fb78c1129ff0d05e","st":[57,690,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/wwn","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/wwn","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/wwn"]},
"group#88b94058fe28fa076969e37f2841cb7b972993318392a73dfa6562df0b801415":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88b94058fe28fa076969e37f2841cb7b972993318392a73dfa6562df0b801415","st":[22,630,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/source","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/source","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/source"]},
"group#060e54fed8fd518a323755a19dc7c085ae41d4aa53ac95feb072335e597d027d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"060e54fed8fd518a323755a19dc7c085ae41d4aa53ac95feb072335e597d027d","st":[22,910,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/path"]},
"group#58514ca1789140a1deb739a63f9baff7f8b0a322213bf850e9c177e54abb2a47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58514ca1789140a1deb739a63f9baff7f8b0a322213bf850e9c177e54abb2a47","st":[72,840,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/uid"]},
"group#dd644eb17416878c3eb3c4b59874885400d43d1915f1868e667514c8df26faff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd644eb17416878c3eb3c4b59874885400d43d1915f1868e667514c8df26faff","st":[24,470,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/gid"]},
"group#38d0fde0d85f146e6810ab7d849b2151e085afbae8d968d81be1f2463ada7116":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"38d0fde0d85f146e6810ab7d849b2151e085afbae8d968d81be1f2463ada7116","st":[70,430,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/mode"]},
"group#659f935d0b947a79d2d2420e4d59897e50d5366f8835f8f1fc244bb9ff2c9d5d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"659f935d0b947a79d2d2420e4d59897e50d5366f8835f8f1fc244bb9ff2c9d5d","st":[41,330,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/major","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/major","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/major"]},
"group#1f1742d37f877b4f9732b5cd2f5b22673ecfb577789ec71d602db11d67c8d702":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f1742d37f877b4f9732b5cd2f5b22673ecfb577789ec71d602db11d67c8d702","st":[41,260,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/minor","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/minor","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/minor"]},
"group#2a3c355101cff8577620ccc72338f286081c9a6d5e65500f54002f9c1a3c7971":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2a3c355101cff8577620ccc72338f286081c9a6d5e65500f54002f9c1a3c7971","st":[1,420,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/required"]},
"group#27220c4da0b7ad7f477f1f308e18fc545d248203ca47366f4a303b67698438c2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_1054","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":820,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"27220c4da0b7ad7f477f1f308e18fc545d248203ca47366f4a303b67698438c2","st":[24,560,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/vendorid"]},
"group#36993ce6d510d9bcebfac33a24bb1ace247ecbba53a81d1929cf4e7874c8995b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"36993ce6d510d9bcebfac33a24bb1ace247ecbba53a81d1929cf4e7874c8995b","st":[57,580,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/productid"]},
"group#4007ed19634dd8fe0170ed8cd3d474177eedcf425ab6701bbc977a641e33003d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4007ed19634dd8fe0170ed8cd3d474177eedcf425ab6701bbc977a641e33003d","st":[29,460,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/busnum","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/busnum","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/busnum"]},
"group#2889a3215cd1b93efcc7763637be23201e36cd15e108b1115a4b7526c93aae68":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2889a3215cd1b93efcc7763637be23201e36cd15e108b1115a4b7526c93aae68","st":[57,650,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/devnum","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/devnum","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/devnum"]},
"group#9749c66527fb430dab78abca20e5f180a02da98dbb6f9090c0e301d70d715c05":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12032","chunk_sha256":"8d30dcda30f167f7609e982c973c8ee66b24a6661c0843a5027209731ed00620","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":800,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"9749c66527fb430dab78abca20e5f180a02da98dbb6f9090c0e301d70d715c05","st":[57,740,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/serial","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/serial","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/serial"]},
"group#e89e89e16288098273299fe84b29cea9840b42dbff4e555af51d025829b34641":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1818","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":640,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"e89e89e16288098273299fe84b29cea9840b42dbff4e555af51d025829b34641","st":[72,580,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/uid"]},
"group#44df41677e189a4eaef1670e72d93771c4c0fc1168594bac989c803115e87f48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44df41677e189a4eaef1670e72d93771c4c0fc1168594bac989c803115e87f48","st":[24,420,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/gid"]},
"group#37959516db567bd3df6f93bf39c1856b03e85a3d27ec90a0233a3d82fffa483d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"37959516db567bd3df6f93bf39c1856b03e85a3d27ec90a0233a3d82fffa483d","st":[66,510,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/mode"]},
"group#671d5863c888039fab8a0ed568731024a7350350caae78ef6323f633380a3044":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"671d5863c888039fab8a0ed568731024a7350350caae78ef6323f633380a3044","st":[70,410,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/required"]},
"group#6768d335a8958418321264e3c1006be94ebc558bde529af4ce4b63c55e44e7b9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6768d335a8958418321264e3c1006be94ebc558bde529af4ce4b63c55e44e7b9","st":[19,1000,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/gputype","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/gputype","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/gputype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/gputype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/gputype"]},
"group#b42851988c5b2a9dcb1e2cecd0d81a4bb1eb43510051accdba4082ec125fcbec":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2632","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b42851988c5b2a9dcb1e2cecd0d81a4bb1eb43510051accdba4082ec125fcbec","st":[57,810,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/id","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/id","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/id"]},
"group#a66ad2f4276b81bbdd27e3672858e5521ff010ffdf63f1b150cb391b9b2828c5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a66ad2f4276b81bbdd27e3672858e5521ff010ffdf63f1b150cb391b9b2828c5","st":[57,710,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/pci"]},
"group#255423bb07661ed0ddcdb4e240e20998ea138b7caf44d792455941f3785a3573":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"255423bb07661ed0ddcdb4e240e20998ea138b7caf44d792455941f3785a3573","st":[57,500,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/vendorid"]},
"group#54a4134e791f715f50f188d97fd4a308ba5b4b39d1fa1e1fe8352ae7e22afa84":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54a4134e791f715f50f188d97fd4a308ba5b4b39d1fa1e1fe8352ae7e22afa84","st":[24,550,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/productid"]},
"group#f73084f94d5eac8dadf6190eafe8fd34a911de94ada9c76a7512cbe2130f7340":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f73084f94d5eac8dadf6190eafe8fd34a911de94ada9c76a7512cbe2130f7340","st":[72,700,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/uid"]},
"group#612db6022dfc0ecce8752033a1621cd2ef6471d72e9aef50c9c798778766e102":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"612db6022dfc0ecce8752033a1621cd2ef6471d72e9aef50c9c798778766e102","st":[24,400,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/gid"]},
"group#43e4a88f5ef92331244ca8e9291bf3476305a8ac99d984174659e4fbc79a4489":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"43e4a88f5ef92331244ca8e9291bf3476305a8ac99d984174659e4fbc79a4489","st":[66,440,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mode"]},
"group#ad138b4b20d5740522c320446473302adcd6a3c321e69c03b18b530ed1452d1e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ad138b4b20d5740522c320446473302adcd6a3c321e69c03b18b530ed1452d1e","st":[57,850,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mdev","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mdev","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mdev"]},
"group#1e22e152513c1ba5e7cc5c9f2cb79c42c0e14898578fcd13fca2a27ac01a886b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e22e152513c1ba5e7cc5c9f2cb79c42c0e14898578fcd13fca2a27ac01a886b","st":[29,250,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.ci","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.ci","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.ci"]},
"group#eefd2959cc8da59bcbe3f40e26a6b00c2dc2744b049f69ed934876a86d8817c8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eefd2959cc8da59bcbe3f40e26a6b00c2dc2744b049f69ed934876a86d8817c8","st":[29,240,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.gi","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.gi","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.gi"]},
"group#d1acc6b09b159ecad9f11b7b95b403bda320a5cdefa14c9f9034958502caac4b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_639","chunk_sha256":"e9e965f22fd7684a8a69c375b1e112fc7ccd300d85bf54162aa332b43d30619c","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d1acc6b09b159ecad9f11b7b95b403bda320a5cdefa14c9f9034958502caac4b","st":[74,650,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.uuid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.uuid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.uuid"]},
"group#abd76d167472c49036f473551e444f7bb397947290c64042345e74931d2b5d30":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"abd76d167472c49036f473551e444f7bb397947290c64042345e74931d2b5d30","st":[19,1000,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/nictype","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/nictype","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/nictype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/nictype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/nictype"]},
"group#c128cc8561862bb290c5195d2cf4ffc8ad4a7f603a0757d25c153058a4b736e6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"c128cc8561862bb290c5195d2cf4ffc8ad4a7f603a0757d25c153058a4b736e6","st":[57,770,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/parent","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/parent","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/parent"]},
"group#a9d167fc5d0b005e7c9b4424cc220ae91f7cb01d05aefb98af64496e0d34b820":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a9d167fc5d0b005e7c9b4424cc220ae91f7cb01d05aefb98af64496e0d34b820","st":[57,730,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/name","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/name","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/name"]},
"group#1c870025a392b23c28cf6505dbdc847546f6d7506166ef3dd711fcf0a4187448":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1785","chunk_sha256":"9a5160e9568334e3e3a4b42f6464ce53631d4a8fb3c162af2181d8f5915bc4f9","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"1c870025a392b23c28cf6505dbdc847546f6d7506166ef3dd711fcf0a4187448","st":[34,900,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/hwaddr","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/hwaddr","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/hwaddr"]},
"group#1b64dc1da9630598da484497a20b83cb36f40ad44124319fd3ff2fc4dddfb5ec":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b64dc1da9630598da484497a20b83cb36f40ad44124319fd3ff2fc4dddfb5ec","st":[62,550,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/mtu","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/mtu","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/mtu"]},
"group#3a6a9eee31777a11b2f53c4624c8f6a127fdaabe7ee3a726664a7cb354755b1a":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4634","chunk_sha256":"2df5cd214f3543daf8d7275b8acd358ac8345a034515d4e6c04d8d8c068bf591","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"3a6a9eee31777a11b2f53c4624c8f6a127fdaabe7ee3a726664a7cb354755b1a","st":[71,810,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/connect","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/connect","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/connect","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/connect","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/connect"]},
"group#611527885e198a4897c027625bab44dde3bde1e5b57ab8ddd557944c76c5fab2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"611527885e198a4897c027625bab44dde3bde1e5b57ab8ddd557944c76c5fab2","st":[71,730,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/listen","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/listen","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/listen","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/listen","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/listen"]},
"group#ed36bc39cd4fb4366e9ea3811185930d7123fb1c76c993413f4c0e34ce120ce0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ed36bc39cd4fb4366e9ea3811185930d7123fb1c76c993413f4c0e34ce120ce0","st":[66,430,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/bind","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/bind","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/bind","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/bind","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/bind"]},
"group#c0515de237a1a689208d3a5df78901275b530623f11300c0de5ebd8c909bd7df":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c0515de237a1a689208d3a5df78901275b530623f11300c0de5ebd8c909bd7df","st":[66,430,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/nat","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/nat","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/nat"]},
"group#f1eb0ba6af756a3aad34f2e9f7a3a8c230085d6365009d93b8fbf5e0340e25bd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f1eb0ba6af756a3aad34f2e9f7a3a8c230085d6365009d93b8fbf5e0340e25bd","st":[66,500,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/proxy_protocol","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/proxy_protocol","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/proxy_protocol"]},
"group#2c6fa560f0edf12f3a04b5b8d7ffb2834335cae45aff31026941beaa92de3bf5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c6fa560f0edf12f3a04b5b8d7ffb2834335cae45aff31026941beaa92de3bf5","st":[72,800,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/uid"]},
"group#ccdbcbcba8181fdd50bf3b699c4f613a52a63b1dcde2227bc929020ca6188739":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccdbcbcba8181fdd50bf3b699c4f613a52a63b1dcde2227bc929020ca6188739","st":[70,390,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/gid"]},
"group#34b93c47b992b23ef263517e6cabb110e5547149c56443d3ec1859a0f2cb821e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"34b93c47b992b23ef263517e6cabb110e5547149c56443d3ec1859a0f2cb821e","st":[70,580,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/mode"]},
"group#2e0139f24da2fc351adde5bcbb72877fde931340a68346e1381656729e9f4b6a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e0139f24da2fc351adde5bcbb72877fde931340a68346e1381656729e9f4b6a","st":[72,820,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/security.uid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/security.uid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/security.uid"]},
"group#b6d3dc482c9e64d336e028fa929840294b479c486a221b1a5e1f5f733a55d86e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6d3dc482c9e64d336e028fa929840294b479c486a221b1a5e1f5f733a55d86e","st":[24,330,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/security.gid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/security.gid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/security.gid"]},
"group#a405b3a2945f0f806b07d2f6ab1e9981bd02aafb66184868746f5a31b63f8dbf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a405b3a2945f0f806b07d2f6ab1e9981bd02aafb66184868746f5a31b63f8dbf","st":[24,470,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/vendorid"]},
"group#e50973e4d919a184f28d9973608eb48da2cdadc348f9a5a76ab9169606b8b626":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e50973e4d919a184f28d9973608eb48da2cdadc348f9a5a76ab9169606b8b626","st":[24,490,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/productid"]},
"group#12081d68fb6cd38d7915279065331b8851bf31d122e69a2a4305ec78bc5a6063":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12081d68fb6cd38d7915279065331b8851bf31d122e69a2a4305ec78bc5a6063","st":[57,440,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/pci"]},
"group#472507a3e7411640bc58d43aac1f3a16fc5e18050b221715956b36e847936c95":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"472507a3e7411640bc58d43aac1f3a16fc5e18050b221715956b36e847936c95","st":[72,760,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/uid"]},
"group#d7ceb097e8dd16db200ce59d5c6703ca180b9d8dbe301998bc9c548a991af1df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7ceb097e8dd16db200ce59d5c6703ca180b9d8dbe301998bc9c548a991af1df","st":[70,350,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/gid"]},
"group#5a07568c630773b13b5e25d97377fa6e590de7964311d1a83e0420644ebaa6a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a07568c630773b13b5e25d97377fa6e590de7964311d1a83e0420644ebaa6a8","st":[70,560,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/mode"]},
"group#58c2f6bf65e4f04dd6949416d427115fee327f13a24c661b905c98cb34660abf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58c2f6bf65e4f04dd6949416d427115fee327f13a24c661b905c98cb34660abf","st":[70,640,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/required"]},
"group#c279d5683989386d025af5ec5d85f1c03c1d69f79700439a311af5eaef2e1a25":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11723","chunk_sha256":"a43cf6f1d8e7041d174e480d5615e993dadfe8d25fff0f331a22aa5154ddcd4c","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c279d5683989386d025af5ec5d85f1c03c1d69f79700439a311af5eaef2e1a25","st":[22,1000,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/TpmDevice/properties/path","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/path","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/path"]},
"group#a264e2b26dab67ccb6f3d10f2d4831e6520cd9bad5e963a9167d621fcaa2bd5f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a264e2b26dab67ccb6f3d10f2d4831e6520cd9bad5e963a9167d621fcaa2bd5f","st":[22,1000,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice/properties/pathrm","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice/properties/pathrm","method_input:update_device#/methods/update_device/args/$defs/TpmDevice/properties/pathrm","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/pathrm","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/pathrm"]},
"group#405c13f5d10d3810a8f913388c6be61668bec67d130e5d7a7d04d8e466e48076":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"405c13f5d10d3810a8f913388c6be61668bec67d130e5d7a7d04d8e466e48076","st":[57,760,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice/properties/address","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice/properties/address","method_input:update_device#/methods/update_device/args/$defs/PciDevice/properties/address","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/address","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/address"]},
"group#977901f60b3dfa40a8e52b48576631447e88b75e54051368825601899cf684c7":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_60","chunk_sha256":"116c7cce223a7a884f424c307284a2e3a9d14d0b0faf12a8c40dd5ea2a5c8766","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"977901f60b3dfa40a8e52b48576631447e88b75e54051368825601899cf684c7","st":[70,580,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice/properties/firmware","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice/properties/firmware","method_input:update_device#/methods/update_device/args/$defs/PciDevice/properties/firmware"]},
"group#c33e14bc39a04b19d2017ec92fdedfc2a5ea3fa8632454c991e1505264931d49":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c33e14bc39a04b19d2017ec92fdedfc2a5ea3fa8632454c991e1505264931d49","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/instances"]},
"group#76451f051a86adcb628c172deb580f23dc8d34888b873836a29476aec8be8103":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,980],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76451f051a86adcb628c172deb580f23dc8d34888b873836a29476aec8be8103","st":[3,770,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array"]},
"group#5c72813620e738d27d75c9959c52908dfc0fc1684e230d9bcd747689c56f7429":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[70,930],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c72813620e738d27d75c9959c52908dfc0fc1684e230d9bcd747689c56f7429","st":[66,720,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config/field_type/map"]},
"group#9e54b2ac974db70489dd80f05401794d3c7fe474641714aa7815d4bd63c7230a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[40,960],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e54b2ac974db70489dd80f05401794d3c7fe474641714aa7815d4bd63c7230a","st":[5,900,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config/field_type/map/@key"]},
"group#6726fff7aa6fe11d1c97b3f0b75b39487ed630faa8a81f4afb26fc8b850cd340":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6726fff7aa6fe11d1c97b3f0b75b39487ed630faa8a81f4afb26fc8b850cd340","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array"]},
"group#fb2808ab41ea4128723e1d736603efee64670e5e07e0865923129f0de4efaae5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fb2808ab41ea4128723e1d736603efee64670e5e07e0865923129f0de4efaae5","st":[58,490,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0"]},
"group#a3fa3b0b7092337e6b4fd5d34dc0a4dfce5f8bc5d8a64e9e7475b4064650f48b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a3fa3b0b7092337e6b4fd5d34dc0a4dfce5f8bc5d8a64e9e7475b4064650f48b","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/acceleration"]},
"group#7c14ad7099ee7c7ecad8bab1a601063cce904a46ae2ad63d7b678ccb7f7ba5d8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7c14ad7099ee7c7ecad8bab1a601063cce904a46ae2ad63d7b678ccb7f7ba5d8","st":[30,310,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/boot.priority"]},
"group#2af5530cc419fd8851505afcbdeb4fcdf49bce68c606ec0950ccd35153e22dfa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2af5530cc419fd8851505afcbdeb4fcdf49bce68c606ec0950ccd35153e22dfa","st":[1,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/connected"]},
"group#2cf47ad805eb34eeb0a43b9f2a378078b0191bdb4583f9c27b9b0b4f412d403a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2cf47ad805eb34eeb0a43b9f2a378078b0191bdb4583f9c27b9b0b4f412d403a","st":[1,630,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/gvrp"]},
"group#c588439fb71c67b1e5f6d3ee4d6367015ea95aa7c850be42b6ccd3f4dda1d3aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c588439fb71c67b1e5f6d3ee4d6367015ea95aa7c850be42b6ccd3f4dda1d3aa","st":[28,930,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/host_name"]},
"group#067e5c0dd9f22a38b7135ee590124777e6f9056151f313ab396e457fb4b11b08":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"067e5c0dd9f22a38b7135ee590124777e6f9056151f313ab396e457fb4b11b08","st":[34,960,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/hwaddr"]},
"group#d0011a29db5e0a98f839e70cabfd246df3668bab899901de2f99a2e067fd9307":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d0011a29db5e0a98f839e70cabfd246df3668bab899901de2f99a2e067fd9307","st":[66,460,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/io.bus"]},
"group#dd2cb1b832c110e5f5be38ba217177d2b0111ab7dc62224b7813fe53d415a18b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[370,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd2cb1b832c110e5f5be38ba217177d2b0111ab7dc62224b7813fe53d415a18b","st":[31,960,1],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.address"]},
"group#903792d073b191e17f2c2dd2a86ba4101783790ca49a17f5cbad2a9f84384cdc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"903792d073b191e17f2c2dd2a86ba4101783790ca49a17f5cbad2a9f84384cdc","st":[31,990,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.gateway"]},
"group#690934edbaa044f21ade7c6885e2ab94878a54f6a42d6a8c4c7440c5d81d9ceb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[280,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"690934edbaa044f21ade7c6885e2ab94878a54f6a42d6a8c4c7440c5d81d9ceb","st":[31,770,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_address"]},
"group#8cef47150d336b67d103e654bf9754b2ad93761dc5a02d90dcc16c3318330f4b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cef47150d336b67d103e654bf9754b2ad93761dc5a02d90dcc16c3318330f4b","st":[70,500,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_tables"]},
"group#2b4b6781c7abbca7c5052badf1e7d692f036539df526e53cf1e59cf21c0a63b9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2b4b6781c7abbca7c5052badf1e7d692f036539df526e53cf1e59cf21c0a63b9","st":[39,360,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.routes"]},
"group#5138347916d22ee934d6b2c0c1f8fbaf397928380084efda8c006ddd1d7c76ea":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_baa9c5ddd43e21cbf29d395f_structured-v3_21","chunk_sha256":"eb1204018c0f3825c417af2a229183ff082bd8ddcfae7da48737ff0b06049a06","source_sha256":"fab2956552a748c651335beb9cd6b43e3a6035abe33c783e0e887c71a4ad71d1","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/rules/rev4/ssp.sch","version_id":"ver_baa9c5ddd43e21cbf29d395f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5138347916d22ee934d6b2c0c1f8fbaf397928380084efda8c006ddd1d7c76ea","st":[31,960,1],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.address"]},
"group#8009382b1f0dd38eff89767b6b88b664b8299774b829f6dc5e4a810532d1d184":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8009382b1f0dd38eff89767b6b88b664b8299774b829f6dc5e4a810532d1d184","st":[31,990,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.gateway"]},
"group#e0f8f85d3ecfd221d35aaf17a91f36f80f019ab387363b2558a16aafce6ddb4b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e0f8f85d3ecfd221d35aaf17a91f36f80f019ab387363b2558a16aafce6ddb4b","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.routes"]},
"group#555ab370164efdb31fc08ce5d7b82c32e64fecd89bb22b4d74dc21feebfaf752":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"555ab370164efdb31fc08ce5d7b82c32e64fecd89bb22b4d74dc21feebfaf752","st":[36,500,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.egress"]},
"group#c984403c1e0281ea23ad6c11f57dba789f1e95b4affd67d9331851a6a9083c4f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c984403c1e0281ea23ad6c11f57dba789f1e95b4affd67d9331851a6a9083c4f","st":[36,520,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.ingress"]},
"group#fef14233315a5021e64a5cd8fb9e30c2e2c994d68443e6de46d1674dcb1f8c2e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fef14233315a5021e64a5cd8fb9e30c2e2c994d68443e6de46d1674dcb1f8c2e","st":[36,560,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.max"]},
"group#58b0f4affbc0ec51f4606d4b3c88d361c22a73623ef580ef3e45a2df4e1dfd1e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"58b0f4affbc0ec51f4606d4b3c88d361c22a73623ef580ef3e45a2df4e1dfd1e","st":[41,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.priority"]},
"group#de4d240233030cb253b7708aaee6f5e34f9c1a45a92a8449bad5193730819b13":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"de4d240233030cb253b7708aaee6f5e34f9c1a45a92a8449bad5193730819b13","st":[66,490,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/mode"]},
"group#4f7f7c8465a11baa90d2d58b73003f9a79ad68a0f4ca201d0a0ba56656ce7316":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4f7f7c8465a11baa90d2d58b73003f9a79ad68a0f4ca201d0a0ba56656ce7316","st":[62,730,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/mtu"]},
"group#c3657a07ba94bb65f05fde902410f20e7e8b69d5f69d4864df535dbedcf6a3d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3657a07ba94bb65f05fde902410f20e7e8b69d5f69d4864df535dbedcf6a3d0","st":[66,410,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/name"]},
"group#55a1e6f3b62506991033bbdee14f7705c1a448d5a16f389e2acde99ca2f43a16":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55a1e6f3b62506991033bbdee14f7705c1a448d5a16f389e2acde99ca2f43a16","st":[57,590,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/network"]},
"group#08226d805dc56c1dcbe67d112a532f49a64ac626f9ef4a1332c99c0d9c8fb77a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08226d805dc56c1dcbe67d112a532f49a64ac626f9ef4a1332c99c0d9c8fb77a","st":[57,380,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/parent"]},
"group#4880d57a97ea78adbbdcd97d247904230a04d93c60ecc40776b6b1134dd10424":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4880d57a97ea78adbbdcd97d247904230a04d93c60ecc40776b6b1134dd10424","st":[57,540,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/pci"]},
"group#70d656cea1b564dbad6f19cf801b420faf39bac2c51d9d143902dd1104257d74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"70d656cea1b564dbad6f19cf801b420faf39bac2c51d9d143902dd1104257d74","st":[24,720,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/productid"]},
"group#90c9eda25e41a6202df76317922a18a53f72c989c1f3d0ec7ae01f30145f336b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90c9eda25e41a6202df76317922a18a53f72c989c1f3d0ec7ae01f30145f336b","st":[8,460,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/queue.tx.length"]},
"group#6211d90a4432d95ddeddd9a7f8b003b4184c29aa74d511a829d71db3cfa4267c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6211d90a4432d95ddeddd9a7f8b003b4184c29aa74d511a829d71db3cfa4267c","st":[66,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.acls"]},
"group#615240f7b17fb343afd946e3c1440aefe30411fcc59da2eb64fc1b4acd51a40f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"615240f7b17fb343afd946e3c1440aefe30411fcc59da2eb64fc1b4acd51a40f","st":[1,520,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv4_filtering"]},
"group#fe97967885a8365b81e42bcd293c1dd2cb934cd797aa2999462ae6810581a498":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fe97967885a8365b81e42bcd293c1dd2cb934cd797aa2999462ae6810581a498","st":[1,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv6_filtering"]},
"group#ef828063dcc81597f8460ae666a8f958ea9f986e6cc7538d8055df1e821a3b8e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ef828063dcc81597f8460ae666a8f958ea9f986e6cc7538d8055df1e821a3b8e","st":[1,720,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.mac_filtering"]},
"group#dd6b6bc8bdaf461295dc76f4de58ab80c655ec69a89bbcd88eb4971ce887250b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dd6b6bc8bdaf461295dc76f4de58ab80c655ec69a89bbcd88eb4971ce887250b","st":[1,570,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.port_isolation"]},
"group#9239908af470bf7a24e6e90af23ccf47e8efd9b38b508fc00b8613a52b826185":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9239908af470bf7a24e6e90af23ccf47e8efd9b38b508fc00b8613a52b826185","st":[19,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/type"]},
"group#75489b17243e1ec986f81e35bfcdc9fc1e541aa4a98af26d9fbba366d37aa027":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75489b17243e1ec986f81e35bfcdc9fc1e541aa4a98af26d9fbba366d37aa027","st":[24,600,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vendorid"]},
"group#53e690a82e6307eae3e3f42f52d6f05108d0121174fac100ba15c23257561daf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"53e690a82e6307eae3e3f42f52d6f05108d0121174fac100ba15c23257561daf","st":[70,270,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vlan"]},
"group#3051873709159506ae890b332cdc52bda0980f87058c2fe1bca198cf537294c9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3051873709159506ae890b332cdc52bda0980f87058c2fe1bca198cf537294c9","st":[1,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vlan.tagged"]},
"group#7322ca37dd264e4f111e6c8583709e34183f6d07008531a7e49d387903a49ec6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7322ca37dd264e4f111e6c8583709e34183f6d07008531a7e49d387903a49ec6","st":[57,600,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vrf"]},
"group#feef8e662868c7ec63c15345a6f23db2380cb55ea1ae6c3c3074cf0d99dec50b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"feef8e662868c7ec63c15345a6f23db2380cb55ea1ae6c3c3074cf0d99dec50b","st":[58,660,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1"]},
"group#95562d2bab2340060c48e0c2a1edf8c56e976f3f5d0217c5b0b86db55330a4a0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"95562d2bab2340060c48e0c2a1edf8c56e976f3f5d0217c5b0b86db55330a4a0","st":[29,410,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/boot.priority"]},
"group#23c2152dc4ff32c8ffb1cb60d233857bb77849fe342708ed81129153dd08411f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"23c2152dc4ff32c8ffb1cb60d233857bb77849fe342708ed81129153dd08411f","st":[57,450,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/ceph.cluster_name"]},
"group#16aff1adb69a1c983d61f725ab8857896b6c73f3308864758995f93ee30d8d43":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[310,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16aff1adb69a1c983d61f725ab8857896b6c73f3308864758995f93ee30d8d43","st":[73,770,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/ceph.user_name"]},
"group#38bb3fd9a9c1e3c1a823b1865bc1c2d7f4970bafc4e41cfbcfd102b3b8459691":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"38bb3fd9a9c1e3c1a823b1865bc1c2d7f4970bafc4e41cfbcfd102b3b8459691","st":[66,500,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/io.bus"]},
"group#6b5ea5e44c9ae78db163f37ce2e8315d1b9780b55f293b8198403ac5cb5bd635":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6b5ea5e44c9ae78db163f37ce2e8315d1b9780b55f293b8198403ac5cb5bd635","st":[66,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/io.cache"]},
"group#3c4799ba48793d789112dfb663494730ee04ad1fcaf084716acf140490509ab7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3c4799ba48793d789112dfb663494730ee04ad1fcaf084716acf140490509ab7","st":[62,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.max"]},
"group#2e8b3966a42c60903ce7bb40a8904b9b319948c5ea2470bd9b18ed701bdaa0d1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e8b3966a42c60903ce7bb40a8904b9b319948c5ea2470bd9b18ed701bdaa0d1","st":[62,410,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.read"]},
"group#ad8f6e9b51f24668656f5a1a020656295af9ee6304b033c7af71ddba2fff9b6f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad8f6e9b51f24668656f5a1a020656295af9ee6304b033c7af71ddba2fff9b6f","st":[62,710,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.write"]},
"group#2e126aaf9c1c1ff40f188d8b8c8e321bc12fdf55c620d32ececdbdaf9a614f6a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[30,970],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e126aaf9c1c1ff40f188d8b8c8e321bc12fdf55c620d32ececdbdaf9a614f6a","st":[22,960,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/path"]},
"group#1f39ff702b44b8d8e1c813e0cf193470801b511cd10e5826c24dee375617b6c5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f39ff702b44b8d8e1c813e0cf193470801b511cd10e5826c24dee375617b6c5","st":[57,830,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/pool"]},
"group#aac9716354867f800d58f3b600fe3da88bf38aeb1c65af8692a34f6310e07b91":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aac9716354867f800d58f3b600fe3da88bf38aeb1c65af8692a34f6310e07b91","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/propagation"]},
"group#12808b1bb102d34f586ab8d3f1a10dd570d428613c3e2367f1480d8dd639fa4d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"12808b1bb102d34f586ab8d3f1a10dd570d428613c3e2367f1480d8dd639fa4d","st":[66,560,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/raw.mount.options"]},
"group#c846caa5ee7c3782f0f812df70ea7505367f1d8516058bebfe317d818b6ca756":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c846caa5ee7c3782f0f812df70ea7505367f1d8516058bebfe317d818b6ca756","st":[1,880,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/readonly"]},
"group#8f9cc0f4f0c1839111325275d1d263144708b79398ade568f6108762267e861d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8f9cc0f4f0c1839111325275d1d263144708b79398ade568f6108762267e861d","st":[1,880,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/recursive"]},
"group#1b6f07a106bb44adf8b8ec2f6c7f2ac562714e0575ee89b9421d6715396f84ca":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b6f07a106bb44adf8b8ec2f6c7f2ac562714e0575ee89b9421d6715396f84ca","st":[1,880,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/required"]},
"group#fbd5dd43bfe6fc96ec453138b68c2bd5e747604e70ffa14a84baf9dcf5228f71":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fbd5dd43bfe6fc96ec453138b68c2bd5e747604e70ffa14a84baf9dcf5228f71","st":[1,590,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/shift"]},
"group#34f10f03d1d5d9e803b6ed5d0511cfc9e4c7e4f4664e8b4e67faeb6a3e4f116b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34f10f03d1d5d9e803b6ed5d0511cfc9e4c7e4f4664e8b4e67faeb6a3e4f116b","st":[62,980,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/size"]},
"group#81a8b2f001ce1001d504627ecee9b1da13fbde79a03d7b9677df9d77ab1b4d69":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"81a8b2f001ce1001d504627ecee9b1da13fbde79a03d7b9677df9d77ab1b4d69","st":[62,980,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/size.state"]},
"group#7a8e65f3a17fee499f25ae97a1178a4790de38565322eeefd470cf5040a03e46":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a8e65f3a17fee499f25ae97a1178a4790de38565322eeefd470cf5040a03e46","st":[22,300,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/source"]},
"group#31b01eb67a8621cc9b43f3927b02df8ebec5c7afa187d77ae8c8721a7746c7d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31b01eb67a8621cc9b43f3927b02df8ebec5c7afa187d77ae8c8721a7746c7d8","st":[19,990,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/type"]},
"group#0558a0692f7f345fb0889603e58fb2c324390f66af11ceb50cd8bb6a2083a7d9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0558a0692f7f345fb0889603e58fb2c324390f66af11ceb50cd8bb6a2083a7d9","st":[57,750,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/wwn"]},
"group#4c96164977690fabea7814c171e5f11044528ac58d812b30ea7c56d1aca071c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c96164977690fabea7814c171e5f11044528ac58d812b30ea7c56d1aca071c9","st":[65,820,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10"]},
"group#b64f24297d43187e59e6fc537a9642db0ba8b21aed246a3a424cb54e6821b8ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[60,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b64f24297d43187e59e6fc537a9642db0ba8b21aed246a3a424cb54e6821b8ff","st":[76,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/firmware"]},
"group#699f6ea793c469903d057343604d9c5d1d28428335337a9584765683faacfb23":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"699f6ea793c469903d057343604d9c5d1d28428335337a9584765683faacfb23","st":[19,990,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/type"]},
"group#d4ed05495a292a17f6fd80a68555b50c99b9073bcf1f5879f8e616b9edc85eb8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d4ed05495a292a17f6fd80a68555b50c99b9073bcf1f5879f8e616b9edc85eb8","st":[65,760,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/11"]},
"group#4d94f2908bfd7180106ae614a2af9ab9360532eea6092e31ae10e243adc9accb":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_51bbe785b2ad7aa5ac3087e7_structured-v3_3","chunk_sha256":"37fc7a2d98959d949c67fb5e8620a871bfde8c730604f6db5711aa018e2a3b20","source_sha256":"36c920396bcadbb6d764bbf0dc3c9f464830912aed8f3b189120463bc679bc2b","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/content/rev5/resources/xml/fedramp_values.xml","version_id":"ver_51bbe785b2ad7aa5ac3087e7"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4d94f2908bfd7180106ae614a2af9ab9360532eea6092e31ae10e243adc9accb","st":[19,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/11/object/type"]},
"group#5f0ab3cf0d12ff691030c1c215962ce4069b777cfc6b89b184fc762b4a498d76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,990],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5f0ab3cf0d12ff691030c1c215962ce4069b777cfc6b89b184fc762b4a498d76","st":[65,710,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2"]},
"group#af195ff1cf775e2a91585a9741667ae37d9eed8f6bec5e9011f887a03124cd89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af195ff1cf775e2a91585a9741667ae37d9eed8f6bec5e9011f887a03124cd89","st":[24,320,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/gid"]},
"group#6408fc5cf44be27123c53891a70fe150670250523fc866ae6c4f05629e902549":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6408fc5cf44be27123c53891a70fe150670250523fc866ae6c4f05629e902549","st":[41,300,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/major"]},
"group#082fd4262ac69d7346e383d1fc28deed75453a0922cc0e551aa7d26d12037b3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"082fd4262ac69d7346e383d1fc28deed75453a0922cc0e551aa7d26d12037b3f","st":[41,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/minor"]},
"group#2760de636174896af2cc255d000f6ea170f8bae2bdd3e15f01a28bfe674792ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2760de636174896af2cc255d000f6ea170f8bae2bdd3e15f01a28bfe674792ec","st":[70,590,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/mode"]},
"group#32f3e8cbe641db7ee976658d23c0422367afbc2b3265c39f58a77ae2f629809f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32f3e8cbe641db7ee976658d23c0422367afbc2b3265c39f58a77ae2f629809f","st":[22,890,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/path"]},
"group#a5a77b572a9cb10db09e90e038f75bdf618a76d6fe44ebc855205ff4cdca8a7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5a77b572a9cb10db09e90e038f75bdf618a76d6fe44ebc855205ff4cdca8a7e","st":[70,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/required"]},
"group#5bc1639d4f75eaed66605c26c37101699c139b988f31cff5235ad506c738e7dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bc1639d4f75eaed66605c26c37101699c139b988f31cff5235ad506c738e7dc","st":[70,320,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/source"]},
"group#24f9175df33d3ceb75d6e880cd04d90499467b15a6b52a77e6ccb3daa109abf8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24f9175df33d3ceb75d6e880cd04d90499467b15a6b52a77e6ccb3daa109abf8","st":[19,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/type"]},
"group#9aa916d918023af2daa5b30208ff7ac4554c2da5850066667878c0b69b53de8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9aa916d918023af2daa5b30208ff7ac4554c2da5850066667878c0b69b53de8c","st":[72,570,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/uid"]},
"group#cc9d44c25d3db8dcc8d32e559c326a8997f315094bba6ac2a7731e63abeaa57d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cc9d44c25d3db8dcc8d32e559c326a8997f315094bba6ac2a7731e63abeaa57d","st":[65,840,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3"]},
"group#1820be7df2b55fdef3a7b227716d2fcb32c880b8ec004b68cf425c82da8ba7b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,1000],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1820be7df2b55fdef3a7b227716d2fcb32c880b8ec004b68cf425c82da8ba7b0","st":[24,550,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/gid"]},
"group#6f72d6257adf9ab9e078061a3a0a19eddf7125fb26ab29bd10cc91bae424166f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f72d6257adf9ab9e078061a3a0a19eddf7125fb26ab29bd10cc91bae424166f","st":[76,540,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/major"]},
"group#aa4f849e9d5b408998364779c015e6cdba679f06f0e0652aad1a39815928441b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa4f849e9d5b408998364779c015e6cdba679f06f0e0652aad1a39815928441b","st":[76,830,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/minor"]},
"group#023f5a2d2ac3a7756718115039c27eac0ae2f7f47dad3145cd311bf2096a68de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"023f5a2d2ac3a7756718115039c27eac0ae2f7f47dad3145cd311bf2096a68de","st":[70,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/mode"]},
"group#092cfad8cbfda8eb84c70bd4e74b426860473deb62baeb8169dd15bd76a4cc80":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"092cfad8cbfda8eb84c70bd4e74b426860473deb62baeb8169dd15bd76a4cc80","st":[22,880,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/path"]},
"group#8678b95a93da1cc9786c59ad4c29490e589114d72809383c3d6707e3c5709cf1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8678b95a93da1cc9786c59ad4c29490e589114d72809383c3d6707e3c5709cf1","st":[1,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/required"]},
"group#b01d85c812714c25b3f1944a3454c8b686a5c0cb4020a5c0ff595d32bb8db5dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b01d85c812714c25b3f1944a3454c8b686a5c0cb4020a5c0ff595d32bb8db5dd","st":[70,380,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/source"]},
"group#755c8e1d2e0972be5fb008f00367960024ed61455f881af4e8681c77f94a8192":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"755c8e1d2e0972be5fb008f00367960024ed61455f881af4e8681c77f94a8192","st":[19,980,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/type"]},
"group#44ad8d07b28804f1ed3e041d29b32a5093c89833c041ce6fae0c53697d4b7198":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_54","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":660,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"44ad8d07b28804f1ed3e041d29b32a5093c89833c041ce6fae0c53697d4b7198","st":[72,650,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/uid"]},
"group#9e4e8667c57bf8258066a36bd3e3b71a144231558b5c7736f8d6df689dae6111":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e4e8667c57bf8258066a36bd3e3b71a144231558b5c7736f8d6df689dae6111","st":[65,790,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4"]},
"group#2790116acaf4a95c6ce5e2476f1b7f5095751f642954e226c7e7f09e3f97b61d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2790116acaf4a95c6ce5e2476f1b7f5095751f642954e226c7e7f09e3f97b61d","st":[57,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/busnum"]},
"group#5523724a7be752de3458bdf28e09d31a1de61be9f17cede016760408148f07ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5523724a7be752de3458bdf28e09d31a1de61be9f17cede016760408148f07ab","st":[57,670,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/devnum"]},
"group#c8c879138cffcbe0c717033c7c6943f4575c305f494d9180053d0fde62418a39":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,1000],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c8c879138cffcbe0c717033c7c6943f4575c305f494d9180053d0fde62418a39","st":[24,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/gid"]},
"group#474749a8322f6376d1aa036e373d89f130ca2349f8e797bba667b006e14205f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"474749a8322f6376d1aa036e373d89f130ca2349f8e797bba667b006e14205f7","st":[70,650,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/mode"]},
"group#453aade42429c73faf5fa90effa07afe805afcf97dac3f499842f38685d08d48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"453aade42429c73faf5fa90effa07afe805afcf97dac3f499842f38685d08d48","st":[57,630,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/productid"]},
"group#71f19c488b14dcc8231716335a75cfe570ebb3b0e1b125df727c20f2dbd8c160":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71f19c488b14dcc8231716335a75cfe570ebb3b0e1b125df727c20f2dbd8c160","st":[1,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/required"]},
"group#b8663b113062c800d3f83887401a156e258a85332f8e957c52dd7bac89f78326":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b8663b113062c800d3f83887401a156e258a85332f8e957c52dd7bac89f78326","st":[57,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/serial"]},
"group#443a4d710f4b295bb7f1a5c34be11ba1e50f4e7d80f97ce97ce66419ca078d2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"443a4d710f4b295bb7f1a5c34be11ba1e50f4e7d80f97ce97ce66419ca078d2f","st":[19,980,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/type"]},
"group#33016c520015bbc2525cbdb0c8efb02e945e84163095948bfe944cbf3f4a8ba1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"33016c520015bbc2525cbdb0c8efb02e945e84163095948bfe944cbf3f4a8ba1","st":[24,430,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/uid"]},
"group#835d436e618e44b385d36a0c55ddfb9ffbab95980bc923cc94ec5872f855648b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"835d436e618e44b385d36a0c55ddfb9ffbab95980bc923cc94ec5872f855648b","st":[57,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/vendorid"]},
"group#108decdaad72a45464593bdec3c97733b4e3acdee248ad15f3bdebeafa7b05f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"108decdaad72a45464593bdec3c97733b4e3acdee248ad15f3bdebeafa7b05f4","st":[65,750,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5"]},
"group#1084853e6868f02e5d3cb0eab27e07f550b597991910c990ce0bdb4cd7fcaebc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1084853e6868f02e5d3cb0eab27e07f550b597991910c990ce0bdb4cd7fcaebc","st":[24,450,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/gid"]},
"group#fe965b4ed0d4e1972a943e950c02e6886dea1d887f795f23fb64ecb52456c39b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fe965b4ed0d4e1972a943e950c02e6886dea1d887f795f23fb64ecb52456c39b","st":[57,800,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/id"]},
"group#c38075ea0609e1eed6a6648974af753626f44f96955a2246940414a8ee1ec2e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c38075ea0609e1eed6a6648974af753626f44f96955a2246940414a8ee1ec2e7","st":[57,350,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mdev"]},
"group#cddeb5f211b2b7eea8a8321ec69f8d74daad93adf03cc0c875bd8380df16fe27":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cddeb5f211b2b7eea8a8321ec69f8d74daad93adf03cc0c875bd8380df16fe27","st":[70,220,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.ci"]},
"group#1de1045ed57f17edeb0c42e0db8caaf232e69e35a36b4e2bafcc95daee1bdbb3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1de1045ed57f17edeb0c42e0db8caaf232e69e35a36b4e2bafcc95daee1bdbb3","st":[29,230,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.gi"]},
"group#24bbba8569ef447262a85937879fda4b2c0f00a62c42615396769c049bef30a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24bbba8569ef447262a85937879fda4b2c0f00a62c42615396769c049bef30a1","st":[74,820,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.uuid"]},
"group#eab9f7e69794b82402ee25d831efb66f850189a490a2638b24467ed91ee6344a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eab9f7e69794b82402ee25d831efb66f850189a490a2638b24467ed91ee6344a","st":[66,430,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mode"]},
"group#45475b620f4e5854b73da3a02d578a6aaed2407cc2353d7a8c65ab8af83de664":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45475b620f4e5854b73da3a02d578a6aaed2407cc2353d7a8c65ab8af83de664","st":[57,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/pci"]},
"group#26d6dd7126df39cca582d919ea2bf85a33f5e3205f0a6f4d22bc83e90e847255":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26d6dd7126df39cca582d919ea2bf85a33f5e3205f0a6f4d22bc83e90e847255","st":[57,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/productid"]},
"group#4d424915cc9defbb1e23fe2c42a0fe3c574b9709b75a5a7e2771fc95da26d21d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d424915cc9defbb1e23fe2c42a0fe3c574b9709b75a5a7e2771fc95da26d21d","st":[19,980,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/type"]},
"group#71767e5df72671a4fadcb6ae5036b27670a0e9662b3318ea56c05a6c29a51728":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,1000],"pii":[160,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"71767e5df72671a4fadcb6ae5036b27670a0e9662b3318ea56c05a6c29a51728","st":[24,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/uid"]},
"group#5c3fe7bb5c0dfb9b17ba075dacea475ec9e7e913f63afad0af5c866414f26ae1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5c3fe7bb5c0dfb9b17ba075dacea475ec9e7e913f63afad0af5c866414f26ae1","st":[57,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/vendorid"]},
"group#b4d7b618bffdb818a4101916a3f58582c92d1c3cde4896cc4875909d8ecc7f00":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b4d7b618bffdb818a4101916a3f58582c92d1c3cde4896cc4875909d8ecc7f00","st":[65,780,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6"]},
"group#89bffa9e7f795ae6ec46f0685c0bf3640e8a4b6e311b3d03f1e8d871a94aa9e6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89bffa9e7f795ae6ec46f0685c0bf3640e8a4b6e311b3d03f1e8d871a94aa9e6","st":[34,990,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/hwaddr"]},
"group#bbfec0522b6523790ef0517f53049e179abf766af85839b00e842032d64b130c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bbfec0522b6523790ef0517f53049e179abf766af85839b00e842032d64b130c","st":[62,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/mtu"]},
"group#dcd5ba1fab263f80e967bf92987f7bb880de904244023aa387083cc241aebafc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dcd5ba1fab263f80e967bf92987f7bb880de904244023aa387083cc241aebafc","st":[66,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/name"]},
"group#6ef3ff55018292c23f5663c181928851d153bba27fd6307a0c3bca155492461f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ef3ff55018292c23f5663c181928851d153bba27fd6307a0c3bca155492461f","st":[57,680,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/parent"]},
"group#9a8cccd2348d6486b17a5e0a48c17bb74c14b10a18245648c03d387740f64df8":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9a8cccd2348d6486b17a5e0a48c17bb74c14b10a18245648c03d387740f64df8","st":[19,980,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/type"]},
"group#75b682c7f60d4be0bc1366930bffbf133e03737e8704a3712ab5e219615d9d21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"75b682c7f60d4be0bc1366930bffbf133e03737e8704a3712ab5e219615d9d21","st":[65,700,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7"]},
"group#66276453cde6a7ab3565367e25fcaa6fc8318a237c8bbafe2a451c08a70d938e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66276453cde6a7ab3565367e25fcaa6fc8318a237c8bbafe2a451c08a70d938e","st":[24,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/gid"]},
"group#73fdb2987392d55cbdd1476f70db1a3374296e103d54b7faa5ee72c86e5f912a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"73fdb2987392d55cbdd1476f70db1a3374296e103d54b7faa5ee72c86e5f912a","st":[66,330,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/mode"]},
"group#b0231e8e88074347b3d7c2733105ced6da74518dcf27bcd6b6e3218316cc6c08":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b0231e8e88074347b3d7c2733105ced6da74518dcf27bcd6b6e3218316cc6c08","st":[1,370,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/nat"]},
"group#4fc7cb01e0144565e86076d63ff19a83a40d5ab20ff1b49397e9eb8472f5d21f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4fc7cb01e0144565e86076d63ff19a83a40d5ab20ff1b49397e9eb8472f5d21f","st":[1,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/proxy_protocol"]},
"group#788de5c7d81ddc259c7ea09c6e2c2d770e6dde063fe36b9a11798d7fad438480":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"788de5c7d81ddc259c7ea09c6e2c2d770e6dde063fe36b9a11798d7fad438480","st":[24,500,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/security.gid"]},
"group#2beeaee25364da77a5fa1b3d541b28b0ed3381d0c21dc720ca86413cd40df641":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,1000],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2beeaee25364da77a5fa1b3d541b28b0ed3381d0c21dc720ca86413cd40df641","st":[72,600,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/security.uid"]},
"group#fdf4d3602ba45f8ef4fd29ecb12de1b066c3a436d7e79c45efefa2e840387d86":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fdf4d3602ba45f8ef4fd29ecb12de1b066c3a436d7e79c45efefa2e840387d86","st":[19,980,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/type"]},
"group#925950ffd91462321de0d723b77498c0a27868fcfd38feb4fc7206cd3c8a228a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"925950ffd91462321de0d723b77498c0a27868fcfd38feb4fc7206cd3c8a228a","st":[24,650,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/uid"]},
"group#425af14d083caff67c6836c5d9b7da3e96323bc507bfe3aafbd9eb5163fecac0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"425af14d083caff67c6836c5d9b7da3e96323bc507bfe3aafbd9eb5163fecac0","st":[65,810,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8"]},
"group#b3990520ea0e7262726bf61d60578e6f49914ee21158df5f92901f55db06fba3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b3990520ea0e7262726bf61d60578e6f49914ee21158df5f92901f55db06fba3","st":[24,740,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/gid"]},
"group#6013539e5d290881a3466d67e026b621686ad705cfe7d8b34c395354976ba204":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6013539e5d290881a3466d67e026b621686ad705cfe7d8b34c395354976ba204","st":[70,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/mode"]},
"group#8768fdffbe4e9649022e34be079f90e50294fa31ce9cbd847478c33257b09695":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8768fdffbe4e9649022e34be079f90e50294fa31ce9cbd847478c33257b09695","st":[57,360,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/pci"]},
"group#d910fefc26c055a440f1252dda1094847d87d66fc4d92c5f01409822d1cb6dc3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d910fefc26c055a440f1252dda1094847d87d66fc4d92c5f01409822d1cb6dc3","st":[57,630,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/productid"]},
"group#5b94828f3d1af2797c2c4e28bc16876a7f87730de0125cd5b20f81a4a0db8689":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b94828f3d1af2797c2c4e28bc16876a7f87730de0125cd5b20f81a4a0db8689","st":[70,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/required"]},
"group#ce475ca2b517bad7c48df57abef797d465846e4e997bfa437b8fe6011615b304":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce475ca2b517bad7c48df57abef797d465846e4e997bfa437b8fe6011615b304","st":[19,960,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/type"]},
"group#50d4936d867b75fcd8c3352ce8654ba6ad0f2845294ebe609815032014affb15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"50d4936d867b75fcd8c3352ce8654ba6ad0f2845294ebe609815032014affb15","st":[24,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/uid"]},
"group#50b49b5826cb9767e08bf68d2959092981ae5211bd55b76f924b8bfc8d7ec9d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"50b49b5826cb9767e08bf68d2959092981ae5211bd55b76f924b8bfc8d7ec9d4","st":[24,450,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/vendorid"]},
"group#ca74bee0be451a45547064e64d532a4acd1ca80ac9663ead8bb95cdbae05f5c4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca74bee0be451a45547064e64d532a4acd1ca80ac9663ead8bb95cdbae05f5c4","st":[65,900,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9"]},
"group#999c9f1d79102311e5c4e850c41de3b70b3647698be9a2ee7aed8988e42c5092":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"999c9f1d79102311e5c4e850c41de3b70b3647698be9a2ee7aed8988e42c5092","st":[19,990,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/type"]},
"group#1781222a428e5872796bd67ac1aaed5ebc139c17c803b3fb89e03cdb93c61a11":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[60,940],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1781222a428e5872796bd67ac1aaed5ebc139c17c803b3fb89e03cdb93c61a11","st":[66,790,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config/field_type/map"]},
"group#d7f9dee1eee4b11561d10fcc242496470e833ea6a1b17047bd9cbe893a98d4f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"structural_metadata","ip":[20,980],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7f9dee1eee4b11561d10fcc242496470e833ea6a1b17047bd9cbe893a98d4f4","st":[5,930,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config/field_type/map/@key"]},
"group#a75b113cbc343a630d026031de46ee42e349b019abc1fddd0fc7afcd66d76751":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a75b113cbc343a630d026031de46ee42e349b019abc1fddd0fc7afcd66d76751","st":[3,730,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array"]},
"group#a996f1d7634ae74f8b38af5873560fb358883b6f0905c6e51e66ea3e6ae0ca74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a996f1d7634ae74f8b38af5873560fb358883b6f0905c6e51e66ea3e6ae0ca74","st":[65,860,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0"]},
"group#ea8076e0ea3c7f25a5a4e9271b1440f6d05cf7d0c1d61f7e8db167f0dbfd3449":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea8076e0ea3c7f25a5a4e9271b1440f6d05cf7d0c1d61f7e8db167f0dbfd3449","st":[70,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/acceleration"]},
"group#6dbef6b2153809d2c01239daad29d394899fdb01461738aedfb70a31f77e27ce":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6dbef6b2153809d2c01239daad29d394899fdb01461738aedfb70a31f77e27ce","st":[29,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/boot.priority"]},
"group#6c0f9643a5c7ea8aa4c1b476035d1bf1ff4a22b5779b183792edeae95255e0a0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c0f9643a5c7ea8aa4c1b476035d1bf1ff4a22b5779b183792edeae95255e0a0","st":[1,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/connected"]},
"group#8f7477ab5c4a78c79f8dfdcd2e8982226dc0c83452230160b61c021aedf1cfcc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8f7477ab5c4a78c79f8dfdcd2e8982226dc0c83452230160b61c021aedf1cfcc","st":[1,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/gvrp"]},
"group#9f92534e1032d69eb3b7538422b0c093792a8106501c73f57d11807314644b02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9f92534e1032d69eb3b7538422b0c093792a8106501c73f57d11807314644b02","st":[28,910,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/host_name"]},
"group#82d26b81e910126869de4f1bf2dc47875adad24dbace16f6bbb4b116f19ad5bf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[280,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"82d26b81e910126869de4f1bf2dc47875adad24dbace16f6bbb4b116f19ad5bf","st":[34,970,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/hwaddr"]},
"group#4b9634f2e08fa375a62c7d72084ad7cba9448296f13402524ef25f46ccd7c0eb":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1179","chunk_sha256":"cce6d6d9d362dc29230a480cd7e76105ebadb8aec1ddfe59eef80ea41d5cff35","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"4b9634f2e08fa375a62c7d72084ad7cba9448296f13402524ef25f46ccd7c0eb","st":[66,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/io.bus"]},
"group#8f2450ad97f7246acec0b2c54612f1f9e87499f262002551b0242bf0632f8bb2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[340,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f2450ad97f7246acec0b2c54612f1f9e87499f262002551b0242bf0632f8bb2","st":[31,960,1],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.address"]},
"group#5285d040cfef01d5ab43b740526dffa0f8d734680dd45345d28d987a26a188f9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5285d040cfef01d5ab43b740526dffa0f8d734680dd45345d28d987a26a188f9","st":[31,970,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.gateway"]},
"group#5dd8cb3821c59d007ed8e7872f909c9c0a7db26bac588700c467c8b2b24aad53":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5dd8cb3821c59d007ed8e7872f909c9c0a7db26bac588700c467c8b2b24aad53","st":[31,700,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_address"]},
"group#b8bdc38b7d70fb6b36d76a4c8728876f8be023fbc64801129626b0eb726679bd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b8bdc38b7d70fb6b36d76a4c8728876f8be023fbc64801129626b0eb726679bd","st":[66,390,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_tables"]},
"group#36d84ac89bd66ada3aba421111b521bdaba0f82cf59f0456f248e319f5e8ce4a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"36d84ac89bd66ada3aba421111b521bdaba0f82cf59f0456f248e319f5e8ce4a","st":[66,350,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.routes"]},
"group#ee2e18c3540f451fa77b87d2522581b8357016cad9d514710d9b4963aed02237":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee2e18c3540f451fa77b87d2522581b8357016cad9d514710d9b4963aed02237","st":[31,960,1],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.address"]},
"group#cfd3788b327116c38b79a586749578a52dedecbc7ac8fc8e106c6502c72b1d28":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cfd3788b327116c38b79a586749578a52dedecbc7ac8fc8e106c6502c72b1d28","st":[31,970,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.gateway"]},
"group#a05aa73df42720d0ae7c3291c2b1767bce7c647b3c9f7b7ba2fa0f341aea004f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a05aa73df42720d0ae7c3291c2b1767bce7c647b3c9f7b7ba2fa0f341aea004f","st":[66,310,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.routes"]},
"group#d9a863cb6ac93e68c6b3a49949f7739b1ee5a770f54fdc112ad509f6ed8e10e5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d9a863cb6ac93e68c6b3a49949f7739b1ee5a770f54fdc112ad509f6ed8e10e5","st":[36,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.egress"]},
"group#309374f07a473331b3ca1c5fad987c58aa21e42c80d449001ac9abe2adcd2cd3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"309374f07a473331b3ca1c5fad987c58aa21e42c80d449001ac9abe2adcd2cd3","st":[36,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.ingress"]},
"group#161ff1e39da83c8364eb3f6cc77400e0b919af1c78cc72d75a3e9560c18fa045":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"161ff1e39da83c8364eb3f6cc77400e0b919af1c78cc72d75a3e9560c18fa045","st":[36,270,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.max"]},
"group#70913dbb16eb6ce8fd16e350b8c8d245c844fd15e93e5325b5bd45c9541a34a9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"70913dbb16eb6ce8fd16e350b8c8d245c844fd15e93e5325b5bd45c9541a34a9","st":[41,330,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.priority"]},
"group#33e865833c689d92abdc8cad882eaa677f96633347a18623e18d3e15434db786":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"33e865833c689d92abdc8cad882eaa677f96633347a18623e18d3e15434db786","st":[66,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/mode"]},
"group#61af4e67d8478e28a76f58751fdd547bb252efb2cba5da7cad813f543463bb1e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61af4e67d8478e28a76f58751fdd547bb252efb2cba5da7cad813f543463bb1e","st":[62,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/mtu"]},
"group#43376cf9f853825d2cbfa447cd23cf01cdf7c6320f22367bfe9bad8cf377ae40":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"43376cf9f853825d2cbfa447cd23cf01cdf7c6320f22367bfe9bad8cf377ae40","st":[57,600,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/name"]},
"group#63cda84104baee0e3dafeaa73d386dbdcffb60e46a4887ac91cdd69ec1465554":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63cda84104baee0e3dafeaa73d386dbdcffb60e46a4887ac91cdd69ec1465554","st":[57,390,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/network"]},
"group#27917481a1f9dae4d52e82d4344bf10445dcb33887aa8e02b5d4db069458fcb3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27917481a1f9dae4d52e82d4344bf10445dcb33887aa8e02b5d4db069458fcb3","st":[70,370,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/parent"]},
"group#5038691356478fa98e42a7e774b7b458dcdb295d6916458e731ebd76c9b6df0f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5038691356478fa98e42a7e774b7b458dcdb295d6916458e731ebd76c9b6df0f","st":[57,650,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/pci"]},
"group#24311c5e6be395088274e3fea341aa0432290492f768528d91fa3f7e3757fb6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24311c5e6be395088274e3fea341aa0432290492f768528d91fa3f7e3757fb6d","st":[24,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/productid"]},
"group#05a02856e1173f1646a73da01ad4132f4cf4844feedbb52d2e6d761e9d075704":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05a02856e1173f1646a73da01ad4132f4cf4844feedbb52d2e6d761e9d075704","st":[8,350,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/queue.tx.length"]},
"group#261b5aad82eaf5fc31e969eb0d97299f6f7e6307c4d090be710d1c14f666cef4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"261b5aad82eaf5fc31e969eb0d97299f6f7e6307c4d090be710d1c14f666cef4","st":[66,450,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.acls"]},
"group#ffe9917f79f53562f625217dd112ef9b366dbfa0b0433384b6a416a2e3e0a272":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ffe9917f79f53562f625217dd112ef9b366dbfa0b0433384b6a416a2e3e0a272","st":[1,360,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv4_filtering"]},
"group#51c021914da121084e38023dd5f7d7ecc042c510b23a6cc6fbe307a1e9023eeb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"51c021914da121084e38023dd5f7d7ecc042c510b23a6cc6fbe307a1e9023eeb","st":[1,460,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv6_filtering"]},
"group#0e72589c44fb2bfcb684ce155f1300a2a5de9336185dac7642b338fbe1e6342b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0e72589c44fb2bfcb684ce155f1300a2a5de9336185dac7642b338fbe1e6342b","st":[1,730,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.mac_filtering"]},
"group#cb5fd8f62ae548ec9f0e65754b777afa52b3a46a39ea5ac4c3b5289d8070a0c5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cb5fd8f62ae548ec9f0e65754b777afa52b3a46a39ea5ac4c3b5289d8070a0c5","st":[1,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.port_isolation"]},
"group#5ad5663202075d6bbc4e87272df3f4fe6b98597a9e136f88ede38b461c458175":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ad5663202075d6bbc4e87272df3f4fe6b98597a9e136f88ede38b461c458175","st":[19,990,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/type"]},
"group#ca8f0e2f2c2c587d6ee1f209f48ff495d78199e178bdc17b8e9fedba72e719e5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca8f0e2f2c2c587d6ee1f209f48ff495d78199e178bdc17b8e9fedba72e719e5","st":[24,530,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vendorid"]},
"group#b289eb78d97431cd3456918db80085169d50d8b39a4bb537e924ed197b644d3e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b289eb78d97431cd3456918db80085169d50d8b39a4bb537e924ed197b644d3e","st":[66,190,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vlan"]},
"group#23a968d600e04c6c6ba13b73a7ab440ad699b228586072395319f3da69ef2603":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"23a968d600e04c6c6ba13b73a7ab440ad699b228586072395319f3da69ef2603","st":[1,300,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vlan.tagged"]},
"group#ca2bc67aa5a95fc5df52ee3e32c283487526adfbcb2ce1f1a126820acf255e41":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ca2bc67aa5a95fc5df52ee3e32c283487526adfbcb2ce1f1a126820acf255e41","st":[57,470,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vrf"]},
"group#57558be184c5577a69f088c4d20aaf4e970909f23be68fd620e310efdcc97c2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"57558be184c5577a69f088c4d20aaf4e970909f23be68fd620e310efdcc97c2e","st":[65,750,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1"]},
"group#4cb10f4ae7a130a963df170dfa7fba3b7ec645583ef157941572ea63d2eca368":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4cb10f4ae7a130a963df170dfa7fba3b7ec645583ef157941572ea63d2eca368","st":[29,360,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/boot.priority"]},
"group#3d46e5155670bc3a2d32d98faf43b5610e991e9dd91a822e17ac8d673291561f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3d46e5155670bc3a2d32d98faf43b5610e991e9dd91a822e17ac8d673291561f","st":[66,370,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/ceph.cluster_name"]},
"group#d5c363fc0b4f7251c4e4317f04c3d8a2e0d2ce77c7dfa972a3534714c97385cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"d5c363fc0b4f7251c4e4317f04c3d8a2e0d2ce77c7dfa972a3534714c97385cb","st":[73,890,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/ceph.user_name"]},
"group#be8940c87c185d5635085be1cfebc17b9a9935a030b31d88233f8ecb3a2884fc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"be8940c87c185d5635085be1cfebc17b9a9935a030b31d88233f8ecb3a2884fc","st":[66,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/io.bus"]},
"group#ed0e28e79b0adbc68bc9542793df90451857ed4b8c06e237a66a5de1f3769f98":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ed0e28e79b0adbc68bc9542793df90451857ed4b8c06e237a66a5de1f3769f98","st":[66,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/io.cache"]},
"group#5d7057779da7cef8deba576b3794836f21017943819999b24861cb33b6457fe9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5d7057779da7cef8deba576b3794836f21017943819999b24861cb33b6457fe9","st":[62,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.max"]},
"group#bdbd1f620b7500ded94305df9ca281b51cfd2f9452ad45e7ec2659035f4ab458":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bdbd1f620b7500ded94305df9ca281b51cfd2f9452ad45e7ec2659035f4ab458","st":[36,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.read"]},
"group#5041584f88e499149c4853122f7cacf750a3a5986a2b1540cddddba354ab037a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5041584f88e499149c4853122f7cacf750a3a5986a2b1540cddddba354ab037a","st":[62,470,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.write"]},
"group#a5a1a3533f82e98168b13cd2014ca9a95fc5641a0df1759d37a335e7c4d89fab":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a5a1a3533f82e98168b13cd2014ca9a95fc5641a0df1759d37a335e7c4d89fab","st":[22,930,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/path"]},
"group#c02bcb50e08944ccf1b7bcdecdd42571d4b263299539ff58a7cc4d0a26a31284":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c02bcb50e08944ccf1b7bcdecdd42571d4b263299539ff58a7cc4d0a26a31284","st":[57,700,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/pool"]},
"group#222caa963ede907db594e9a4c9a95e4e7c55453820b90ed279a90ae2554fbe97":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"222caa963ede907db594e9a4c9a95e4e7c55453820b90ed279a90ae2554fbe97","st":[66,660,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/propagation"]},
"group#9b606ca101434d2965be4f010288c183d4f954271244ec29c67c7f71eb272f02":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9b606ca101434d2965be4f010288c183d4f954271244ec29c67c7f71eb272f02","st":[66,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/raw.mount.options"]},
"group#3d76432b43422bf556e9da425fbece49160580d5200af4bb461ca959d8ba4840":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3d76432b43422bf556e9da425fbece49160580d5200af4bb461ca959d8ba4840","st":[1,820,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/readonly"]},
"group#5a9d04536482be2c7faea9015c9b9a90fb117e96d759ce702a770131ca336a68":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a9d04536482be2c7faea9015c9b9a90fb117e96d759ce702a770131ca336a68","st":[70,390,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/recursive"]},
"group#4e5805133bdd48cab0e2155ad98fcbe8277a9705536d0e291fdb4be28d61fea5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e5805133bdd48cab0e2155ad98fcbe8277a9705536d0e291fdb4be28d61fea5","st":[70,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/required"]},
"group#a72877bec2dd7769da9a1638d4496e3baa71cec8190c43c0b6d261e92970d842":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a72877bec2dd7769da9a1638d4496e3baa71cec8190c43c0b6d261e92970d842","st":[70,590,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/shift"]},
"group#71016ae311c68cd5d22691f854153053e45621960917659550cde903f833d8d7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71016ae311c68cd5d22691f854153053e45621960917659550cde903f833d8d7","st":[62,1000,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/size"]},
"group#42500f066112c2ee9ee4dd43b16ee473126c15d28b592b9a089a18e47c0c71f1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"42500f066112c2ee9ee4dd43b16ee473126c15d28b592b9a089a18e47c0c71f1","st":[62,950,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/size.state"]},
"group#c9b9d0811fc6566ac9ef0061eaa2aaa09d4b09163bd68c047d49975a881c9d5f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9b9d0811fc6566ac9ef0061eaa2aaa09d4b09163bd68c047d49975a881c9d5f","st":[70,330,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/source"]},
"group#dbf8895da8d11fa486316665b03c5fc6b214201b66cd394474f58eb4e091b6c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbf8895da8d11fa486316665b03c5fc6b214201b66cd394474f58eb4e091b6c6","st":[19,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/type"]},
"group#bc99dc87fd2fb9b17f40eb738890859aec5f8201929ba8156c4437dc9c5a8491":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bc99dc87fd2fb9b17f40eb738890859aec5f8201929ba8156c4437dc9c5a8491","st":[57,800,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/wwn"]},
"group#44a291d67487acfe7b6781ba49bb615a3e6d18bd11db99fb39dd770c2deb9ee5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44a291d67487acfe7b6781ba49bb615a3e6d18bd11db99fb39dd770c2deb9ee5","st":[65,760,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10"]},
"group#68f2ba7d3fe09398275540dff96d416c70362583289956186fe526a0d7a2cae1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[60,950],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68f2ba7d3fe09398275540dff96d416c70362583289956186fe526a0d7a2cae1","st":[76,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/firmware"]},
"group#bd9a212dc4169ab14c2c78931b0913dcfd5a32748b07e1de4d9959c636e0352a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd9a212dc4169ab14c2c78931b0913dcfd5a32748b07e1de4d9959c636e0352a","st":[19,1000,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/type"]},
"group#0f3a07676ec7cbd66c2f91233ae9fd53284c86376ea6643be752069f2754d466":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0f3a07676ec7cbd66c2f91233ae9fd53284c86376ea6643be752069f2754d466","st":[65,740,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/11"]},
"group#00e93c47583343b39ae77ac1c5f0f73f6672489f502d275f4db0b1038dc6504f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00e93c47583343b39ae77ac1c5f0f73f6672489f502d275f4db0b1038dc6504f","st":[19,1000,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/11/object/type"]},
"group#1697fbcab55c9589bb8177f01586edcdb6e069412747b5db7b0a8aac23e5480f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1697fbcab55c9589bb8177f01586edcdb6e069412747b5db7b0a8aac23e5480f","st":[65,750,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2"]},
"group#4d26b7cf961056951d555dfbf434a886e1843c636d07e47f324a3c1e8d052103":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d26b7cf961056951d555dfbf434a886e1843c636d07e47f324a3c1e8d052103","st":[24,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/gid"]},
"group#009afcd25af1e1a66a770898e58636ce764f61aaea3683650ca843841f789c39":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"009afcd25af1e1a66a770898e58636ce764f61aaea3683650ca843841f789c39","st":[41,320,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/major"]},
"group#dd2869f21bc56fd5564091c283fb38aa0abebb40d75fe840c7df6f3dac7d03de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd2869f21bc56fd5564091c283fb38aa0abebb40d75fe840c7df6f3dac7d03de","st":[29,410,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/minor"]},
"group#9fc21674c52ed299de6c610edacb71f4c0b68a6bbbd1887835bb7a0662ff6a9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fc21674c52ed299de6c610edacb71f4c0b68a6bbbd1887835bb7a0662ff6a9d","st":[70,520,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/mode"]},
"group#548b1466817bfd549eca0f038601db3383e39e7fad6277eb87e0af39a4c59e48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"548b1466817bfd549eca0f038601db3383e39e7fad6277eb87e0af39a4c59e48","st":[22,870,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/path"]},
"group#7af9bfad6e5741e0095e46b48e464e223aa3b50c9cbbb7da1cc66cfd1dc4aa5e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7af9bfad6e5741e0095e46b48e464e223aa3b50c9cbbb7da1cc66cfd1dc4aa5e","st":[1,350,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/required"]},
"group#e4bac70195f0feb1c8638eb101fd05bdbcf2869e848defe72b1f37cc6e13d220":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4bac70195f0feb1c8638eb101fd05bdbcf2869e848defe72b1f37cc6e13d220","st":[22,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/source"]},
"group#eacdc875706ffb37167d32d473abcbe8b12f3abb8bd2a907cd44da72e03b928a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eacdc875706ffb37167d32d473abcbe8b12f3abb8bd2a907cd44da72e03b928a","st":[19,1000,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/type"]},
"group#c53e5cd60f303374a53034546c90f369edfc74b411af41924c717d1b0d3fd6bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c53e5cd60f303374a53034546c90f369edfc74b411af41924c717d1b0d3fd6bd","st":[72,830,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/uid"]},
"group#e677b14eb36d503e30bb560579d84d8d4ac4044ba72bdf8ebce2cf403ecf9d1b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e677b14eb36d503e30bb560579d84d8d4ac4044ba72bdf8ebce2cf403ecf9d1b","st":[65,770,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3"]},
"group#5deb8f54696756f66f95006eef090e14f272c8b984a155b235e194fcc7f45469":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5deb8f54696756f66f95006eef090e14f272c8b984a155b235e194fcc7f45469","st":[24,550,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/gid"]},
"group#6ad942fea877ccef4159e2faf5e352ff1516f899a99faff3855aa78bfb6288ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ad942fea877ccef4159e2faf5e352ff1516f899a99faff3855aa78bfb6288ff","st":[41,370,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/major"]},
"group#272abb5ddc68d97f464d46cfabc57750041f2a8a23187439704f666d34b43c8e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"272abb5ddc68d97f464d46cfabc57750041f2a8a23187439704f666d34b43c8e","st":[29,310,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/minor"]},
"group#2c06615ece5b9264ae4f44b646f895e9fc02011e44ef4a6e29ad0efc6d1a1221":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2c06615ece5b9264ae4f44b646f895e9fc02011e44ef4a6e29ad0efc6d1a1221","st":[70,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/mode"]},
"group#8ed6b14d71daba8bdfe9a32a43800f38dc0fb126f91f8acbedbe816cde9e2517":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ed6b14d71daba8bdfe9a32a43800f38dc0fb126f91f8acbedbe816cde9e2517","st":[22,960,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/path"]},
"group#1ec789ea4c0d20db73c63976e72ab8681671c26570214f09af3aff43aa914beb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ec789ea4c0d20db73c63976e72ab8681671c26570214f09af3aff43aa914beb","st":[70,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/required"]},
"group#b93e5dd0626307d0a4cd63a962bd35abe98f5bd2a9ca3d3208c1c166cd742fcb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b93e5dd0626307d0a4cd63a962bd35abe98f5bd2a9ca3d3208c1c166cd742fcb","st":[70,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/source"]},
"group#afb42e3964ad72ee942cbe0541ded5d7c39b92b4a79d4ea2a8544062b76e8e98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"afb42e3964ad72ee942cbe0541ded5d7c39b92b4a79d4ea2a8544062b76e8e98","st":[19,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/type"]},
"group#37c7d5a0c5a4918b23ef05733df7b152b1f665cd7194b3768a5bfbb258e2909a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[20,990],"pii":[80,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"37c7d5a0c5a4918b23ef05733df7b152b1f665cd7194b3768a5bfbb258e2909a","st":[72,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/uid"]},
"group#f144a655e9eaa2a399379e930ef69c180f77754d00cb7bf4708ffdde0c606127":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f144a655e9eaa2a399379e930ef69c180f77754d00cb7bf4708ffdde0c606127","st":[65,580,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4"]},
"group#97ebd9e6be472a1ebee71a3beee8973fafc834a9cb0ce78e289ea46b7192f956":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"97ebd9e6be472a1ebee71a3beee8973fafc834a9cb0ce78e289ea46b7192f956","st":[57,690,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/busnum"]},
"group#1f7d43b9e4cfd04be6999349134a80f1701064d97d6670873dd59c105ea06739":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1f7d43b9e4cfd04be6999349134a80f1701064d97d6670873dd59c105ea06739","st":[57,780,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/devnum"]},
"group#bdb36167fb5e88d7517a207bc7a25777df47b9b318c5475c046c6f90f7e0a542":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bdb36167fb5e88d7517a207bc7a25777df47b9b318c5475c046c6f90f7e0a542","st":[24,460,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/gid"]},
"group#fa0a7fbb767ca8ec8cc911513f13e3572f55f550283fc8fde3f9da548d693341":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa0a7fbb767ca8ec8cc911513f13e3572f55f550283fc8fde3f9da548d693341","st":[70,720,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/mode"]},
"group#bd62bb87a48f50722f140d022856945cad7eb63d102f195d3e774efe8255b548":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd62bb87a48f50722f140d022856945cad7eb63d102f195d3e774efe8255b548","st":[57,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/productid"]},
"group#e95f17b7b84dc1de033707dab333b1617c63b46e5d634fce23bab2f990e6a7b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e95f17b7b84dc1de033707dab333b1617c63b46e5d634fce23bab2f990e6a7b0","st":[70,560,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/required"]},
"group#c5db48cffa1041f33fa9fa0e9d62fe0ba769729d67f2a495b7bcc1faab99f24c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c5db48cffa1041f33fa9fa0e9d62fe0ba769729d67f2a495b7bcc1faab99f24c","st":[57,760,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/serial"]},
"group#353b62b17da643c93213db62ebae3a5eb7fc343f003a828a9401bf6c4d7c7840":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"353b62b17da643c93213db62ebae3a5eb7fc343f003a828a9401bf6c4d7c7840","st":[19,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/type"]},
"group#828c6f97ca5bef04498ffa3bb9697544806d86d772f7a810eabcb47f67d0683f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"828c6f97ca5bef04498ffa3bb9697544806d86d772f7a810eabcb47f67d0683f","st":[57,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/uid"]},
"group#e7f74a6b3b14ea8ab9bb6a74c37d6e678ed16e1ad0131dadc049b22a21b1ccbc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e7f74a6b3b14ea8ab9bb6a74c37d6e678ed16e1ad0131dadc049b22a21b1ccbc","st":[57,540,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/vendorid"]},
"group#8b4cc58bd981f1c387ad443e23056d8e2e05ae33dd3815beebd168d6b2b4125b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8b4cc58bd981f1c387ad443e23056d8e2e05ae33dd3815beebd168d6b2b4125b","st":[65,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5"]},
"group#7c92994657a9b6f7697aa52354c64e993499d50f82116cf6d36fdff5bcb832c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c92994657a9b6f7697aa52354c64e993499d50f82116cf6d36fdff5bcb832c5","st":[24,410,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/gid"]},
"group#4286348639b14388349de84f7447338cdfde8ba69bc7ef48f250157e0c706996":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4286348639b14388349de84f7447338cdfde8ba69bc7ef48f250157e0c706996","st":[57,800,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/id"]},
"group#14b4273c2876994968c7557df72f7c5f3df67e87811ad1b507bfcc7e680db9e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"14b4273c2876994968c7557df72f7c5f3df67e87811ad1b507bfcc7e680db9e7","st":[57,760,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mdev"]},
"group#5aa1f056f253389bd42832a60374ab19641ff29817f1e828ea44b7d36a951d49":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5aa1f056f253389bd42832a60374ab19641ff29817f1e828ea44b7d36a951d49","st":[29,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.ci"]},
"group#45e530b0fcfaef783b04c661cb0a8ee3be7c670639958d705b046cd58cb5af3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45e530b0fcfaef783b04c661cb0a8ee3be7c670639958d705b046cd58cb5af3f","st":[29,320,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.gi"]},
"group#4acffaddda62a96bb764fbb72de44e4db358ac669a5e503970cfdce0280a804c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4acffaddda62a96bb764fbb72de44e4db358ac669a5e503970cfdce0280a804c","st":[74,660,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.uuid"]},
"group#eca54281077d8dcd973573fd1831e1c1961c8b889d65fd6130d521e3e9525b03":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eca54281077d8dcd973573fd1831e1c1961c8b889d65fd6130d521e3e9525b03","st":[70,490,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mode"]},
"group#5af8cbe22efc9c169c0b59d85fb18e2e1b697822201d8e238ab77f21e47db061":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5af8cbe22efc9c169c0b59d85fb18e2e1b697822201d8e238ab77f21e47db061","st":[57,720,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/pci"]},
"group#8adbcd8ef20c86c4c5ae2d8b7d46b376999732d8c88e815ef08c46c4c029e944":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8adbcd8ef20c86c4c5ae2d8b7d46b376999732d8c88e815ef08c46c4c029e944","st":[57,490,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/productid"]},
"group#ab903cc5e5f8fa907eaab7ca48379daecbbbb898490b04120242fdc54c6413ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab903cc5e5f8fa907eaab7ca48379daecbbbb898490b04120242fdc54c6413ae","st":[19,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/type"]},
"group#57003c3d6fe723a7fad864205cf275d9c8a3938b96414f49c9fecf95901dd245":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"57003c3d6fe723a7fad864205cf275d9c8a3938b96414f49c9fecf95901dd245","st":[72,520,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/uid"]},
"group#e2ade42ce608f56ece1ae5d960e2de4c91e0b8b9f8bcf817ea3b7eb799d7beb8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2ade42ce608f56ece1ae5d960e2de4c91e0b8b9f8bcf817ea3b7eb799d7beb8","st":[24,520,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/vendorid"]},
"group#a416adac824b656223a8e39a50ae2e2f0885c006589346052252f31f471ede68":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a416adac824b656223a8e39a50ae2e2f0885c006589346052252f31f471ede68","st":[65,850,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6"]},
"group#d80fbeb84ae22540b685fd654c24f7354356d88bdcd60055f1ef9ae2d43fd3d5":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_631","chunk_sha256":"2db60a89088f9ea75387bb5adf2bbad1135d5f40f1f6d045f2bd5c554a449591","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d80fbeb84ae22540b685fd654c24f7354356d88bdcd60055f1ef9ae2d43fd3d5","st":[34,970,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/hwaddr"]},
"group#202ee824cb00440516b1bd575ffea786b5c83a666c7db4c48781dbbef7d10f83":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"202ee824cb00440516b1bd575ffea786b5c83a666c7db4c48781dbbef7d10f83","st":[62,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/mtu"]},
"group#71672ffe36e390bfd3f06e6faabdd7c614d9cd4aed6157c958ec84e41da029dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71672ffe36e390bfd3f06e6faabdd7c614d9cd4aed6157c958ec84e41da029dc","st":[66,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/name"]},
"group#85a465c1649f08939bccd503520429ee21a8083446d1c4e6b84bcebef441a558":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85a465c1649f08939bccd503520429ee21a8083446d1c4e6b84bcebef441a558","st":[57,780,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/parent"]},
"group#219c44a1fb17567e5a892e3fc114f984fab0de73f286a936fde66477efca7f29":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"219c44a1fb17567e5a892e3fc114f984fab0de73f286a936fde66477efca7f29","st":[19,1000,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/type"]},
"group#9444a14e8bd666ba15ec4174c0a0bc3c23a025eaaa5f7b417d2eda60424e131a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9444a14e8bd666ba15ec4174c0a0bc3c23a025eaaa5f7b417d2eda60424e131a","st":[65,920,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7"]},
"group#36b6a6f433af5051eef8cc78c370dc216b10e26d8df9eb92d79e02796db411c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36b6a6f433af5051eef8cc78c370dc216b10e26d8df9eb92d79e02796db411c4","st":[24,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/gid"]},
"group#54613c02c4dd422030d97b7788b993606ee4d024c60ddc79b77f0e9403768012":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"54613c02c4dd422030d97b7788b993606ee4d024c60ddc79b77f0e9403768012","st":[70,310,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/mode"]},
"group#4bbf59a00b00dbdf074dd2c972da7322d3c9abdddf32de917165afab715193e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4bbf59a00b00dbdf074dd2c972da7322d3c9abdddf32de917165afab715193e0","st":[1,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/nat"]},
"group#d435c2c6d7af3736cde4b6a73b3974271c1176000e0d3c05d049faafa666a71a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d435c2c6d7af3736cde4b6a73b3974271c1176000e0d3c05d049faafa666a71a","st":[1,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/proxy_protocol"]},
"group#43ed9e3c1c466c049172147bd45a33189504959a28879e3791689c63502083ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43ed9e3c1c466c049172147bd45a33189504959a28879e3791689c63502083ae","st":[24,450,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/security.gid"]},
"group#c4893b4396405518c613dd7274095ca9dbe86dfc0382a90489743885c4a8c755":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[260,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4893b4396405518c613dd7274095ca9dbe86dfc0382a90489743885c4a8c755","st":[72,930,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/security.uid"]},
"group#38dfbe5594a9a3ebf1454bba770834072beed7e7e959de13efbbb86f8f9d4f6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38dfbe5594a9a3ebf1454bba770834072beed7e7e959de13efbbb86f8f9d4f6a","st":[19,1000,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/type"]},
"group#ea082a528fc661322d271ea151ea07e8d8a908ae3f131a27e36ac7fc104ab70e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ea082a528fc661322d271ea151ea07e8d8a908ae3f131a27e36ac7fc104ab70e","st":[72,710,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/uid"]},
"group#a612e321ccb16284743261f1c7fc3c16d96ec747067b2180c24e76ab18ae7cc1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a612e321ccb16284743261f1c7fc3c16d96ec747067b2180c24e76ab18ae7cc1","st":[65,820,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8"]},
"group#3a74f0ad108fa394338054b85b7cb5aef0d2116dc37a64456b388d1582f075c1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a74f0ad108fa394338054b85b7cb5aef0d2116dc37a64456b388d1582f075c1","st":[24,430,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/gid"]},
"group#bf8472f24ff8f62cbaadaf3e201a78bec27bf0777c667ac40c704b7a1d149122":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bf8472f24ff8f62cbaadaf3e201a78bec27bf0777c667ac40c704b7a1d149122","st":[70,390,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/mode"]},
"group#f7f24a66bf3e25bbc1e51d2dee0cbd5560052f37162bf7cfed9e1ae3f8d89e53":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7f24a66bf3e25bbc1e51d2dee0cbd5560052f37162bf7cfed9e1ae3f8d89e53","st":[57,500,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/pci"]},
"group#129eb322e0235a34703eb892f557f7b8c343ec7196a34e0a22856e89b6a5254e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"129eb322e0235a34703eb892f557f7b8c343ec7196a34e0a22856e89b6a5254e","st":[24,530,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/productid"]},
"group#b7661de11a23032ae5ee86f24b636b7c088014228f4f3e33204b561e67b74972":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7661de11a23032ae5ee86f24b636b7c088014228f4f3e33204b561e67b74972","st":[1,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/required"]},
"group#3c108b9062224e05783a5abadd462cb102b62c054162ab23ac69c3ca4a6c1a46":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c108b9062224e05783a5abadd462cb102b62c054162ab23ac69c3ca4a6c1a46","st":[19,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/type"]},
"group#b90bdb6e5c133b272878ce23b85bf94e6d884457a3afce8d8390516f8dd7dfac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,1000],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b90bdb6e5c133b272878ce23b85bf94e6d884457a3afce8d8390516f8dd7dfac","st":[24,470,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/uid"]},
"group#39dc89779d3093689b681048005b059f4eacd53d57862e37e5e0b61c99c9d57d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"39dc89779d3093689b681048005b059f4eacd53d57862e37e5e0b61c99c9d57d","st":[24,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/vendorid"]},
"group#1a6b9a0228404296aa52976e4dde4a5737e4717cda4881b912318a0fd57effd7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1a6b9a0228404296aa52976e4dde4a5737e4717cda4881b912318a0fd57effd7","st":[65,660,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9"]},
"group#d820700bf8a8c2820bd17f6fff9585c6003e83e621012ad3a2021e9e7a091a40":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d820700bf8a8c2820bd17f6fff9585c6003e83e621012ad3a2021e9e7a091a40","st":[19,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/type"]},
"group#89971e8bfad5aabfe68c9fedeb0d69fc93d63221ab487c17ac5cf63d949e3b04":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"89971e8bfad5aabfe68c9fedeb0d69fc93d63221ab487c17ac5cf63d949e3b04","st":[57,490,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/name"]},
"group#1fb592ce31beb6a95e25fa98f4c6ebedd8d83d4a8ed13f28af58cfbba861ab56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fb592ce31beb6a95e25fa98f4c6ebedd8d83d4a8ed13f28af58cfbba861ab56","st":[3,300,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/profiles/field_type/array"]},
"group#3bc3524d7dc8b44fb527c0d6adeb2090a7c293cd2304b3c19daa0c1ff2cdfbeb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[50,970],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3bc3524d7dc8b44fb527c0d6adeb2090a7c293cd2304b3c19daa0c1ff2cdfbeb","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args"]},
"group#e6842216b48dd62fdb83f478bfa08178b30c1a718ced0f424067020285dd77a0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[50,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6842216b48dd62fdb83f478bfa08178b30c1a718ced0f424067020285dd77a0","st":[65,880,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device","method_input:create_instance#/methods/create_instance/args/$defs/Device","method_input:update_device#/methods/update_device/args/$defs/Device"]},
"group#3192adb77494f0211a7e004cae48a786473f1fd5a4826d74df24156382151891":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11089","chunk_sha256":"16e33e344daf97305af285e1ba787d8d15c90c95013a4b6d82e55e7e7a4a292f","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":680,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3192adb77494f0211a7e004cae48a786473f1fd5a4826d74df24156382151891","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/0","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/0","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/0"]},
"group#0b0a7ab83ddfecd475f61c76a2a2c19a2ec24735f4034fb2fcfa55e564ad422a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b0a7ab83ddfecd475f61c76a2a2c19a2ec24735f4034fb2fcfa55e564ad422a","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/0/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/0/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/0/properties/type"]},
"group#6f61301f1915f7414763c24a5564d13166d13666c469716f063c86c2bf4a551a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f61301f1915f7414763c24a5564d13166d13666c469716f063c86c2bf4a551a","st":[59,1000,2],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/1","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/1","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/1"]},
"group#b8bb0f1cc7ae59e4fbbcea2968bb27e063b1efb2f381c08315acca99ef0160a0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8bb0f1cc7ae59e4fbbcea2968bb27e063b1efb2f381c08315acca99ef0160a0","st":[19,1000,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/1/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/1/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/1/properties/type"]},
"group#60403b854131edf08ad3f5f7eea7e2ba5dec9adac430b1181fe67861f6fc5cd8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60403b854131edf08ad3f5f7eea7e2ba5dec9adac430b1181fe67861f6fc5cd8","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/10","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/10","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/10"]},
"group#029e42d318152805099ba1d653493083862d733364b339daa8d2c77e73311ae9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"029e42d318152805099ba1d653493083862d733364b339daa8d2c77e73311ae9","st":[19,990,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/10/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/10/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/10/properties/type"]},
"group#b652ce9d57cbf68401717f0e155e8800f15a91bc094e211c5ae4bd07b1c6f3bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b652ce9d57cbf68401717f0e155e8800f15a91bc094e211c5ae4bd07b1c6f3bc","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/11","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/11","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/11"]},
"group#809e32b86a158a9f00ef5644b531e7e8b7275cd8ad64ebd1a68d4d0201b14384":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"809e32b86a158a9f00ef5644b531e7e8b7275cd8ad64ebd1a68d4d0201b14384","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/11/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/11/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/11/properties/type"]},
"group#639e49b644546886583d1202920f581ba9a09e43580e5aa98f5c08e97b60e89f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"639e49b644546886583d1202920f581ba9a09e43580e5aa98f5c08e97b60e89f","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/2","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/2","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/2"]},
"group#39e6e83d10b41f3f1daa3091f64de44ad8389e0766d8693682071c805b282d36":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39e6e83d10b41f3f1daa3091f64de44ad8389e0766d8693682071c805b282d36","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/2/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/2/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/2/properties/type"]},
"group#423a498536e05204562a5c927643e652372985334b931b89442013b2f7bfce5c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"423a498536e05204562a5c927643e652372985334b931b89442013b2f7bfce5c","st":[59,1000,2],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/3","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/3","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/3"]},
"group#c04b811179520edeadee4ac7fc6aea6ad095d11a9a48aedf1f20c43e4f4d0fa8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c04b811179520edeadee4ac7fc6aea6ad095d11a9a48aedf1f20c43e4f4d0fa8","st":[19,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/3/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/3/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/3/properties/type"]},
"group#31863b3c115de1cb39b6b15a9783bb9f18d894ded3de7956c468dd89563789e4":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1421","chunk_sha256":"05f847afe51467dc367eb480776da7b094dd284ec79738137e52df25bf08203a","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"31863b3c115de1cb39b6b15a9783bb9f18d894ded3de7956c468dd89563789e4","st":[59,1000,2],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/4","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/4","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/4"]},
"group#f41b721563189d182ee3a33d3220e8231f020ff8a2ad0651a93bb3bcc1d75141":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f41b721563189d182ee3a33d3220e8231f020ff8a2ad0651a93bb3bcc1d75141","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/4/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/4/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/4/properties/type"]},
"group#811c5057e526086f097b45ec2c9c34112d4e283b2e5f409982ce54f4a2b3ff99":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"811c5057e526086f097b45ec2c9c34112d4e283b2e5f409982ce54f4a2b3ff99","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/5","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/5","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/5"]},
"group#b8e3f618643eb3f495ee96547026620d06f5f05aa68f46dda9094212fdfa4b5b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8e3f618643eb3f495ee96547026620d06f5f05aa68f46dda9094212fdfa4b5b","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/5/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/5/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/5/properties/type"]},
"group#f7ed96452301ebf171b41f41d8f91145a07f00fb77d6afe6a0a7c266e3b73f9d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7ed96452301ebf171b41f41d8f91145a07f00fb77d6afe6a0a7c266e3b73f9d","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/6","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/6","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/6"]},
"group#f644c3cc920a7c6e529d48d48645f1056cf949db17f5641fbcc38b88ce7d9ef7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f644c3cc920a7c6e529d48d48645f1056cf949db17f5641fbcc38b88ce7d9ef7","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/6/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/6/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/6/properties/type"]},
"group#bc1d5836c4bc088940570630f51815c02a6344922277cc2767473edec17f5d45":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1419","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"bc1d5836c4bc088940570630f51815c02a6344922277cc2767473edec17f5d45","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/7","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/7","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/7"]},
"group#0d7c7df0d8c2baf6534e7e67ddd9ce0645353bd5d1ec1bbaead6d439e198ff05":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d7c7df0d8c2baf6534e7e67ddd9ce0645353bd5d1ec1bbaead6d439e198ff05","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/7/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/7/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/7/properties/type"]},
"group#057fb74255229dc4e39841434d561a2a5754f2f64f66a2d473c777a0558d3f01":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"057fb74255229dc4e39841434d561a2a5754f2f64f66a2d473c777a0558d3f01","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/8","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/8","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/8"]},
"group#60ac5b874fbbe0597dbc24997dfbdda1116c58203f7a86a36d0fc991bdd4f0ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60ac5b874fbbe0597dbc24997dfbdda1116c58203f7a86a36d0fc991bdd4f0ec","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/8/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/8/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/8/properties/type"]},
"group#8ad9d4e19b2d7cc7e80484f8975e30e94d3437357f8e8f4860bf6108282daeb7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ad9d4e19b2d7cc7e80484f8975e30e94d3437357f8e8f4860bf6108282daeb7","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/9","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/9","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/9"]},
"group#90a410e6446ed8d467002db97ab29b5033453f525f41124ebe6bacc01a8e5caa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90a410e6446ed8d467002db97ab29b5033453f525f41124ebe6bacc01a8e5caa","st":[19,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/9/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/9/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/9/properties/type"]},
"group#beac4e248bbc7ce6061e63dad80245f7e96d87bc569ebf379b4925c0bdae4ee9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"beac4e248bbc7ce6061e63dad80245f7e96d87bc569ebf379b4925c0bdae4ee9","st":[65,980,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice","method_input:update_device#/methods/update_device/args/$defs/DiskDevice"]},
"group#505209968d439226840b40198dc0ee129c405c3081814f13ebc6e04d3b084be8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"505209968d439226840b40198dc0ee129c405c3081814f13ebc6e04d3b084be8","st":[65,970,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice","method_input:update_device#/methods/update_device/args/$defs/GpuDevice"]},
"group#024108a3d65b55ba546851532714d15c3b6de83646677adf4921f857af195cc3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"024108a3d65b55ba546851532714d15c3b6de83646677adf4921f857af195cc3","st":[65,970,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice"]},
"group#84809a53db23af599077fbea808064cbd30f84910a1061473775490f6e8202ee":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84809a53db23af599077fbea808064cbd30f84910a1061473775490f6e8202ee","st":[65,970,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice","method_input:update_device#/methods/update_device/args/$defs/NicDevice"]},
"group#4d18c90fd23d0047d0b23ccfc47ffbec3608e96bcb21d1c9edc125cc5ef54d61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4d18c90fd23d0047d0b23ccfc47ffbec3608e96bcb21d1c9edc125cc5ef54d61","st":[65,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice","method_input:update_device#/methods/update_device/args/$defs/PciDevice"]},
"group#2cd8bb6d3af1b24e7241f84c2c1ce9be5f28688b115f2ecb220f2a55cc8dd175":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2cd8bb6d3af1b24e7241f84c2c1ce9be5f28688b115f2ecb220f2a55cc8dd175","st":[65,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice"]},
"group#f61eb90cfa1a5d241eb885cc84d01fb4d98d99d057f8272cfae8e03a2abbd9de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f61eb90cfa1a5d241eb885cc84d01fb4d98d99d057f8272cfae8e03a2abbd9de","st":[65,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice","method_input:update_device#/methods/update_device/args/$defs/TpmDevice"]},
"group#cf48255f9e145463a1773cebe0281b4300b7d92a9431487319e547cb77a32f6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf48255f9e145463a1773cebe0281b4300b7d92a9431487319e547cb77a32f6a","st":[65,980,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice","method_input:update_device#/methods/update_device/args/$defs/UnixDevice"]},
"group#9d00b96aeef8a0a38c3296a9ac7cd99e6f022e926ab5e89c4558ec7e39427c73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d00b96aeef8a0a38c3296a9ac7cd99e6f022e926ab5e89c4558ec7e39427c73","st":[65,970,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice"]},
"group#725b50993f3c48c4ca4bcfc67913650c01136fd442a882fc52f9baa62b3faf7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"725b50993f3c48c4ca4bcfc67913650c01136fd442a882fc52f9baa62b3faf7e","st":[65,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice","method_input:update_device#/methods/update_device/args/$defs/UsbDevice"]},
"group#502949eba30dffb53fb900e74f8d2b2bd79e715b439491da4fe54900a1712fb0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"502949eba30dffb53fb900e74f8d2b2bd79e715b439491da4fe54900a1712fb0","st":[59,620,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/device"]},
"group#03f276544def5f012a05ca61e5f924467fe05f95dd4526618cbca4ca9208500a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03f276544def5f012a05ca61e5f924467fe05f95dd4526618cbca4ca9208500a","st":[57,770,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/device_name"]},
"group#2fabb93eeda1c9938d89595f1245c5e82ce9ef0408d53d194d064c79ef957b0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fabb93eeda1c9938d89595f1245c5e82ce9ef0408d53d194d064c79ef957b0c","st":[57,750,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/instance_name"]},
"group#f7357405b1802cc69674ac98bf0e5e2a51e24a49e68325daa1fc66442642c2a0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f7357405b1802cc69674ac98bf0e5e2a51e24a49e68325daa1fc66442642c2a0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns"]},
"group#dfff1d0cd4225ede76b2c5a2571f9ffa23c6c8bf0e133e8ab52d1d5aa4f4fc21":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"dfff1d0cd4225ede76b2c5a2571f9ffa23c6c8bf0e133e8ab52d1d5aa4f4fc21","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_device#/methods/add_device/returns/properties/changed"]},
"group#5c553baa340e1de43f516331adffdbf9ab34178d2dd748ebc71d8ed230843d77":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c553baa340e1de43f516331adffdbf9ab34178d2dd748ebc71d8ed230843d77","st":[57,740,3],"unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/device_name"]},
"group#380907516091aa08af1a8f644060c857dc17d7b158bc999a92cf6d98e84f1f72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"380907516091aa08af1a8f644060c857dc17d7b158bc999a92cf6d98e84f1f72","st":[57,680,3],"unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/instance_name"]},
"group#5ec9789ffd1f24e51b74ed7b5d1d3fa186c231569d34c05bee02952bc127fd09":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"arbitrary_content","ip":[30,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ec9789ffd1f24e51b74ed7b5d1d3fa186c231569d34c05bee02952bc127fd09","st":[6,930,3],"unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/response"]},
"group#ecbf56e870588ef6f310b088f439783f333bdce457dcef61f310b18de792db68":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ecbf56e870588ef6f310b088f439783f333bdce457dcef61f310b18de792db68","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args"]},
"group#4e34af7319a0bd8337fb25f795c302d976a8f780c01eeb577735017fb93dc4f2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e34af7319a0bd8337fb25f795c302d976a8f780c01eeb577735017fb93dc4f2","st":[65,1000,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice"]},
"group#51b7119a981f0e3a61fbb0a22e10bc829ddcc83a03aeb982879271c43356ea3e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51b7119a981f0e3a61fbb0a22e10bc829ddcc83a03aeb982879271c43356ea3e","st":[58,1000,2],"unstructured":"no","targets":["method_input:create_instance#/methods/create_instance/args/additionalProperties"]},
"group#faa672e4aedbf9ec1fdf50e2a74c3b9a7b7f149a2abd89c44a1f496c6cc74444":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c65e0a452fd7407e03ac48fc_structured-v3_75","chunk_sha256":"02ac7782d3b2849f66198dbb512120af2858b89094289bc7d7fd8b5b6cf457ea","source_sha256":"1741492ee076bc7eee19f5091908673014e049839449e1429de0fb279a2279b3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/catalog.cleaned.json","version_id":"ver_c65e0a452fd7407e03ac48fc"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":820,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"faa672e4aedbf9ec1fdf50e2a74c3b9a7b7f149a2abd89c44a1f496c6cc74444","st":[66,690,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/config/additionalProperties"]},
"group#99588c25869d7401e43364b9b41d80b162ad4f272d9eaa1660b0e157f760af95":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1823","chunk_sha256":"e3c33a0b431d678bf62ebcb020e48e9b3eea85862f3b9c6459e74d3b33251682","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"99588c25869d7401e43364b9b41d80b162ad4f272d9eaa1660b0e157f760af95","st":[59,1000,2],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/devices/items"]},
"group#31953301d96ac6ec45f66e67d60d4ae58405a94550f13b807b10b97df0617efc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31953301d96ac6ec45f66e67d60d4ae58405a94550f13b807b10b97df0617efc","st":[66,460,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/profiles/items"]},
"group#530faba71f14e15cbfe852a1c722b0a283e44ea6ef730f34e7f498070ae5a710":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"530faba71f14e15cbfe852a1c722b0a283e44ea6ef730f34e7f498070ae5a710","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create_instance#/methods/create_instance/returns"]},
"group#5c812b21956a856f924348defdc0cd442a4ccebc4295898584bc221c91956fc7":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2512","chunk_sha256":"c68874696e980ae11fa340966f1ccc5f68cb74df5ace19eb27c6e26bd0665a12","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":530,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5c812b21956a856f924348defdc0cd442a4ccebc4295898584bc221c91956fc7","st":[3,1000,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/changes"]},
"group#94dba1aebc392d40cb5e9d1f24e250158c41745979c1ed7fe610e47905bc2aec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[30,970],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94dba1aebc392d40cb5e9d1f24e250158c41745979c1ed7fe610e47905bc2aec","st":[66,810,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/changes/items"]},
"group#67ec840b6be742d823e838c0f4332f8041a4a68bd14c8f686d65e7659e8e9268":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"67ec840b6be742d823e838c0f4332f8041a4a68bd14c8f686d65e7659e8e9268","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_instance#/methods/create_instance/returns/properties/created"]},
"group#694b2303f15893ad6545dde0e72680535a9f41aacaaa34066d017c0f5eaab9ea":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"694b2303f15893ad6545dde0e72680535a9f41aacaaa34066d017c0f5eaab9ea","st":[57,850,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/name"]},
"group#dbd925cd7bf6342cd6263d8a98deacb906c6f3e647bb8d226abd4d1eea532918":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":760,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"dbd925cd7bf6342cd6263d8a98deacb906c6f3e647bb8d226abd4d1eea532918","st":[74,710,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/native_uuid"]},
"group#1c7b2e7f3e586e164dd864a30509ef33df134116dc58f88986f0e53b01cdafcb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1c7b2e7f3e586e164dd864a30509ef33df134116dc58f88986f0e53b01cdafcb","st":[24,670,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/operation_id"]},
"group#8fd17b5e1f6b792e4cc76651ba1d812a8ee60f88fa41a2c33cfeb435a5cb5b26":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8fd17b5e1f6b792e4cc76651ba1d812a8ee60f88fa41a2c33cfeb435a5cb5b26","st":[64,970,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/phase"]},
"group#7ea611c200b15b2a1028a7c7d44c6bdd842b241adde0d61b9894046c231dd69b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ea611c200b15b2a1028a7c7d44c6bdd842b241adde0d61b9894046c231dd69b","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_instance#/methods/create_instance/returns/properties/replayed"]},
"group#eeadd80aa8f9e1a42e35aea9ab818111f5fd0e38aa20181c7230db97f278b64b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eeadd80aa8f9e1a42e35aea9ab818111f5fd0e38aa20181c7230db97f278b64b","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_instance#/methods/delete_instance/args"]},
"group#c291b5eb52f00f4faaa831d034569851e8c9c28b3856850621795059e395b7c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c291b5eb52f00f4faaa831d034569851e8c9c28b3856850621795059e395b7c8","st":[57,840,3],"unstructured":"yes","targets":["method_input:delete_instance#/methods/delete_instance/args/properties/name"]},
"group#b478b3fbd5db491502e15886530f3797310fda50454bb56a2d6fe4eb5119c5ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b478b3fbd5db491502e15886530f3797310fda50454bb56a2d6fe4eb5119c5ae","st":[65,1000,2],"unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns"]},
"group#2ff44162964ac23f2d1c092bdec4b0f3ef2babaa2a57e15e17dbcad9d14b55c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2ff44162964ac23f2d1c092bdec4b0f3ef2babaa2a57e15e17dbcad9d14b55c2","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/deleted"]},
"group#6cbe227a999b8c71cc27a879d9062cf1ece04057151f6fe27f4328516ce876ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cbe227a999b8c71cc27a879d9062cf1ece04057151f6fe27f4328516ce876ee","st":[57,770,3],"unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/name"]},
"group#4eebf526616c29c2032fc43826708b246795e5a51d708af674c8e6af4a0972b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[30,970],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4eebf526616c29c2032fc43826708b246795e5a51d708af674c8e6af4a0972b5","st":[70,600,3],"unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/response"]},
"group#3fbb1029873a48959fd9e4cc1c3e653ec4ffe29704377fa0af7bafd22a898277":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[40,960],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3fbb1029873a48959fd9e4cc1c3e653ec4ffe29704377fa0af7bafd22a898277","st":[65,1000,2],"unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args"]},
"group#4c9dbc6d567e8413d256f8143c9734438d4b60b83d88cd5282c498b3a87ccf88":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[60,940],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4c9dbc6d567e8413d256f8143c9734438d4b60b83d88cd5282c498b3a87ccf88","st":[4,940,3],"unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/command"]},
"group#358dfffcd78adaa71ec3d1074949576b975ae04f94f9f03baac6ad8089e94b5c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[50,950],"pii":[370,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"358dfffcd78adaa71ec3d1074949576b975ae04f94f9f03baac6ad8089e94b5c","st":[4,960,3],"unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/command/items"]},
"group#f6610ee0e65a8b0458c04fd8b7c7415b95e770dcf0563840f0b265f8c7889c0b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6610ee0e65a8b0458c04fd8b7c7415b95e770dcf0563840f0b265f8c7889c0b","st":[57,850,3],"unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/name"]},
"group#003c6cec1b4f279ceb2edf50e8fb5ead9e43ea3a10c491634ee5e66f9fb72e4d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[50,960],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"003c6cec1b4f279ceb2edf50e8fb5ead9e43ea3a10c491634ee5e66f9fb72e4d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns"]},
"group#268f5cad7b14ebfecd97c456061e80540ea80462c6c3720080034c2d569f4022":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"268f5cad7b14ebfecd97c456061e80540ea80462c6c3720080034c2d569f4022","st":[1,1000,3],"unstructured":"no","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/completed"]},
"group#725539610d8f118e2a08a5b3b73b13604dede03f6def5a66e4fdb717b4e8ec90":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"725539610d8f118e2a08a5b3b73b13604dede03f6def5a66e4fdb717b4e8ec90","st":[30,950,3],"unstructured":"no","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/exit_code"]},
"group#cfbd049f0868ca863031184840232312feb578bd91fc7542823ff4d31fc88ac5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[20,980],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfbd049f0868ca863031184840232312feb578bd91fc7542823ff4d31fc88ac5","st":[57,740,3],"unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/name"]},
"group#0fc51ce1303579ebad822788e56a8b2291f6e7de00240ef831780ab8d73d8ce4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[100,900],"pii":[410,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0fc51ce1303579ebad822788e56a8b2291f6e7de00240ef831780ab8d73d8ce4","st":[70,560,3],"unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/response"]},
"group#8c642dd9f1ac97b8c4c68f9e6c69694e9f972d11fbb8f8e2e6d8f2bbc300af47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[80,920],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"8c642dd9f1ac97b8c4c68f9e6c69694e9f972d11fbb8f8e2e6d8f2bbc300af47","st":[20,520,3],"unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/stderr"]},
"group#d62a8c419ce112b5bd9553e4924cc8c53e6e88e497f87f28579899613657e647":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[120,880],"pii":[430,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d62a8c419ce112b5bd9553e4924cc8c53e6e88e497f87f28579899613657e647","st":[66,570,3],"unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/stdout"]},
"group#9db770e61482132c3007b4ceb9c28d77e3aaa938de6fc9ef1c7cecc4bc07f729":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9db770e61482132c3007b4ceb9c28d77e3aaa938de6fc9ef1c7cecc4bc07f729","st":[65,1000,2],"unstructured":"yes","targets":["method_input:freeze_instance#/methods/freeze_instance/args"]},
"group#6f8d34c92a26dfec9c576856ecd90087228f726d19517ac8d879878aedd63134":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f8d34c92a26dfec9c576856ecd90087228f726d19517ac8d879878aedd63134","st":[57,870,3],"unstructured":"yes","targets":["method_input:freeze_instance#/methods/freeze_instance/args/properties/name"]},
"group#6d1bc7b21097ab403715161f81c45a9883f2f6a416a40a1d21934c6124757961":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,970],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6d1bc7b21097ab403715161f81c45a9883f2f6a416a40a1d21934c6124757961","st":[65,1000,2],"unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns"]},
"group#40ee0de531ee5aeda3b300fef6e6d4870e5b35710b2a2d165678094f3c36e35e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"40ee0de531ee5aeda3b300fef6e6d4870e5b35710b2a2d165678094f3c36e35e","st":[1,1000,3],"unstructured":"no","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/changed"]},
"group#8290a630d8d869edc5ba6b648db0c49426a014dec5f654eaf1b89cf56eba6089":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8290a630d8d869edc5ba6b648db0c49426a014dec5f654eaf1b89cf56eba6089","st":[57,840,3],"unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/name"]},
"group#b0fda4e12cfe2f2c84bb139b7c2e7bce94fb6cb00860c9b66f66dac8785a4389":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[40,960],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0fda4e12cfe2f2c84bb139b7c2e7bce94fb6cb00860c9b66f66dac8785a4389","st":[70,630,3],"unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/response"]},
"group#423b23f73a0df4f7f528e31a8e69ce875b72d49a9d6133dba22a0c0001f03d0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"423b23f73a0df4f7f528e31a8e69ce875b72d49a9d6133dba22a0c0001f03d0a","st":[64,990,3],"unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/state"]},
"group#65edef9f23cc22b427e53f6ba85dfdf3c2d1715c9a870255c033555fa526810c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[50,950],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65edef9f23cc22b427e53f6ba85dfdf3c2d1715c9a870255c033555fa526810c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args"]},
"group#39145d4924abccc29e09c3fc5fe521d0b84de5577a44f1feff027be500fc60cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[70,940],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"39145d4924abccc29e09c3fc5fe521d0b84de5577a44f1feff027be500fc60cc","st":[66,460,3],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/config/additionalProperties"]},
"group#82a7f77653bd1132e2a514fa20f4c3bebd9e4e240694fc2c4c6f4bddf9efed72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82a7f77653bd1132e2a514fa20f4c3bebd9e4e240694fc2c4c6f4bddf9efed72","st":[65,1000,2],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices/additionalProperties"]},
"group#4e4fa45544885e12c7989196526621404811ab9be4361140c3f4fc8b34884d95":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[40,960],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e4fa45544885e12c7989196526621404811ab9be4361140c3f4fc8b34884d95","st":[70,420,3],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices/additionalProperties/additionalProperties"]},
"group#355bfeef1e0842d1d57e530854c7d9e2af03ae1c4f4bb5be4980a83d2757c470":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"355bfeef1e0842d1d57e530854c7d9e2af03ae1c4f4bb5be4980a83d2757c470","st":[65,1000,2],"unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns"]},
"group#1d0f48baa21cb549128b4a8805c78e496bdd1e60e873fc96944c4a9718d7a733":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d0f48baa21cb549128b4a8805c78e496bdd1e60e873fc96944c4a9718d7a733","st":[3,1000,3],"unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/changes"]},
"group#e529db82f57d63ce5ca305f885e129fe65fc0631f392a553016ad1e7ab8f20ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[40,960],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e529db82f57d63ce5ca305f885e129fe65fc0631f392a553016ad1e7ab8f20ae","st":[66,800,3],"unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/changes/items"]},
"group#7c199471b416a2bed93204bb548521fee8eb6235d38b7d89aa618e51673ea326":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7c199471b416a2bed93204bb548521fee8eb6235d38b7d89aa618e51673ea326","st":[57,830,3],"unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/name"]},
"group#4b3897ea7638ddc347638d4ee48e8dcd20736aba015dedb574180c0e5e4a8961":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4b3897ea7638ddc347638d4ee48e8dcd20736aba015dedb574180c0e5e4a8961","st":[1,1000,3],"unstructured":"no","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/updated"]},
"group#7797e803dad213e8327d1a6c5328f2a105a08cd6a4f0f440179e30b6f2d1ee93":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7797e803dad213e8327d1a6c5328f2a105a08cd6a4f0f440179e30b6f2d1ee93","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args"]},
"group#d79d0c62b80224b49d1970db0474a727cb7c2cb7c7e805d7a684f5d9a2749edc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d79d0c62b80224b49d1970db0474a727cb7c2cb7c7e805d7a684f5d9a2749edc","st":[58,1000,2],"unstructured":"no","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args/additionalProperties"]},
"group#a8bb58cc74272f7b5beb707546ddd94c9ee831dadeec85b34f507151dd992f03":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8bb58cc74272f7b5beb707546ddd94c9ee831dadeec85b34f507151dd992f03","st":[24,590,3],"unstructured":"yes","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args/properties/operation_id"]},
"group#7d870781f367bb6f50e643f32b0a239f58200b8833e6555da83aa68a4805c50a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7d870781f367bb6f50e643f32b0a239f58200b8833e6555da83aa68a4805c50a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns"]},
"group#38e3a2f3301732aebb13e2ee9e3830ce6de8d9e9ca28e99b9719d475dec2e28e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"38e3a2f3301732aebb13e2ee9e3830ce6de8d9e9ca28e99b9719d475dec2e28e","st":[3,1000,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/changes"]},
"group#b3e28ac33bfd5f39dbfd00a94041e86e7f7b7d6717efcc312bd68ddfc64d75fa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3e28ac33bfd5f39dbfd00a94041e86e7f7b7d6717efcc312bd68ddfc64d75fa","st":[66,790,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/changes/items"]},
"group#1c3564ef40f9557ea6d2c2ddc0bc968ae3910bb66181a7bcdd6a2cf05cc8110b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1c3564ef40f9557ea6d2c2ddc0bc968ae3910bb66181a7bcdd6a2cf05cc8110b","st":[1,1000,3],"unstructured":"no","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/created"]},
"group#41be19af4ee8c88525f06520100ff3abf6dc09b867ea034f4b4d96fcb89be307":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[20,980],"pii":[140,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41be19af4ee8c88525f06520100ff3abf6dc09b867ea034f4b4d96fcb89be307","st":[57,770,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/name"]},
"group#3def99d1b6d7bb0f65b346263448ceeca5b5fb6cc0ac842730913c7dbf15bd0b":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"3def99d1b6d7bb0f65b346263448ceeca5b5fb6cc0ac842730913c7dbf15bd0b","st":[74,730,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/native_uuid"]},
"group#ea9ef2190973a0e22074348b4e51ebadeaf8c3d1baa67bbf3133f509edf5e0f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea9ef2190973a0e22074348b4e51ebadeaf8c3d1baa67bbf3133f509edf5e0f7","st":[24,530,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/operation_id"]},
"group#018cf235fcafa3794dd0378b4c0cab8889da72cd6d01fe1defbdd3b7302878ff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"018cf235fcafa3794dd0378b4c0cab8889da72cd6d01fe1defbdd3b7302878ff","st":[64,710,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/phase"]},
"group#3ee7f4224504fedd25b5d5c3f8c1fc8cb422a8e2bd6762f72f985f51899e82c4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3ee7f4224504fedd25b5d5c3f8c1fc8cb422a8e2bd6762f72f985f51899e82c4","st":[1,1000,3],"unstructured":"no","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/replayed"]},
"group#b6fa0fb24c16fa74c12fd95e5956b8dc001a4081be8cebafb9cb02224a6f168f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b6fa0fb24c16fa74c12fd95e5956b8dc001a4081be8cebafb9cb02224a6f168f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args"]},
"group#5a89dbd885b311769f75cf98ca83022987b0854d740ea7b63ba0bd47bce4d62f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a89dbd885b311769f75cf98ca83022987b0854d740ea7b63ba0bd47bce4d62f","st":[57,850,3],"unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args/properties/device_name"]},
"group#5aa81f52d6547060ddd8d0a838127f601a37dd9e9521f3aab90b2e739a09516c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5aa81f52d6547060ddd8d0a838127f601a37dd9e9521f3aab90b2e739a09516c","st":[57,950,3],"unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args/properties/instance_name"]},
"group#0d532030d3292f4e58c3f3b0a046f08530c4a38bfecf01ee1351b0fcdfa50d82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0d532030d3292f4e58c3f3b0a046f08530c4a38bfecf01ee1351b0fcdfa50d82","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns"]},
"group#c7b4255ca4b1b1061bbab479e7a4db8e1f12cf238da8e8ef9673f8bcd4f81526":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c7b4255ca4b1b1061bbab479e7a4db8e1f12cf238da8e8ef9673f8bcd4f81526","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_device#/methods/remove_device/returns/properties/changed"]},
"group#4f14c2f55c348d96fa4d8e95d689a49977bcc7a23975facb6cd5706e38002df3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f14c2f55c348d96fa4d8e95d689a49977bcc7a23975facb6cd5706e38002df3","st":[57,880,3],"unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/device_name"]},
"group#5fab3b4efd74395b4be7bee8b25fef555f578e075741a6f9df3625265e11f2fc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fab3b4efd74395b4be7bee8b25fef555f578e075741a6f9df3625265e11f2fc","st":[57,940,3],"unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/instance_name"]},
"group#96b0824cdd696bce01d769ff083debf8b4ebcc572cbefdf69afca5e845750489":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96b0824cdd696bce01d769ff083debf8b4ebcc572cbefdf69afca5e845750489","st":[6,490,3],"unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/response"]},
"group#14c2157c1d292a3ea6e864fc6a6c391205c9793e421fb53d9de0573bf51a8bb2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14c2157c1d292a3ea6e864fc6a6c391205c9793e421fb53d9de0573bf51a8bb2","st":[65,1000,2],"unstructured":"yes","targets":["method_input:restart_instance#/methods/restart_instance/args"]},
"group#2a78a00e4a28a002d327d24a4794d9567212e980982d80dce21fcd7edfca45e3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"2a78a00e4a28a002d327d24a4794d9567212e980982d80dce21fcd7edfca45e3","st":[1,1000,3],"unstructured":"no","targets":["method_input:restart_instance#/methods/restart_instance/args/properties/force"]},
"group#92703bca4242d032b14dcef4f063513b20d6b71ecb9e8de458dfbbae556a4a4f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92703bca4242d032b14dcef4f063513b20d6b71ecb9e8de458dfbbae556a4a4f","st":[57,940,3],"unstructured":"yes","targets":["method_input:restart_instance#/methods/restart_instance/args/properties/name"]},
"group#2befd3e5ab330f929624d9f839eb2f5dbdbc10e35ac7517c2423564e3ef4d159":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2befd3e5ab330f929624d9f839eb2f5dbdbc10e35ac7517c2423564e3ef4d159","st":[65,1000,2],"unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns"]},
"group#44a6a42357f99816af15f08b43957a2967243843336f5ceea521ad695782fbc4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"44a6a42357f99816af15f08b43957a2967243843336f5ceea521ad695782fbc4","st":[1,1000,3],"unstructured":"no","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/changed"]},
"group#14a58314739bcc7b2480b2a489ec3bea12267733774410f755c94b06bbf41957":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14a58314739bcc7b2480b2a489ec3bea12267733774410f755c94b06bbf41957","st":[57,950,3],"unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/name"]},
"group#919db9302e5e805161a433d446d38da2cd6e7385e9098a018e839986f5949b4b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[30,970],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"919db9302e5e805161a433d446d38da2cd6e7385e9098a018e839986f5949b4b","st":[6,490,3],"unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/response"]},
"group#8dcea4b16dff5e0944953be1c9680546f34f1d862bbd47024a9e2d27d06b47d9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8dcea4b16dff5e0944953be1c9680546f34f1d862bbd47024a9e2d27d06b47d9","st":[64,990,3],"unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/state"]},
"group#4475daf52baed7f354872b5ae204bd943cac8588c0ea2488a130acae27bb456c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4475daf52baed7f354872b5ae204bd943cac8588c0ea2488a130acae27bb456c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args"]},
"group#0dd31bcce8e0d3d51078a00715c4592deded77154a50a6d77afd11dacd7855e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0dd31bcce8e0d3d51078a00715c4592deded77154a50a6d77afd11dacd7855e1","st":[57,810,3],"unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args/properties/name"]},
"group#36aa2dcb1c0226e92c506079859f4a4546b2b6117e84993ddc90783141520549":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36aa2dcb1c0226e92c506079859f4a4546b2b6117e84993ddc90783141520549","st":[57,890,3],"unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args/properties/snapshot_name"]},
"group#f5c92669f675ecaddbabde9205c79c7a6e561c2f41566627634694c434b6a808":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f5c92669f675ecaddbabde9205c79c7a6e561c2f41566627634694c434b6a808","st":[65,1000,2],"unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns"]},
"group#caa64c40e6ee80903cda528878d76727832c3ae3650d2368978f1495355f7066":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"caa64c40e6ee80903cda528878d76727832c3ae3650d2368978f1495355f7066","st":[1,1000,3],"unstructured":"no","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/created"]},
"group#5fa86749200e7528004202e5ba1df8fee51075b621e8ed9a7d03f95530603381":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fa86749200e7528004202e5ba1df8fee51075b621e8ed9a7d03f95530603381","st":[57,740,3],"unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/name"]},
"group#3da77e7be4fdad11b7afb784e0abddbae2cc80699a1fdb96d8ff36c626c4a965":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3da77e7be4fdad11b7afb784e0abddbae2cc80699a1fdb96d8ff36c626c4a965","st":[70,620,3],"unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/response"]},
"group#aa4e8ac188af0bdd218e9e54e3437a957b36f08fd4e533b6e6b50319f0f16795":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa4e8ac188af0bdd218e9e54e3437a957b36f08fd4e533b6e6b50319f0f16795","st":[57,840,3],"unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/snapshot_name"]},
"group#d6855820ee65b61ca48b1785a40d30c981ae36be2c9f4472d6bb7c0d47248736":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d6855820ee65b61ca48b1785a40d30c981ae36be2c9f4472d6bb7c0d47248736","st":[65,1000,2],"unstructured":"yes","targets":["method_input:start_instance#/methods/start_instance/args"]},
"group#4a757e9c82e6c09db991f210c26caa5d2d07408b0ae1ec922b954e609a6f8b98":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a757e9c82e6c09db991f210c26caa5d2d07408b0ae1ec922b954e609a6f8b98","st":[57,910,3],"unstructured":"yes","targets":["method_input:start_instance#/methods/start_instance/args/properties/name"]},
"group#6fe87bff0330e81f1e55838c6753265f8f641ae594fb15ea8a18dc0e0782d7d7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6fe87bff0330e81f1e55838c6753265f8f641ae594fb15ea8a18dc0e0782d7d7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns"]},
"group#e81a333c754ab5fb1d7eed087e755d1754550aee9b6518b501b09ef49dc8792c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e81a333c754ab5fb1d7eed087e755d1754550aee9b6518b501b09ef49dc8792c","st":[1,1000,3],"unstructured":"no","targets":["method_result:start_instance#/methods/start_instance/returns/properties/changed"]},
"group#f7a11cffccabb5f47972c541a85111f0016f9cacd77fdad322cb6a69d8f192ea":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7a11cffccabb5f47972c541a85111f0016f9cacd77fdad322cb6a69d8f192ea","st":[57,860,3],"unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/name"]},
"group#ef0357f16a62f27d1ed936801e764ee82e9b82019f8dcef2b9607af4aad8113d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef0357f16a62f27d1ed936801e764ee82e9b82019f8dcef2b9607af4aad8113d","st":[70,650,3],"unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/response"]},
"group#012a877ea9a0e4b87b18722f3ec355bae16ea0f0c9ae601f97d982b197e55a36":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"012a877ea9a0e4b87b18722f3ec355bae16ea0f0c9ae601f97d982b197e55a36","st":[64,990,3],"unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/state"]},
"group#a4e2b5f3ac1d4152a0da93d98197b18eb4eaeca041a19c85b27259b4f09e3b40":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a4e2b5f3ac1d4152a0da93d98197b18eb4eaeca041a19c85b27259b4f09e3b40","st":[65,1000,2],"unstructured":"yes","targets":["method_input:stop_instance#/methods/stop_instance/args"]},
"group#4d4ab231852ec8dced1e475a5ac0020a3a26200958f01ba8cf45cd2daabd421f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4d4ab231852ec8dced1e475a5ac0020a3a26200958f01ba8cf45cd2daabd421f","st":[1,1000,3],"unstructured":"no","targets":["method_input:stop_instance#/methods/stop_instance/args/properties/force"]},
"group#aa7bee112e92ebf2ae92b3c6329e7d08c5859fe94ac952e4c65aeaa60b120200":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa7bee112e92ebf2ae92b3c6329e7d08c5859fe94ac952e4c65aeaa60b120200","st":[57,920,3],"unstructured":"yes","targets":["method_input:stop_instance#/methods/stop_instance/args/properties/name"]},
"group#e3a62558adf09462b5678023bf69970f457b44ef61565a8fa2259f9690f91743":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[20,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3a62558adf09462b5678023bf69970f457b44ef61565a8fa2259f9690f91743","st":[65,1000,2],"unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns"]},
"group#ca8e8fc16794b79afa02801b8738deb59937efb0f0e02072fe19379ec2a41b3f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ca8e8fc16794b79afa02801b8738deb59937efb0f0e02072fe19379ec2a41b3f","st":[1,1000,3],"unstructured":"no","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/changed"]},
"group#37c667639417b26c6607913dc3e7cc72387c9b61bcd9344b907bf0410c9afb13":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"37c667639417b26c6607913dc3e7cc72387c9b61bcd9344b907bf0410c9afb13","st":[57,910,3],"unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/name"]},
"group#2e34f967d947a232069ffae0f18de6c3aa6edd2358cfdcbd6486e1160307d0a6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e34f967d947a232069ffae0f18de6c3aa6edd2358cfdcbd6486e1160307d0a6","st":[70,600,3],"unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/response"]},
"group#637944f5f9178ceaf2990dc765af9b96baf8e73871e707985ae70685260cd168":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"637944f5f9178ceaf2990dc765af9b96baf8e73871e707985ae70685260cd168","st":[64,980,3],"unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/state"]},
"group#b31da2749b3bdf68568e3f0a0fe3a4155bf822cfbaaedacf3ae5f3bf277ebc4e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b31da2749b3bdf68568e3f0a0fe3a4155bf822cfbaaedacf3ae5f3bf277ebc4e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:unfreeze_instance#/methods/unfreeze_instance/args"]},
"group#ed26427ad00e0f97c9be5c41b31feb11895696a6dc0fac70d515fc6cbb4ef78e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed26427ad00e0f97c9be5c41b31feb11895696a6dc0fac70d515fc6cbb4ef78e","st":[57,880,3],"unstructured":"yes","targets":["method_input:unfreeze_instance#/methods/unfreeze_instance/args/properties/name"]},
"group#78875664e379160aa5bdcd66817a5711770993e865303b7e7b4971d339c9d3a1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"78875664e379160aa5bdcd66817a5711770993e865303b7e7b4971d339c9d3a1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns"]},
"group#abd76264db5ce8ffa983fe3e34bd82f15776f1f1921ebd344117adcfd1215a67":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_da35d48538d90cd7c9e7716b_structured-v3_799","chunk_sha256":"a84fe29cfd528f03c25e755697df9ff59afaddea68e0ef367f4e6c27195acf0b","source_sha256":"0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json","version_id":"ver_da35d48538d90cd7c9e7716b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"abd76264db5ce8ffa983fe3e34bd82f15776f1f1921ebd344117adcfd1215a67","st":[1,1000,3],"unstructured":"no","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/changed"]},
"group#24883ab82aa7af864d5b598f2f84a2d2587a4fc289e120ceba169c04d75fb130":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24883ab82aa7af864d5b598f2f84a2d2587a4fc289e120ceba169c04d75fb130","st":[57,910,3],"unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/name"]},
"group#b894dfd2a7cef42b1a27a2ffa5ea04d9f71db445222cb14d4bdb2a628e798322":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b894dfd2a7cef42b1a27a2ffa5ea04d9f71db445222cb14d4bdb2a628e798322","st":[6,500,3],"unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/response"]},
"group#0d9fd3cfff45acffebc30674b62d6d647bcb52050e04255d3218ae3d15175d7b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0d9fd3cfff45acffebc30674b62d6d647bcb52050e04255d3218ae3d15175d7b","st":[64,980,3],"unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/state"]},
"group#e18a574887be27a908b3c5326d4b9cecb584b4c2d06bd62aef145246509c1ae6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e18a574887be27a908b3c5326d4b9cecb584b4c2d06bd62aef145246509c1ae6","st":[65,1000,2],"unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args"]},
"group#02690f5f7a93cce0583cd47878ccb19db2549eff2ae669e362ff26aa3cbf9a2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02690f5f7a93cce0583cd47878ccb19db2549eff2ae669e362ff26aa3cbf9a2f","st":[59,660,3],"unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/device"]},
"group#d444e5ef428dee7f12a69adce12ba0465329f9fd070f55fdb1e9b1dbbd543d61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d444e5ef428dee7f12a69adce12ba0465329f9fd070f55fdb1e9b1dbbd543d61","st":[57,770,3],"unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/device_name"]},
"group#f2eb446535af939b6dd0d8ed49c25c759daffcea78fc6de0d7657dd746d173b7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2eb446535af939b6dd0d8ed49c25c759daffcea78fc6de0d7657dd746d173b7","st":[57,780,3],"unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/instance_name"]},
"group#23fd44167b232267b0e669b1c4a387d6070fbac7f25ae160666d1ec1a3e6d5e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"23fd44167b232267b0e669b1c4a387d6070fbac7f25ae160666d1ec1a3e6d5e6","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns"]},
"group#40340a7105919c64df67befcdb5c26a358a8125c9432c81812188085518308f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"40340a7105919c64df67befcdb5c26a358a8125c9432c81812188085518308f5","st":[1,1000,3],"unstructured":"no","targets":["method_result:update_device#/methods/update_device/returns/properties/changed"]},
"group#4110b784f2169dfdac0d84440859e754438431827c5099b08b73e59203670c0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4110b784f2169dfdac0d84440859e754438431827c5099b08b73e59203670c0c","st":[57,710,3],"unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/device_name"]},
"group#ae5d0501ca7b2b373d905b0e985970d774307bb877c7aa05201ec3d8c31489ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae5d0501ca7b2b373d905b0e985970d774307bb877c7aa05201ec3d8c31489ba","st":[57,820,3],"unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/instance_name"]},
"group#f1a7290bd71a7fcf4608270b1b39dc9b91f14909ce5eeee945b0654d549b4254":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[30,970],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1a7290bd71a7fcf4608270b1b39dc9b91f14909ce5eeee945b0654d549b4254","st":[6,700,3],"unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/response"]}
}"####,
    }
}
// End source-owned Jev field context.
