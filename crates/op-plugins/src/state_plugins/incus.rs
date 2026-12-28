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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bd1f3fe6d7ab794300c8b7bc9a4e8ea39de5074335eb13099e71d523d8915ed6","st":[64,960,1],"unstructured":"no","semantic_type_hint":"status"} */ /// Instance status: "Running", "Stopped", "Frozen"
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6f98309302653395cc9ee2fccd205b1e7829d6efb0bdd882687c55f1c3cf933","st":[19,990,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// Instance type: "container" or "virtual-machine"
    #[serde(rename = "type")]
    pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c38d5c16fe44558b231d9d6966302d18158d1bc27c3d5f8db83c42de594148f9","st":[64,520,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Numeric status code from the Incus API (read-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<i64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70822fa7c5135a481759bc50b3aeb268a976abd983b51070b9f3c54d975e41a7","st":[57,820,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Source image reference, used only at creation time (`incus init <image>`).
    /// Not part of the official `InstancePut`; derived from config on read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"102214061fe856618454e2f7fc1d41b73b1a586c6a02ee1f8f4aad6eb87b4e40","st":[57,830,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Preferred storage pool used during initial creation (creation hint only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_pool: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_2252","chunk_sha256":"a3741fc951d67322de8dc2f2d99a3f839af9277f211238b9628a6b690f1ae36f","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3ce2c1e3bca628b1baecaf8a78cdb5959f2fc26e2ab4f5ca4d112b808f08fe01","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Applied profiles (e.g. ["default"])
    #[serde(default)]
    pub profiles: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[80,920],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"d978b1250cab91951e78e140993fbc38a9055116ff3451fe1a0f9bf844bc3692","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ /// Human-readable description
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6581a588dc4cb818f9de6a31e800edc9f33ce442fc7f6c92c318d7b2bbdb51ce","st":[66,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// CPU architecture (e.g. "x86_64")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f65c415f8f89207aa0e670d00301a2df1f73d435b84f8619c9c2139b4d091f7a","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Delete instance on shutdown
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"048f381117d0c789ca7d33ec0fc677314c193e2a542c3412b77e585ddf233f91","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether saved state exists on disk
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stateful: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b82fc14575aa9c52a86de43e89b24f44e3388aae3314d13eccffb669d261a029","st":[68,960,1],"unstructured":"unresolved","semantic_type_hint":"timestamp"} */ /// Creation timestamp (ISO8601)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e3bc461f42e58827b0930879f962d62620be8d327d863f4e2f9f312cad28b436","st":[68,1000,3],"unstructured":"unresolved","semantic_type_hint":"timestamp"} */ /// Last start timestamp (ISO8601)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47dd39e5639d4a0048275efa44d273f4cd0c8eac049044d42c0085149b02717f","st":[28,340,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Cluster member location ("none" on single-node)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10eab55ea063f886b828f7e8857902feab28da6e65df8cd1e089958552957b92","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Incus project name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[170,840],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e481b849662c00c236de616769e6da0109b8a3302512a6cf141912616568af60","st":[35,970,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Instance configuration key-value pairs (`InstancePut.config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"220f879151ccd81837bc5011e7025f23c6c626a0ea557cf9ef28f89a58e14976","st":[3,920,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Typed device definitions (`InstancePut.devices`). Proxy sockets, NICs,
    /// disks, GPUs, etc. are all variants of [`Device`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<NamedDevice>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[60,950],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ad25638887faed7306de98b95c4dbf538805e9f372be0749213b20fc2cf91b5","st":[35,960,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Expanded (profile-merged) config, read-only (`Instance.expanded_config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expanded_config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"418bd6a64e0bde1dcd74ac9955d2c84b1653683dfb3bf3938a0918d0fcfc5206","st":[3,940,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Expanded (profile-merged) devices, read-only (`Instance.expanded_devices`).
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ecc0d34aa820b1cdec4f3fa89905802f99a820e18676108de1c6822cd8995870","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Server assigned; omit or leave empty. Caller naming is rejected.
    #[serde(default)]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c43660f62bb137d8b77daf2789198276e74873e18ef56eb2fbc9239497121189","st":[74,960,3],"unstructured":"unresolved","semantic_type_hint":"uuid"} */ /// Caller-generated canonical UUID, pinned to the authenticated request.
    pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f7c3a230ddb9f853834180c6bacb8242c1cb659ef4c39c71219f9032a48c724","st":[19,940,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Explicit source: image (default) or empty.
    #[serde(default = "default_source_mode")]
    pub source_mode: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4ddfab31a27994cdd9fffdfa155d00521d7c6ee75ad42510ad262418f1b76cfe","st":[19,990,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// Instance type: container or virtual-machine
    #[serde(default = "default_instance_type")]
    pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[90,910],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"659100c33a7103b1810026d30dbc80ef75919ef49b124f1cef69b9d103401859","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Local image alias/fingerprint, local:<alias>, or images:<alias>.
    #[serde(default)]
    pub image: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"beab606ab6f2fb0e34b16382faa29e9834e2b8e5c0538b1e3561110f62e58422","st":[3,950,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Profile names to apply
    #[serde(default)]
    pub profiles: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_46d3d1c2d1ae4f8caddc431c_structured-v2_334","chunk_sha256":"eb6416b551585ea535f5c9a7397dd216aba671e7f76ee6855ed702ed5e90adb1","source_sha256":"993e36ff992829ab3beb02e2a207a923eaf2e08b6673a27ad9ae0b1fb56e5ad7","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LI-SaaS-baseline-resolved-profile_catalog.json","version_id":"ver_46d3d1c2d1ae4f8caddc431c"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"192afbb51a1ccb9f8bbbb2021c6db50149b8bd87d4ebee36b6d067d711ad1716","st":[35,970,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Configuration key-value pairs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8d49cf0b1f4bcf761a3dd221c641190d9a17f3e9f7ff4f393cb1a20891ba275","st":[3,900,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Device definitions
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

/// Prepare the body from the server's managed pool policy. The durable owner
/// records the selected root before submitting the profile-free workload.
pub fn native_creation_body(input: &CreateInstanceInput) -> Result<serde_json::Value> {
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
    let pool = std::env::var("OP_CONTAINER_POOL").unwrap_or_else(|_| "3tched-pool".to_owned());
    validate_segment(&pool, "storage pool name")?;
    let root = generic_root(&pool);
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"59ff4a223a6452f9f860f0365abc3d5ba05c8c3dc5898a8f036746164bb48c73","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Instance name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1200","chunk_sha256":"9a384c02eaae95027bad71fbe214ff5d7aced0e7fed1c2537362b3e1aae6ef0c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"11db3b131673e5f6ae56e48e589a5c3a72daaade579561caf69d75846a7deccf","st":[35,950,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Configuration updates
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8df58118c99764c47d974a794ae1e0592730620215313dff369fa6f07508db3c","st":[35,740,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Device updates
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
"group#bd1f3fe6d7ab794300c8b7bc9a4e8ea39de5074335eb13099e71d523d8915ed6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bd1f3fe6d7ab794300c8b7bc9a4e8ea39de5074335eb13099e71d523d8915ed6","st":[64,960,1],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/status"]},
"group#f6f98309302653395cc9ee2fccd205b1e7829d6efb0bdd882687c55f1c3cf933":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6f98309302653395cc9ee2fccd205b1e7829d6efb0bdd882687c55f1c3cf933","st":[19,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/type"]},
"group#c38d5c16fe44558b231d9d6966302d18158d1bc27c3d5f8db83c42de594148f9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c38d5c16fe44558b231d9d6966302d18158d1bc27c3d5f8db83c42de594148f9","st":[64,520,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/status_code"]},
"group#70822fa7c5135a481759bc50b3aeb268a976abd983b51070b9f3c54d975e41a7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70822fa7c5135a481759bc50b3aeb268a976abd983b51070b9f3c54d975e41a7","st":[57,820,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/image"]},
"group#102214061fe856618454e2f7fc1d41b73b1a586c6a02ee1f8f4aad6eb87b4e40":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"102214061fe856618454e2f7fc1d41b73b1a586c6a02ee1f8f4aad6eb87b4e40","st":[57,830,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/storage_pool"]},
"group#3ce2c1e3bca628b1baecaf8a78cdb5959f2fc26e2ab4f5ca4d112b808f08fe01":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_2252","chunk_sha256":"a3741fc951d67322de8dc2f2d99a3f839af9277f211238b9628a6b690f1ae36f","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3ce2c1e3bca628b1baecaf8a78cdb5959f2fc26e2ab4f5ca4d112b808f08fe01","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/profiles"]},
"group#d978b1250cab91951e78e140993fbc38a9055116ff3451fe1a0f9bf844bc3692":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[80,920],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"d978b1250cab91951e78e140993fbc38a9055116ff3451fe1a0f9bf844bc3692","st":[14,960,1],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/description"]},
"group#6581a588dc4cb818f9de6a31e800edc9f33ce442fc7f6c92c318d7b2bbdb51ce":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6581a588dc4cb818f9de6a31e800edc9f33ce442fc7f6c92c318d7b2bbdb51ce","st":[66,470,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/architecture"]},
"group#f65c415f8f89207aa0e670d00301a2df1f73d435b84f8619c9c2139b4d091f7a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f65c415f8f89207aa0e670d00301a2df1f73d435b84f8619c9c2139b4d091f7a","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/ephemeral"]},
"group#048f381117d0c789ca7d33ec0fc677314c193e2a542c3412b77e585ddf233f91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"048f381117d0c789ca7d33ec0fc677314c193e2a542c3412b77e585ddf233f91","st":[1,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/stateful"]},
"group#b82fc14575aa9c52a86de43e89b24f44e3388aae3314d13eccffb669d261a029":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b82fc14575aa9c52a86de43e89b24f44e3388aae3314d13eccffb669d261a029","st":[68,960,1],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/created_at"]},
"group#e3bc461f42e58827b0930879f962d62620be8d327d863f4e2f9f312cad28b436":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e3bc461f42e58827b0930879f962d62620be8d327d863f4e2f9f312cad28b436","st":[68,1000,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/last_used_at"]},
"group#47dd39e5639d4a0048275efa44d273f4cd0c8eac049044d42c0085149b02717f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47dd39e5639d4a0048275efa44d273f4cd0c8eac049044d42c0085149b02717f","st":[28,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/location"]},
"group#10eab55ea063f886b828f7e8857902feab28da6e65df8cd1e089958552957b92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10eab55ea063f886b828f7e8857902feab28da6e65df8cd1e089958552957b92","st":[57,790,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/project"]},
"group#e481b849662c00c236de616769e6da0109b8a3302512a6cf141912616568af60":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[170,840],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e481b849662c00c236de616769e6da0109b8a3302512a6cf141912616568af60","st":[35,970,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config"]},
"group#220f879151ccd81837bc5011e7025f23c6c626a0ea557cf9ef28f89a58e14976":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"220f879151ccd81837bc5011e7025f23c6c626a0ea557cf9ef28f89a58e14976","st":[3,920,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices"]},
"group#9ad25638887faed7306de98b95c4dbf538805e9f372be0749213b20fc2cf91b5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[60,950],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ad25638887faed7306de98b95c4dbf538805e9f372be0749213b20fc2cf91b5","st":[35,960,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config"]},
"group#418bd6a64e0bde1dcd74ac9955d2c84b1653683dfb3bf3938a0918d0fcfc5206":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"418bd6a64e0bde1dcd74ac9955d2c84b1653683dfb3bf3938a0918d0fcfc5206","st":[3,940,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices"]},
"group#ecc0d34aa820b1cdec4f3fa89905802f99a820e18676108de1c6822cd8995870":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ecc0d34aa820b1cdec4f3fa89905802f99a820e18676108de1c6822cd8995870","st":[57,930,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/name"]},
"group#c43660f62bb137d8b77daf2789198276e74873e18ef56eb2fbc9239497121189":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c43660f62bb137d8b77daf2789198276e74873e18ef56eb2fbc9239497121189","st":[74,960,3],"unstructured":"unresolved","targets":["method_input:create_instance#/methods/create_instance/args/properties/operation_id"]},
"group#0f7c3a230ddb9f853834180c6bacb8242c1cb659ef4c39c71219f9032a48c724":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f7c3a230ddb9f853834180c6bacb8242c1cb659ef4c39c71219f9032a48c724","st":[19,940,3],"unstructured":"unresolved","targets":["method_input:create_instance#/methods/create_instance/args/properties/source_mode"]},
"group#4ddfab31a27994cdd9fffdfa155d00521d7c6ee75ad42510ad262418f1b76cfe":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4ddfab31a27994cdd9fffdfa155d00521d7c6ee75ad42510ad262418f1b76cfe","st":[19,990,3],"unstructured":"no","targets":["method_input:create_instance#/methods/create_instance/args/properties/instance_type"]},
"group#659100c33a7103b1810026d30dbc80ef75919ef49b124f1cef69b9d103401859":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[90,910],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"659100c33a7103b1810026d30dbc80ef75919ef49b124f1cef69b9d103401859","st":[57,920,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/image"]},
"group#beab606ab6f2fb0e34b16382faa29e9834e2b8e5c0538b1e3561110f62e58422":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"beab606ab6f2fb0e34b16382faa29e9834e2b8e5c0538b1e3561110f62e58422","st":[3,950,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/profiles"]},
"group#192afbb51a1ccb9f8bbbb2021c6db50149b8bd87d4ebee36b6d067d711ad1716":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_46d3d1c2d1ae4f8caddc431c_structured-v2_334","chunk_sha256":"eb6416b551585ea535f5c9a7397dd216aba671e7f76ee6855ed702ed5e90adb1","source_sha256":"993e36ff992829ab3beb02e2a207a923eaf2e08b6673a27ad9ae0b1fb56e5ad7","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LI-SaaS-baseline-resolved-profile_catalog.json","version_id":"ver_46d3d1c2d1ae4f8caddc431c"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"192afbb51a1ccb9f8bbbb2021c6db50149b8bd87d4ebee36b6d067d711ad1716","st":[35,970,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/config"]},
"group#d8d49cf0b1f4bcf761a3dd221c641190d9a17f3e9f7ff4f393cb1a20891ba275":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8d49cf0b1f4bcf761a3dd221c641190d9a17f3e9f7ff4f393cb1a20891ba275","st":[3,900,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/devices"]},
"group#59ff4a223a6452f9f860f0365abc3d5ba05c8c3dc5898a8f036746164bb48c73":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"59ff4a223a6452f9f860f0365abc3d5ba05c8c3dc5898a8f036746164bb48c73","st":[57,940,3],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/name"]},
"group#11db3b131673e5f6ae56e48e589a5c3a72daaade579561caf69d75846a7deccf":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1200","chunk_sha256":"9a384c02eaae95027bad71fbe214ff5d7aced0e7fed1c2537362b3e1aae6ef0c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"11db3b131673e5f6ae56e48e589a5c3a72daaade579561caf69d75846a7deccf","st":[35,950,3],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/config"]},
"group#8df58118c99764c47d974a794ae1e0592730620215313dff369fa6f07508db3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8df58118c99764c47d974a794ae1e0592730620215313dff369fa6f07508db3c","st":[35,740,3],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices"]},
"group#b193ad38a81c3458a826c047eac61f73f15b7781b9a8cda1ac93e20bf3d676e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b193ad38a81c3458a826c047eac61f73f15b7781b9a8cda1ac93e20bf3d676e6","st":[57,930,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice/properties/name","state#/fields/instances/field_type/array/object/devices/field_type/array/object/name","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/name"]},
"group#629a934034aec064bdc79111488004002202c7bb68824fef14319f18a9c66c43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"629a934034aec064bdc79111488004002202c7bb68824fef14319f18a9c66c43","st":[65,910,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice/properties/device","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device"]},
"group#fec0229c8c5a80865917fdba3c4b93638f630add5284ecc1ad19c03e08dd973d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fec0229c8c5a80865917fdba3c4b93638f630add5284ecc1ad19c03e08dd973d","st":[19,980,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/nictype","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/nictype","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/nictype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/nictype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/nictype"]},
"group#b0c26040c11b781d1408774a7de5496fb9cd6beb115de3ff488056dc88cd34c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0c26040c11b781d1408774a7de5496fb9cd6beb115de3ff488056dc88cd34c6","st":[57,880,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/network","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/network","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/network"]},
"group#c569aae418d67eddf5c6aa7ba83c8d1947b7c0a6da0b41be225487b432ad8e15":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c569aae418d67eddf5c6aa7ba83c8d1947b7c0a6da0b41be225487b432ad8e15","st":[57,760,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/parent","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/parent","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/parent"]},
"group#9a621dca7c8a2ac753392d946034379cfb791def4c23c344c38351d4f1287933":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a621dca7c8a2ac753392d946034379cfb791def4c23c344c38351d4f1287933","st":[57,590,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/name","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/name","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/name"]},
"group#c703eb9cb2b7bd9e6ed53e56c2933358f89e8cf54c353bd71586406f3520c886":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c703eb9cb2b7bd9e6ed53e56c2933358f89e8cf54c353bd71586406f3520c886","st":[34,980,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/hwaddr","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/hwaddr","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/hwaddr"]},
"group#6ff4eaf6696ee5c776445cdb817648a3469d8bfe209a790a734c5c4ae32097cd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ff4eaf6696ee5c776445cdb817648a3469d8bfe209a790a734c5c4ae32097cd","st":[28,950,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/host_name","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/host_name","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/host_name"]},
"group#725b0882fc88ed6d1118fd5a05ce96487e68738942a35ad6c588adaf32f4abb1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"725b0882fc88ed6d1118fd5a05ce96487e68738942a35ad6c588adaf32f4abb1","st":[62,540,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/mtu","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/mtu","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/mtu"]},
"group#2635ae4627150a08362c69fcba5929a78ecdd887fcc380d0d872f08ab3f0104e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2635ae4627150a08362c69fcba5929a78ecdd887fcc380d0d872f08ab3f0104e","st":[29,270,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/boot.priority","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/boot.priority","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/boot.priority"]},
"group#e70fbe7ea95e82093c970bbce5bae70e57e439db64953f39988ea270baab8da8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e70fbe7ea95e82093c970bbce5bae70e57e439db64953f39988ea270baab8da8","st":[41,210,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vlan","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vlan","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vlan"]},
"group#f9c1079d4d6c90253aaffeba78660fc0f47b27abfd722640cdb4934077da6a9e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9c1079d4d6c90253aaffeba78660fc0f47b27abfd722640cdb4934077da6a9e","st":[1,440,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vlan.tagged","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vlan.tagged","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vlan.tagged"]},
"group#c30930139caef91332637879c8edf3661b418011f30af16785c5cfc77f2d5286":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c30930139caef91332637879c8edf3661b418011f30af16785c5cfc77f2d5286","st":[66,350,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/mode"]},
"group#b2073de245a476e53cc1d8836f01b7569f389e7c084d744b8a7cafae3cf509be":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2073de245a476e53cc1d8836f01b7569f389e7c084d744b8a7cafae3cf509be","st":[31,960,1],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.address"]},
"group#f3ddc2e5f216615ba826cf6a0752be27eaf25f004c73926b60a6974ff13e2c2d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f3ddc2e5f216615ba826cf6a0752be27eaf25f004c73926b60a6974ff13e2c2d","st":[31,930,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.gateway","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.gateway","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.gateway"]},
"group#15bf62a6ca7843224b03d818785c8a7a9ac008f13323dd2ecdbf18f2edf5abae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"15bf62a6ca7843224b03d818785c8a7a9ac008f13323dd2ecdbf18f2edf5abae","st":[66,530,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.routes","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.routes","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.routes"]},
"group#854adc5f08b5cb4da7b9f8f85637aeaec21a463d1c0c08cf37bb3ce73faa883f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"854adc5f08b5cb4da7b9f8f85637aeaec21a463d1c0c08cf37bb3ce73faa883f","st":[39,530,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.host_address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.host_address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.host_address"]},
"group#f0728f222be3b03311879272e6ca7130f9114c540937413ed44a6b98033c3526":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f0728f222be3b03311879272e6ca7130f9114c540937413ed44a6b98033c3526","st":[66,490,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.host_tables","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.host_tables","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.host_tables"]},
"group#08a10858200ebd7d43722724c2b714bc7c2fe3b1dc3881521ed1517fb717f402":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08a10858200ebd7d43722724c2b714bc7c2fe3b1dc3881521ed1517fb717f402","st":[31,960,1],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.address"]},
"group#84a47e4e2474a3c0c3f94008d60a015a6631b9dfe058ee8af6162d83816bb63c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"84a47e4e2474a3c0c3f94008d60a015a6631b9dfe058ee8af6162d83816bb63c","st":[31,950,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.gateway","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.gateway","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.gateway"]},
"group#8fb8a0d7300848d79c9fd7e97d68acd2bede0a579dfe11e48550c1a3b446eab8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8fb8a0d7300848d79c9fd7e97d68acd2bede0a579dfe11e48550c1a3b446eab8","st":[66,380,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.routes","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.routes","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.routes"]},
"group#705d2bc1690336b0f44e20a690d127a1dfa0f8ae31e9fabb2b24ac847d5fb9c7":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_531","chunk_sha256":"f931926fbc37d240d16a8902f6ff8084c7eac78fdacfd1f160e1fd51100176ef","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"705d2bc1690336b0f44e20a690d127a1dfa0f8ae31e9fabb2b24ac847d5fb9c7","st":[36,500,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.egress","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.egress","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.egress"]},
"group#76f9fe62535ad6b894f6831895bc6a0ae21c201bd02e4800621c0dbac6d7c692":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"76f9fe62535ad6b894f6831895bc6a0ae21c201bd02e4800621c0dbac6d7c692","st":[36,470,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.ingress","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.ingress","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.ingress"]},
"group#9b2ff9fb7b6df008deff36cc417e4ae5a531866331cde9cf11c202c6aa9f8564":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9b2ff9fb7b6df008deff36cc417e4ae5a531866331cde9cf11c202c6aa9f8564","st":[36,360,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.max","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.max","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.max"]},
"group#30ce3cf1509703af1d947bf71b0aa99a2b05c8b00744c7012513b7fd50c48954":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"30ce3cf1509703af1d947bf71b0aa99a2b05c8b00744c7012513b7fd50c48954","st":[70,240,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.priority","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.priority","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.priority"]},
"group#316c8b1d4c3b05cad941f9303b0efe3d06d7b6d848db42310d7d7c6ff5c471e9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"316c8b1d4c3b05cad941f9303b0efe3d06d7b6d848db42310d7d7c6ff5c471e9","st":[8,650,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/queue.tx.length","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/queue.tx.length","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/queue.tx.length"]},
"group#8887db26ede1a6286a3e9ed48b6a6347f176f93e977189351195b596423d6103":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8887db26ede1a6286a3e9ed48b6a6347f176f93e977189351195b596423d6103","st":[70,430,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/io.bus","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/io.bus","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/io.bus"]},
"group#6d6d32d5a3ebb06c7e5a094d613d325f8283331205ace218dd8df002467fbb95":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6d6d32d5a3ebb06c7e5a094d613d325f8283331205ace218dd8df002467fbb95","st":[70,370,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/gvrp","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/gvrp","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/gvrp"]},
"group#eeca0dd7d347a2f209e34840c0d505e69c5d678919490cdacb0b28236c349b66":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eeca0dd7d347a2f209e34840c0d505e69c5d678919490cdacb0b28236c349b66","st":[70,420,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/connected","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/connected","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/connected"]},
"group#591d4305ffd7f4e215ee6444c06457c2db9ad6f1ec155e17eeffccfa0e6e26da":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"591d4305ffd7f4e215ee6444c06457c2db9ad6f1ec155e17eeffccfa0e6e26da","st":[70,440,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/acceleration","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/acceleration","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/acceleration"]},
"group#e2ec83f000d67bfb111e89f7f1d1c130423213e08ba5a52257ad817d1d53af50":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e2ec83f000d67bfb111e89f7f1d1c130423213e08ba5a52257ad817d1d53af50","st":[57,420,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vrf","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vrf","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vrf"]},
"group#796fa83f2f45b6d950bb0323372d2bb5e03fd9e78207a74dfcaf257ff9f4ad30":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"796fa83f2f45b6d950bb0323372d2bb5e03fd9e78207a74dfcaf257ff9f4ad30","st":[57,620,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/pci"]},
"group#bb63aa1d6339de31d0f7981bbd63eadd245c614b67c9684ad75b437d1db6030a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb63aa1d6339de31d0f7981bbd63eadd245c614b67c9684ad75b437d1db6030a","st":[24,390,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vendorid"]},
"group#98bcef1f4202cc1a98cdfcd5649a6633b052f536494e159b4ce3302ef106dcd7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"98bcef1f4202cc1a98cdfcd5649a6633b052f536494e159b4ce3302ef106dcd7","st":[24,530,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/productid"]},
"group#e498c0fb2bc996eae5ef1db9ca3dd88cbabbfae11489a7746e3b606d5c785ffa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e498c0fb2bc996eae5ef1db9ca3dd88cbabbfae11489a7746e3b606d5c785ffa","st":[1,600,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.mac_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.mac_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.mac_filtering"]},
"group#75046553925429989e2be960dd62e2266c836964c3f69c4c765bcd0d5dce6705":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"75046553925429989e2be960dd62e2266c836964c3f69c4c765bcd0d5dce6705","st":[1,530,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.ipv4_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.ipv4_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.ipv4_filtering"]},
"group#74bf4c5085c9863fbfe0f01a386eb89e265514574fee954f8a137b4b34310bf7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"74bf4c5085c9863fbfe0f01a386eb89e265514574fee954f8a137b4b34310bf7","st":[1,560,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.ipv6_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.ipv6_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.ipv6_filtering"]},
"group#679993f77ae7e5cdd0c828faf54c7a49d91b9031b53ac72288386c85e82dd13d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"679993f77ae7e5cdd0c828faf54c7a49d91b9031b53ac72288386c85e82dd13d","st":[1,490,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.port_isolation","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.port_isolation","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.port_isolation"]},
"group#045d5356197e4f0317ad52e97d68b04683eec227be1fe77add1beb402782a05f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"045d5356197e4f0317ad52e97d68b04683eec227be1fe77add1beb402782a05f","st":[70,440,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.acls","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.acls","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.acls"]},
"group#52987fe0bb5a4ddd1295a409335ba2b73a6adcd3bf0a05c30c19a000368d722a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52987fe0bb5a4ddd1295a409335ba2b73a6adcd3bf0a05c30c19a000368d722a","st":[22,900,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/path"]},
"group#cb47598ed6bd0bc7a7d3874ffe0e19d4fadb2e829d8c43608a58ceb1446f0e52":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb47598ed6bd0bc7a7d3874ffe0e19d4fadb2e829d8c43608a58ceb1446f0e52","st":[22,360,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/source","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/source","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/source"]},
"group#b6954fcff856c7750eabd43309c7a2acbcca18c7d9576aabaa05a02a9a810c7e":{"direct_pii":"no","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","decisions":{"direct_pii":[990,2400],"linkable_pii":[990,2400],"secret":[970,2470]},"ip":[10,990],"pii":[40,970]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"b6954fcff856c7750eabd43309c7a2acbcca18c7d9576aabaa05a02a9a810c7e","st":[26,910,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/source_identity","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/source_identity","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/source_identity","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/source_identity","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/source_identity"]},
"group#c61512b5ad7f98d3a8ccf44a84acb45ee26ddd51fad20bc9e5b2971c6b1f1271":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c61512b5ad7f98d3a8ccf44a84acb45ee26ddd51fad20bc9e5b2971c6b1f1271","st":[57,760,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/pool","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/pool","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/pool"]},
"group#c1a275094330dc9d42508bcd0e2af32c913813fbda55dd27f0c12d4b43d170a8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c1a275094330dc9d42508bcd0e2af32c913813fbda55dd27f0c12d4b43d170a8","st":[1,770,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/readonly","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/readonly","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/readonly"]},
"group#db2b30841397bf081326a226800f951245acb00def1f8bf9dfcce381f27e919a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"db2b30841397bf081326a226800f951245acb00def1f8bf9dfcce381f27e919a","st":[1,730,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/required"]},
"group#fa7757e532f62e9d02a5c0220422af5e2f9e6e1a043f7325a172f868727e627f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa7757e532f62e9d02a5c0220422af5e2f9e6e1a043f7325a172f868727e627f","st":[1,540,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/recursive","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/recursive","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/recursive"]},
"group#b90d54bb5311b8b073b8fe8804113958ed88ac849f3524c55d008c749b5ee143":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b90d54bb5311b8b073b8fe8804113958ed88ac849f3524c55d008c749b5ee143","st":[70,450,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/shift","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/shift","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/shift"]},
"group#58e9165a755271d0ddd870203619240c11c45d7bfe19e3ae28cf259b118b15e1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58e9165a755271d0ddd870203619240c11c45d7bfe19e3ae28cf259b118b15e1","st":[62,940,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/size","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/size","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/size"]},
"group#e560a61626a5da699e953b04cbcc2adbd1fa56399dab4dfcff8fec88712bbdd8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e560a61626a5da699e953b04cbcc2adbd1fa56399dab4dfcff8fec88712bbdd8","st":[62,570,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/size.state","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/size.state","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/size.state"]},
"group#1f7d4d975db48afa95745bdb974d4b0aa5f3d2590518cf7720390a57f54a4a39":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1f7d4d975db48afa95745bdb974d4b0aa5f3d2590518cf7720390a57f54a4a39","st":[29,380,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/boot.priority","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/boot.priority","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/boot.priority"]},
"group#4078bfc005fde99053a7ea4cee53cb286526d7ef33690b8a7de5d268351d1f6d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4078bfc005fde99053a7ea4cee53cb286526d7ef33690b8a7de5d268351d1f6d","st":[36,480,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.read","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.read","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.read"]},
"group#ef1432a0dbe5e7d4316ebe2427bcf0d545e28fa9670207d4dfe28e8d30bcb3e4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef1432a0dbe5e7d4316ebe2427bcf0d545e28fa9670207d4dfe28e8d30bcb3e4","st":[36,490,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.write","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.write","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.write"]},
"group#4f488772b0badfc69e6ae355395d4c0c28c6d6108f538e4e252be7775d44f45d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4f488772b0badfc69e6ae355395d4c0c28c6d6108f538e4e252be7775d44f45d","st":[36,340,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.max","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.max","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.max"]},
"group#346e79cc2760f3751712717409b380513a278e97724253cdcb6de03a27029df4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"346e79cc2760f3751712717409b380513a278e97724253cdcb6de03a27029df4","st":[66,540,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/io.bus","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/io.bus","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/io.bus"]},
"group#287b0967c8c9ed83ada25f32e0de875597036c0e84608ed6f135ca04fab56f4e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"287b0967c8c9ed83ada25f32e0de875597036c0e84608ed6f135ca04fab56f4e","st":[70,350,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/io.cache","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/io.cache","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/io.cache"]},
"group#a4ea24e3cc906c6ee03a550390b41fe3004bc94d4188028b07f66557ad965329":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a4ea24e3cc906c6ee03a550390b41fe3004bc94d4188028b07f66557ad965329","st":[66,480,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/propagation","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/propagation","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/propagation"]},
"group#cf372911378cb3a9bcf713d1c1f313ddbc07896fa46cfe916e94a3c298f271ba":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cf372911378cb3a9bcf713d1c1f313ddbc07896fa46cfe916e94a3c298f271ba","st":[66,750,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/raw.mount.options","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/raw.mount.options","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/raw.mount.options"]},
"group#72593e12b790c8a4737ff17eec6f29524a266ca5e74f4de3deec02c7627fce58":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72593e12b790c8a4737ff17eec6f29524a266ca5e74f4de3deec02c7627fce58","st":[57,390,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/ceph.cluster_name","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/ceph.cluster_name","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/ceph.cluster_name"]},
"group#459031a355ede5468e2f0fd88a398774246202267d1d6f80fee597911a6d0630":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"459031a355ede5468e2f0fd88a398774246202267d1d6f80fee597911a6d0630","st":[73,800,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/ceph.user_name","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/ceph.user_name","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/ceph.user_name"]},
"group#f301e5248fb03cf46242cce8eca09bd8e11dd821d2a13bd5dc6c8367c7ed02fe":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f301e5248fb03cf46242cce8eca09bd8e11dd821d2a13bd5dc6c8367c7ed02fe","st":[57,690,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/wwn","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/wwn","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/wwn"]},
"group#c81f66b835593f14b9bfb3dbb24cfcb3bbe8a5a2c0d6ebe114a2795987488946":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c81f66b835593f14b9bfb3dbb24cfcb3bbe8a5a2c0d6ebe114a2795987488946","st":[22,630,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/source","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/source","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/source"]},
"group#9b8b05f3735569d6304b0ad14db55966f5e0901d8ccd9e832d65a6b0abe2fd33":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b8b05f3735569d6304b0ad14db55966f5e0901d8ccd9e832d65a6b0abe2fd33","st":[22,910,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/path"]},
"group#c325d1462a0b07f84ac993276985fc495f9edde1aac3709d672e299f775ccc78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c325d1462a0b07f84ac993276985fc495f9edde1aac3709d672e299f775ccc78","st":[72,840,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/uid"]},
"group#665ce15ee219c886ae60848828c372e723530a8712bdac7655041f496a9ef1e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"665ce15ee219c886ae60848828c372e723530a8712bdac7655041f496a9ef1e9","st":[24,470,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/gid"]},
"group#b921c67f458964a6e37e226695824315ebb46c79506c0e494932d8d0824fdee1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b921c67f458964a6e37e226695824315ebb46c79506c0e494932d8d0824fdee1","st":[70,430,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/mode"]},
"group#c059efdf2ffe624caac209b3edbc8cb85d9244325533f4406e46db40399f6afd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c059efdf2ffe624caac209b3edbc8cb85d9244325533f4406e46db40399f6afd","st":[41,330,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/major","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/major","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/major"]},
"group#1910100a2681ddb51131f9cee25a8c5420dc3d43ddd153fe5af08a691dfac5de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1910100a2681ddb51131f9cee25a8c5420dc3d43ddd153fe5af08a691dfac5de","st":[41,260,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/minor","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/minor","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/minor"]},
"group#74268528a1627a44fef2767fd0313cef52f31bdc55a556e52d2629faf22854e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"74268528a1627a44fef2767fd0313cef52f31bdc55a556e52d2629faf22854e7","st":[1,420,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/required"]},
"group#fef29304081b0d7b52087539564b92b2f3d7c56e1711676f0b63c754c6e5c3ac":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_1054","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":820,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"fef29304081b0d7b52087539564b92b2f3d7c56e1711676f0b63c754c6e5c3ac","st":[24,560,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/vendorid"]},
"group#45160697cf3d61fb407bd0a8a760143d7f8af5758c0fe6c482556c05e3329354":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"45160697cf3d61fb407bd0a8a760143d7f8af5758c0fe6c482556c05e3329354","st":[57,580,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/productid"]},
"group#99eaff9b659eb5dd7f7468b044395adf0bfc0cce5cca5bd4028077f1782e38b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99eaff9b659eb5dd7f7468b044395adf0bfc0cce5cca5bd4028077f1782e38b4","st":[29,460,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/busnum","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/busnum","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/busnum"]},
"group#a68534daa19dbb16527b3eb8ce2a2aee3cfae2ab8a23d28732dae966e2574e49":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a68534daa19dbb16527b3eb8ce2a2aee3cfae2ab8a23d28732dae966e2574e49","st":[57,650,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/devnum","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/devnum","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/devnum"]},
"group#2de5dcf49db9f483d8ac8fb928a6c4cc5ba0d2854534db9a6726cab9d5d986a6":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12032","chunk_sha256":"8d30dcda30f167f7609e982c973c8ee66b24a6661c0843a5027209731ed00620","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":800,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"2de5dcf49db9f483d8ac8fb928a6c4cc5ba0d2854534db9a6726cab9d5d986a6","st":[57,740,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/serial","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/serial","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/serial"]},
"group#71089b8fd5a7c08bd35dde88956825a432936792f33d010112e217f08d692022":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1818","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":640,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"71089b8fd5a7c08bd35dde88956825a432936792f33d010112e217f08d692022","st":[72,580,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/uid"]},
"group#b0fbb65aeb89ad57f47580c5c69a5d55abb5a26ca9094732bc7ec2d59f4422b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0fbb65aeb89ad57f47580c5c69a5d55abb5a26ca9094732bc7ec2d59f4422b3","st":[24,420,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/gid"]},
"group#ab1a6a69a62dcc813ab80514691f53fd295080c5797563aacc2bed0044397599":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ab1a6a69a62dcc813ab80514691f53fd295080c5797563aacc2bed0044397599","st":[66,510,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/mode"]},
"group#54689064a3bfe9f840c69e6f97c094ef603ceac53d0827d3e8c7eee19ea35889":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54689064a3bfe9f840c69e6f97c094ef603ceac53d0827d3e8c7eee19ea35889","st":[70,410,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/required"]},
"group#7af2eb8dbe152c120bfe683d8e59ee01811e5694a61ec276572361c4dfd3ef22":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7af2eb8dbe152c120bfe683d8e59ee01811e5694a61ec276572361c4dfd3ef22","st":[19,1000,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/gputype","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/gputype","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/gputype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/gputype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/gputype"]},
"group#55139f25eccbfe96d497420ecf2cc3e01505719f7af256d0866e9752b012fbf1":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2632","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"55139f25eccbfe96d497420ecf2cc3e01505719f7af256d0866e9752b012fbf1","st":[57,810,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/id","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/id","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/id"]},
"group#1997cc251d3ab323abd552c702dd69bb3d5441840bd2799ac4d677a34a87a47b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1997cc251d3ab323abd552c702dd69bb3d5441840bd2799ac4d677a34a87a47b","st":[57,710,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/pci"]},
"group#6b62c95f1d431eda2cfc1957e1f748a6618bd76a7cb2e96cd69246c8e798ac82":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6b62c95f1d431eda2cfc1957e1f748a6618bd76a7cb2e96cd69246c8e798ac82","st":[57,500,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/vendorid"]},
"group#b6fc5b432f6e2fba151426e56b915a47605988b6e507c2dda0c735791d7d5e03":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6fc5b432f6e2fba151426e56b915a47605988b6e507c2dda0c735791d7d5e03","st":[24,550,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/productid"]},
"group#828d2d723e078956482e0026e69ccd4e8683392493269210d4c7c32597dc6a27":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"828d2d723e078956482e0026e69ccd4e8683392493269210d4c7c32597dc6a27","st":[72,700,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/uid"]},
"group#1d9861d6554699e9fbd5792b5061216040e7cb4f3fc8fe930958a5d0665df71b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d9861d6554699e9fbd5792b5061216040e7cb4f3fc8fe930958a5d0665df71b","st":[24,400,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/gid"]},
"group#b0d6a3b162ef0a596075e70f93f4cf96b1775e3028b744a955df9d20098efa4e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b0d6a3b162ef0a596075e70f93f4cf96b1775e3028b744a955df9d20098efa4e","st":[66,440,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mode"]},
"group#bd910943e377afd6915847c3044ca9ca5eebeaa52eb4612bcb2a86bd6cf291c9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bd910943e377afd6915847c3044ca9ca5eebeaa52eb4612bcb2a86bd6cf291c9","st":[57,850,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mdev","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mdev","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mdev"]},
"group#cdf5bc45ad8d213fafc1c12843a0fa14cb02afebb6dae9927d28a723551219f6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdf5bc45ad8d213fafc1c12843a0fa14cb02afebb6dae9927d28a723551219f6","st":[29,250,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.ci","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.ci","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.ci"]},
"group#64f92df62a1696bb84d33910d9b5c71cbbd20fe50b86b4c16de47e1c929a6edc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64f92df62a1696bb84d33910d9b5c71cbbd20fe50b86b4c16de47e1c929a6edc","st":[29,240,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.gi","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.gi","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.gi"]},
"group#ac6b6ec577d5537b85bfa09a88e7164b6c975e8158dc7c1f6d6ee4f75c40d751":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_639","chunk_sha256":"e9e965f22fd7684a8a69c375b1e112fc7ccd300d85bf54162aa332b43d30619c","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"ac6b6ec577d5537b85bfa09a88e7164b6c975e8158dc7c1f6d6ee4f75c40d751","st":[74,650,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.uuid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.uuid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.uuid"]},
"group#a5994dce437dd09b27e00697386a0f94c56f2a15ec1bfbfc681134b171859093":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a5994dce437dd09b27e00697386a0f94c56f2a15ec1bfbfc681134b171859093","st":[19,1000,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/nictype","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/nictype","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/nictype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/nictype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/nictype"]},
"group#56fcf5533dc7a914a528f9414ea0a46b633c317a4ba7166f17fa16ae4d32bba7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"56fcf5533dc7a914a528f9414ea0a46b633c317a4ba7166f17fa16ae4d32bba7","st":[57,770,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/parent","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/parent","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/parent"]},
"group#a40a06571fd2ba6eeac4f3427c464855031a980c531b5bde2c3ee0c14cfe91da":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a40a06571fd2ba6eeac4f3427c464855031a980c531b5bde2c3ee0c14cfe91da","st":[57,730,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/name","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/name","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/name"]},
"group#48b9159487d32bf4261b92d3f3f173c17ff6ce7a822e3a2538ba7e792d5fa02f":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1785","chunk_sha256":"9a5160e9568334e3e3a4b42f6464ce53631d4a8fb3c162af2181d8f5915bc4f9","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"48b9159487d32bf4261b92d3f3f173c17ff6ce7a822e3a2538ba7e792d5fa02f","st":[34,900,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/hwaddr","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/hwaddr","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/hwaddr"]},
"group#7958d6bfdf7d8e9b813f29cf18e7d053a224a4c0091994b96eca149bc829e56a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7958d6bfdf7d8e9b813f29cf18e7d053a224a4c0091994b96eca149bc829e56a","st":[62,550,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/mtu","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/mtu","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/mtu"]},
"group#1d0237136810e517dff2bae46e0ac179ff0858e1ee085659ecce8fb07cbccf41":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4634","chunk_sha256":"2df5cd214f3543daf8d7275b8acd358ac8345a034515d4e6c04d8d8c068bf591","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"1d0237136810e517dff2bae46e0ac179ff0858e1ee085659ecce8fb07cbccf41","st":[71,810,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/connect","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/connect","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/connect","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/connect","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/connect"]},
"group#1b85c3f01d05f00e84cb924a2f75c6ea02177daf2154fa8c22af497c503fc09a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b85c3f01d05f00e84cb924a2f75c6ea02177daf2154fa8c22af497c503fc09a","st":[71,730,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/listen","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/listen","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/listen","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/listen","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/listen"]},
"group#304ca22e7d7a2f2470fd3a09ba2788617c717675d38c71047273c5f1ac6668c9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"304ca22e7d7a2f2470fd3a09ba2788617c717675d38c71047273c5f1ac6668c9","st":[66,430,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/bind","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/bind","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/bind","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/bind","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/bind"]},
"group#806f0596d91226709c986d52bf047f444833e535e88e32c0637b22881ea0c85f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"806f0596d91226709c986d52bf047f444833e535e88e32c0637b22881ea0c85f","st":[66,430,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/nat","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/nat","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/nat"]},
"group#ef18c17934027ea94c85df3930a5afb156cec5bc9dda43bab38f87e568f55760":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ef18c17934027ea94c85df3930a5afb156cec5bc9dda43bab38f87e568f55760","st":[66,500,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/proxy_protocol","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/proxy_protocol","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/proxy_protocol"]},
"group#44df9b4c496818ae92c2a6092294bfc03b28a325be92057ed48dd3cc45a885cc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44df9b4c496818ae92c2a6092294bfc03b28a325be92057ed48dd3cc45a885cc","st":[72,800,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/uid"]},
"group#612ac26db40950c4ee2c741d64b25f5460e866054d8cf533f534c26173e98d9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"612ac26db40950c4ee2c741d64b25f5460e866054d8cf533f534c26173e98d9b","st":[70,390,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/gid"]},
"group#2b4e13586ca57b72c2abad94f391e862cdf6e4e1598e5fd980b6c6238671bb68":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2b4e13586ca57b72c2abad94f391e862cdf6e4e1598e5fd980b6c6238671bb68","st":[70,580,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/mode"]},
"group#5d384c4489a4f461904cfb0a3c9a8960819f055f73e3f24c52acb10a64c9f5b3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d384c4489a4f461904cfb0a3c9a8960819f055f73e3f24c52acb10a64c9f5b3","st":[72,820,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/security.uid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/security.uid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/security.uid"]},
"group#d6c05df3afe8856f0114ed5a9d4cd5519107a95f39763e5fde2f457f3387df0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6c05df3afe8856f0114ed5a9d4cd5519107a95f39763e5fde2f457f3387df0a","st":[24,330,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/security.gid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/security.gid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/security.gid"]},
"group#90d92fb76b8139bd95c0729152332c6a66a9874ccbedc200beffe72cb74ecfad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90d92fb76b8139bd95c0729152332c6a66a9874ccbedc200beffe72cb74ecfad","st":[24,470,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/vendorid"]},
"group#275293db34e8e6ea05bf84d16e01911a8b96a9ed0419fb64bc5ae052e042f100":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"275293db34e8e6ea05bf84d16e01911a8b96a9ed0419fb64bc5ae052e042f100","st":[24,490,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/productid"]},
"group#77f4cb21ceb1460a5b859310c241668b8e99de90bdf1406bed7c0dac24c75ce0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77f4cb21ceb1460a5b859310c241668b8e99de90bdf1406bed7c0dac24c75ce0","st":[57,440,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/pci"]},
"group#8bf357c0b50b68fbd67eba992abe7e86366becac9ea9e5c37138edb13395d951":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8bf357c0b50b68fbd67eba992abe7e86366becac9ea9e5c37138edb13395d951","st":[72,760,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/uid"]},
"group#e04312b55eb617420f9b0cd09c28d847a17d2d3ed1e925e8ea4e7ac49a554948":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e04312b55eb617420f9b0cd09c28d847a17d2d3ed1e925e8ea4e7ac49a554948","st":[70,350,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/gid"]},
"group#10aacc16ec9a2f9ab19774f89db2d4a7ba2ec7e1fb4492032b2866a5f5f8157e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"10aacc16ec9a2f9ab19774f89db2d4a7ba2ec7e1fb4492032b2866a5f5f8157e","st":[70,560,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/mode"]},
"group#9036c29040f633839b49118f6b076199f1c354e8ff359071db17eb99a58b335d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9036c29040f633839b49118f6b076199f1c354e8ff359071db17eb99a58b335d","st":[70,640,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/required"]},
"group#9a49faba8e5b92bb18f16f9229c03475efa89e51d936015398196e87a0dc9a18":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11723","chunk_sha256":"a43cf6f1d8e7041d174e480d5615e993dadfe8d25fff0f331a22aa5154ddcd4c","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"9a49faba8e5b92bb18f16f9229c03475efa89e51d936015398196e87a0dc9a18","st":[22,1000,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/TpmDevice/properties/path","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/path","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/path"]},
"group#957646c5a40e365f0fcfd2a89e099e37b59496d629b107002000afbcf425a46a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"957646c5a40e365f0fcfd2a89e099e37b59496d629b107002000afbcf425a46a","st":[22,1000,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice/properties/pathrm","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice/properties/pathrm","method_input:update_device#/methods/update_device/args/$defs/TpmDevice/properties/pathrm","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/pathrm","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/pathrm"]},
"group#d47da5c1f4201dce9b5393bc8417468a9e166f5334cec1925639e285c0ac5586":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d47da5c1f4201dce9b5393bc8417468a9e166f5334cec1925639e285c0ac5586","st":[57,760,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice/properties/address","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice/properties/address","method_input:update_device#/methods/update_device/args/$defs/PciDevice/properties/address","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/address","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/address"]},
"group#9f4a7ff920ce2d317e25cd4efaff481c549a54ff7f1ca6dad0295bc07d1c9abe":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_60","chunk_sha256":"116c7cce223a7a884f424c307284a2e3a9d14d0b0faf12a8c40dd5ea2a5c8766","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9f4a7ff920ce2d317e25cd4efaff481c549a54ff7f1ca6dad0295bc07d1c9abe","st":[70,580,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice/properties/firmware","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice/properties/firmware","method_input:update_device#/methods/update_device/args/$defs/PciDevice/properties/firmware"]},
"group#763a6d5edf6cf43469d095da63f6c77df018535fcac8ac52cf3baa186871c3d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"763a6d5edf6cf43469d095da63f6c77df018535fcac8ac52cf3baa186871c3d8","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/instances"]},
"group#b14cca69d967cb48db2d2b1dc4917ab4d77382fdd7604cba0fc53a32490cd7fe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,980],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b14cca69d967cb48db2d2b1dc4917ab4d77382fdd7604cba0fc53a32490cd7fe","st":[3,770,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array"]},
"group#6765f2eeefabf8c560cc207334fab27678ebd32014e5d59cc58b327f0433177c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[70,930],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6765f2eeefabf8c560cc207334fab27678ebd32014e5d59cc58b327f0433177c","st":[66,720,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config/field_type/map"]},
"group#dc54ce956ae030572376c2bab6bba46fc2dc9205075195ef9957b90068e96e25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[40,960],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc54ce956ae030572376c2bab6bba46fc2dc9205075195ef9957b90068e96e25","st":[5,900,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config/field_type/map/@key"]},
"group#08c4347e69c13eaacf54fdedccc8a10b5f2f4df5f7ea8ac4d32f6778fe36310e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"08c4347e69c13eaacf54fdedccc8a10b5f2f4df5f7ea8ac4d32f6778fe36310e","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array"]},
"group#a7cf5fc8224a6f0bb3b4cd7a4e99c46ba7d73c3553cae08df17998f6e7e53d0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a7cf5fc8224a6f0bb3b4cd7a4e99c46ba7d73c3553cae08df17998f6e7e53d0d","st":[58,490,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0"]},
"group#4e31c50d4fb2c5e88ab425dbdff2bac65d62339c57e45132f927fdc1b10a2fed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4e31c50d4fb2c5e88ab425dbdff2bac65d62339c57e45132f927fdc1b10a2fed","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/acceleration"]},
"group#2894654a0f34168ce9e1aa3692c4efc7c8051706cf4fbaed4120f9d7e05fb873":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2894654a0f34168ce9e1aa3692c4efc7c8051706cf4fbaed4120f9d7e05fb873","st":[30,310,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/boot.priority"]},
"group#5c558789f973d311e4e5df2994b4ef6ec0db535cb445453164511e7c5f3312b9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c558789f973d311e4e5df2994b4ef6ec0db535cb445453164511e7c5f3312b9","st":[1,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/connected"]},
"group#30520a62a53a60b922abdb6a3603167f4bcfabad5b802d63e9c83e858477bd0f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"30520a62a53a60b922abdb6a3603167f4bcfabad5b802d63e9c83e858477bd0f","st":[1,630,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/gvrp"]},
"group#13b8b63dd322b77c736471704d2c74464f44145f262b98664991fc499afe9746":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"13b8b63dd322b77c736471704d2c74464f44145f262b98664991fc499afe9746","st":[28,930,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/host_name"]},
"group#1b99bdf8494c707b894ceb626e52d85776d0d9fcafdc711f228655cf0f975dc3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1b99bdf8494c707b894ceb626e52d85776d0d9fcafdc711f228655cf0f975dc3","st":[34,960,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/hwaddr"]},
"group#2ccb9c25c1302786dbc2731cac27a7977735a754e56570dc777c1f3088b82b99":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2ccb9c25c1302786dbc2731cac27a7977735a754e56570dc777c1f3088b82b99","st":[66,460,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/io.bus"]},
"group#4c69e7dbc03ca7043490353892afc1deecdbc9a0778289744edcf5181db8e06b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[370,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c69e7dbc03ca7043490353892afc1deecdbc9a0778289744edcf5181db8e06b","st":[31,960,1],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.address"]},
"group#5e0170cdcf43bc89453bc67899f60e737804f84fec7751300535df08f9f4ea38":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5e0170cdcf43bc89453bc67899f60e737804f84fec7751300535df08f9f4ea38","st":[31,990,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.gateway"]},
"group#d37aca7a676582f55434124993f34d33fada2fc4b458f2aa342c23b2297bafcc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[280,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d37aca7a676582f55434124993f34d33fada2fc4b458f2aa342c23b2297bafcc","st":[31,770,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_address"]},
"group#33e70bc169af934bea44f413e2b310cfcb4c826558ee15f63c1e50221e69f62b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33e70bc169af934bea44f413e2b310cfcb4c826558ee15f63c1e50221e69f62b","st":[70,500,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_tables"]},
"group#aa7def578072e853db7bb34e53b122dec56d1f141a130ed903f7b4ebdab6f1f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aa7def578072e853db7bb34e53b122dec56d1f141a130ed903f7b4ebdab6f1f1","st":[39,360,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.routes"]},
"group#d8fe2b9d141984db0fa655082f5ab8f2b4dd12b24710b2e555fdeb455bca2baf":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_baa9c5ddd43e21cbf29d395f_structured-v3_21","chunk_sha256":"eb1204018c0f3825c417af2a229183ff082bd8ddcfae7da48737ff0b06049a06","source_sha256":"fab2956552a748c651335beb9cd6b43e3a6035abe33c783e0e887c71a4ad71d1","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/rules/rev4/ssp.sch","version_id":"ver_baa9c5ddd43e21cbf29d395f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d8fe2b9d141984db0fa655082f5ab8f2b4dd12b24710b2e555fdeb455bca2baf","st":[31,960,1],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.address"]},
"group#1e07c70a0eabb6a81330bf02afb5ac2d8b852aa667fa1d4fd5eb590068b3d3a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1e07c70a0eabb6a81330bf02afb5ac2d8b852aa667fa1d4fd5eb590068b3d3a4","st":[31,990,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.gateway"]},
"group#5d286e223ebcdde44b579267b999335ec440da7c2a6474bd19f9da92c7355ab5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5d286e223ebcdde44b579267b999335ec440da7c2a6474bd19f9da92c7355ab5","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.routes"]},
"group#aa345b02f0b8236c535cc57a0090e180eebe4dad7a9e46ecc33662376909bf7c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aa345b02f0b8236c535cc57a0090e180eebe4dad7a9e46ecc33662376909bf7c","st":[36,500,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.egress"]},
"group#c3a858cf0f0b7a1fa7a1020bb1a914feea5949c0ee9ec9a5a229f9f75c8e5d98":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c3a858cf0f0b7a1fa7a1020bb1a914feea5949c0ee9ec9a5a229f9f75c8e5d98","st":[36,520,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.ingress"]},
"group#0e577a6b363081ad8c5e22c131cc9aa730a067a6066010065d5446810ee861b0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0e577a6b363081ad8c5e22c131cc9aa730a067a6066010065d5446810ee861b0","st":[36,560,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.max"]},
"group#a58ede06504367314cbf03879482a891b1bcdc07bf80ed03830a4540431201d5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a58ede06504367314cbf03879482a891b1bcdc07bf80ed03830a4540431201d5","st":[41,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.priority"]},
"group#6c648e5c68470b3ce7be204cc75fddf628c01c6ade5cbf9d5a41c973f9c808c9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6c648e5c68470b3ce7be204cc75fddf628c01c6ade5cbf9d5a41c973f9c808c9","st":[66,490,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/mode"]},
"group#f03da9a52dacc69055cd70f4c62808b130f8abf2cae3ea0ce6eeee6cd4305167":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f03da9a52dacc69055cd70f4c62808b130f8abf2cae3ea0ce6eeee6cd4305167","st":[62,730,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/mtu"]},
"group#825a3a1b05fa9ced5c64b7e1335821f2c5ca93ed749bc5e88cad63526b8ec8c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"825a3a1b05fa9ced5c64b7e1335821f2c5ca93ed749bc5e88cad63526b8ec8c5","st":[66,410,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/name"]},
"group#a90f19087f55cdfe784e89ae710c8c57d5413e23deaab1e45614cde765b475eb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a90f19087f55cdfe784e89ae710c8c57d5413e23deaab1e45614cde765b475eb","st":[57,590,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/network"]},
"group#d404b4bf76b16ea9c77a8ce98f6f020f1dbd8b3845d9001237e8cbed2e370f7d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d404b4bf76b16ea9c77a8ce98f6f020f1dbd8b3845d9001237e8cbed2e370f7d","st":[57,380,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/parent"]},
"group#00c9a886cca9d372ed6e78e7aa25d139db76aabdee27c0ed502648f276ac5f76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00c9a886cca9d372ed6e78e7aa25d139db76aabdee27c0ed502648f276ac5f76","st":[57,540,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/pci"]},
"group#bdf0d9683e3c7ba6accf51b9066bbe7abdaffb35b84f7b0cd6ec2fbd30bb77cd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bdf0d9683e3c7ba6accf51b9066bbe7abdaffb35b84f7b0cd6ec2fbd30bb77cd","st":[24,720,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/productid"]},
"group#e796b508216c8551f988dd8bff339d1f102c4d2f4d9ad909b80067d7f8496837":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e796b508216c8551f988dd8bff339d1f102c4d2f4d9ad909b80067d7f8496837","st":[8,460,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/queue.tx.length"]},
"group#ea5c0860ecda7ecc7db6a9857975be99879cc82d59da0915245c4e63c8966a58":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ea5c0860ecda7ecc7db6a9857975be99879cc82d59da0915245c4e63c8966a58","st":[66,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.acls"]},
"group#bae233a4e1327bc85e7bb40416f18041c6d56d71c5001453b82f0a62d02107e7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bae233a4e1327bc85e7bb40416f18041c6d56d71c5001453b82f0a62d02107e7","st":[1,520,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv4_filtering"]},
"group#b8b9ac0055362030b368319ee771754976b6ba3d4783c1959da02f40678f685d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b8b9ac0055362030b368319ee771754976b6ba3d4783c1959da02f40678f685d","st":[1,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv6_filtering"]},
"group#cc1ecd62fd33ca4ca68dd7b5007a413f628f601c55ea124b20b45cfba637c1e2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cc1ecd62fd33ca4ca68dd7b5007a413f628f601c55ea124b20b45cfba637c1e2","st":[1,720,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.mac_filtering"]},
"group#12f46703a5fb2c225c3a1b7138e9dbed88437089449fcde1ebd4523dcbf82cbf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"12f46703a5fb2c225c3a1b7138e9dbed88437089449fcde1ebd4523dcbf82cbf","st":[1,570,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.port_isolation"]},
"group#b1c187e33f8d77262fe59eabc12b52f9d7ff58fc5d411a338e9867e47574e21b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1c187e33f8d77262fe59eabc12b52f9d7ff58fc5d411a338e9867e47574e21b","st":[19,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/type"]},
"group#d5e8d35f97a1a11306d7e6f7de26a9b6598578e0a1f747689d5c500d64ca82e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5e8d35f97a1a11306d7e6f7de26a9b6598578e0a1f747689d5c500d64ca82e8","st":[24,600,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vendorid"]},
"group#697168a43be9a2716bc1b4cf1ad8a776b8834991aa4cafaaf713c14e96261e98":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"697168a43be9a2716bc1b4cf1ad8a776b8834991aa4cafaaf713c14e96261e98","st":[70,270,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vlan"]},
"group#ae01d8cdbde911ed30794f12daf04e81581323c3391b1ad6bcb8b2307ed70e85":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ae01d8cdbde911ed30794f12daf04e81581323c3391b1ad6bcb8b2307ed70e85","st":[1,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vlan.tagged"]},
"group#fbd0263823ff49a6d3ba87fffa9a26a8ba9ce37a6ff64062dbd8ae17e6ffe5d1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fbd0263823ff49a6d3ba87fffa9a26a8ba9ce37a6ff64062dbd8ae17e6ffe5d1","st":[57,600,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vrf"]},
"group#3f329d9ce7625c8b7068ce2fd375ae4717a63dc88ee5c441035ee35b495c26d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3f329d9ce7625c8b7068ce2fd375ae4717a63dc88ee5c441035ee35b495c26d5","st":[58,660,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1"]},
"group#84e7de78c4fcc71cec0bb3e143e0d5841d1d1bcc4aae5ba04f2bacf68248fcbc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"84e7de78c4fcc71cec0bb3e143e0d5841d1d1bcc4aae5ba04f2bacf68248fcbc","st":[29,410,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/boot.priority"]},
"group#183ce229dca573593d761e825ad1ef432a04d43e33c80853e9d3c0d81e360930":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"183ce229dca573593d761e825ad1ef432a04d43e33c80853e9d3c0d81e360930","st":[57,450,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/ceph.cluster_name"]},
"group#09ce6234f2193edebd8b19268fd4204a6ada7bef72136e15c64770b459f6c331":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[310,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09ce6234f2193edebd8b19268fd4204a6ada7bef72136e15c64770b459f6c331","st":[73,770,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/ceph.user_name"]},
"group#e51b348b54554ec5ac09c3c4c3adbe0355c1d4018960e28507cc7442bab934ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e51b348b54554ec5ac09c3c4c3adbe0355c1d4018960e28507cc7442bab934ed","st":[66,500,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/io.bus"]},
"group#a92fdebb597ce27e6e3273acc0371253ea88a67650563a01b2dd48038ac69be8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a92fdebb597ce27e6e3273acc0371253ea88a67650563a01b2dd48038ac69be8","st":[66,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/io.cache"]},
"group#58526d77b0d5a3ced30a0bf592209e063e761ceba8f774634c0963b896fc7b61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"58526d77b0d5a3ced30a0bf592209e063e761ceba8f774634c0963b896fc7b61","st":[62,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.max"]},
"group#6c8fef2a3ea4e3418102ce03824844fe02d27dc6190d514d9bed53c0f19120a7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c8fef2a3ea4e3418102ce03824844fe02d27dc6190d514d9bed53c0f19120a7","st":[62,410,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.read"]},
"group#63f4889d4e652e1c68ebc7e2dd71167b2d3a96b0e55c9a94472a79123ab88413":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63f4889d4e652e1c68ebc7e2dd71167b2d3a96b0e55c9a94472a79123ab88413","st":[62,710,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.write"]},
"group#3af74a9aeaad54298d478d9f99311b42d89524a69fb66ff90cd156cec9390a2e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[30,970],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3af74a9aeaad54298d478d9f99311b42d89524a69fb66ff90cd156cec9390a2e","st":[22,960,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/path"]},
"group#bcd912b97ee12a1ebc90268a857d122eb2dced70a76abdccc4a4a16f78dff9ac":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcd912b97ee12a1ebc90268a857d122eb2dced70a76abdccc4a4a16f78dff9ac","st":[57,830,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/pool"]},
"group#b03b3d91ee24227cdb8335b87b4a3935eee0e07f4b01bf9487b2eb34d21b597a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b03b3d91ee24227cdb8335b87b4a3935eee0e07f4b01bf9487b2eb34d21b597a","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/propagation"]},
"group#388c00981c4cb99f619023fb8e0fd4fff78541721804a50b0f694b08b4fd20c2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"388c00981c4cb99f619023fb8e0fd4fff78541721804a50b0f694b08b4fd20c2","st":[66,560,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/raw.mount.options"]},
"group#9fa5c603db426edc90944db6bdce876a98d78c0e046f651268381518fc804886":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9fa5c603db426edc90944db6bdce876a98d78c0e046f651268381518fc804886","st":[1,880,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/readonly"]},
"group#bf39b5da9076056a5768f776f72d2a74e1c468d52b62ebe397eb4c190b3b4af9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bf39b5da9076056a5768f776f72d2a74e1c468d52b62ebe397eb4c190b3b4af9","st":[1,880,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/recursive"]},
"group#87e4e28464e0b0161230ae22e4ab7cc034b1b696e6a203f7f06d89d043b1d8c2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"87e4e28464e0b0161230ae22e4ab7cc034b1b696e6a203f7f06d89d043b1d8c2","st":[1,880,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/required"]},
"group#3499445654c5e1360a64d877e2e2693a1be70f6c3fb394f251967fe1248038bd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3499445654c5e1360a64d877e2e2693a1be70f6c3fb394f251967fe1248038bd","st":[1,590,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/shift"]},
"group#3520e621d5d392cfeebff945f85bc24965378a04d2f4e3ae09e0a0a1529e100e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3520e621d5d392cfeebff945f85bc24965378a04d2f4e3ae09e0a0a1529e100e","st":[62,980,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/size"]},
"group#6a49864edee6346240b2001a45f65f78b5fe1affda284494da279bc0f6ba6fb1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6a49864edee6346240b2001a45f65f78b5fe1affda284494da279bc0f6ba6fb1","st":[62,980,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/size.state"]},
"group#bf50e5d6c5bdb54595756ceac235e69fbbecdd4d9bd990e740849f7f41f46571":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf50e5d6c5bdb54595756ceac235e69fbbecdd4d9bd990e740849f7f41f46571","st":[22,300,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/source"]},
"group#c7888e447dcf71014d985f017d11eef22bad8c3e90ddc693b40c811cb7eec152":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7888e447dcf71014d985f017d11eef22bad8c3e90ddc693b40c811cb7eec152","st":[19,990,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/type"]},
"group#676b319b6fe7bd639d69d8e51f537179b2372087d3368b6b2c9a50d07d0c52ee":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"676b319b6fe7bd639d69d8e51f537179b2372087d3368b6b2c9a50d07d0c52ee","st":[57,750,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/wwn"]},
"group#4aba11c0bdbe766e5947ec4e4a45fe6f311a390f7bc57e75b3fcced1247af7a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4aba11c0bdbe766e5947ec4e4a45fe6f311a390f7bc57e75b3fcced1247af7a3","st":[65,820,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10"]},
"group#8fdfaf9bce9fbcb989b0be912e0615fa3d715065accb6effed27d0e851c06b6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[60,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fdfaf9bce9fbcb989b0be912e0615fa3d715065accb6effed27d0e851c06b6a","st":[76,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/firmware"]},
"group#1068a5fc4cc8715bc99f508749891b17e1fb4c040aa2024c594e74480f665b59":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1068a5fc4cc8715bc99f508749891b17e1fb4c040aa2024c594e74480f665b59","st":[19,990,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/type"]},
"group#a718f5d4fbae9ab4aba3ae770347b159ad533ca010dbbaab8fbc26d93a8027f0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a718f5d4fbae9ab4aba3ae770347b159ad533ca010dbbaab8fbc26d93a8027f0","st":[65,760,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/11"]},
"group#8247d84ae51fbff3f389bb3a31067147a5bbfa2e30a4b2180556374bc1ed4d2c":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_51bbe785b2ad7aa5ac3087e7_structured-v3_3","chunk_sha256":"37fc7a2d98959d949c67fb5e8620a871bfde8c730604f6db5711aa018e2a3b20","source_sha256":"36c920396bcadbb6d764bbf0dc3c9f464830912aed8f3b189120463bc679bc2b","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/content/rev5/resources/xml/fedramp_values.xml","version_id":"ver_51bbe785b2ad7aa5ac3087e7"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8247d84ae51fbff3f389bb3a31067147a5bbfa2e30a4b2180556374bc1ed4d2c","st":[19,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/11/object/type"]},
"group#91eb72645c56d21f4a1c249ec4333ce6e75d543f01d9d0fe158a51d0c337aee3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,990],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"91eb72645c56d21f4a1c249ec4333ce6e75d543f01d9d0fe158a51d0c337aee3","st":[65,710,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2"]},
"group#42e5afdbf6880df6c82b33b1efdd701465a8280b25bd930967d5d5f5d86b3af9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42e5afdbf6880df6c82b33b1efdd701465a8280b25bd930967d5d5f5d86b3af9","st":[24,320,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/gid"]},
"group#5ca62ddee9c6342dd138e92e599bde433335e44be7485baabf2d8d3784c99b3a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ca62ddee9c6342dd138e92e599bde433335e44be7485baabf2d8d3784c99b3a","st":[41,300,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/major"]},
"group#0ecacd218ccaaf0b7c274e7bef66563d2b9ab0e677465b935f8da2354533a3c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ecacd218ccaaf0b7c274e7bef66563d2b9ab0e677465b935f8da2354533a3c8","st":[41,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/minor"]},
"group#ad0727bcca1482756b9f99ef4e24435051cf595e6ed8204d7cff65968a9c93fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad0727bcca1482756b9f99ef4e24435051cf595e6ed8204d7cff65968a9c93fd","st":[70,590,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/mode"]},
"group#08c770c616db5bfd006c5312b404c8fb01b036754f76002ea63f9e61d6c536e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08c770c616db5bfd006c5312b404c8fb01b036754f76002ea63f9e61d6c536e6","st":[22,890,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/path"]},
"group#1fef6dcdabc351cc889f29fa2b59fbaf491c616210abfa3cc1ae68b97c379e3a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fef6dcdabc351cc889f29fa2b59fbaf491c616210abfa3cc1ae68b97c379e3a","st":[70,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/required"]},
"group#9d5b705c192e676af4dc5c2b7ebdde6783630d594fe1779fcae87a81b2a7ead8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d5b705c192e676af4dc5c2b7ebdde6783630d594fe1779fcae87a81b2a7ead8","st":[70,320,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/source"]},
"group#d7eba4b59ac0911ebc9a8531bc599c012793147932bb72e28b87e4fc4b26df00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7eba4b59ac0911ebc9a8531bc599c012793147932bb72e28b87e4fc4b26df00","st":[19,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/type"]},
"group#8385660ea83267e2b7055b0ada67e8cdb8cefe6924d428fa64cffda08b700621":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8385660ea83267e2b7055b0ada67e8cdb8cefe6924d428fa64cffda08b700621","st":[72,570,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/uid"]},
"group#fa68ce054f9fd90916df9600a770c9e47b9bbe89f5bb5be4c2be0a347b50d4ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa68ce054f9fd90916df9600a770c9e47b9bbe89f5bb5be4c2be0a347b50d4ea","st":[65,840,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3"]},
"group#ef03a5cafb26f2817cb2009c9545cda0e1f517c153b2f411230491cf1ce17efa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,1000],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef03a5cafb26f2817cb2009c9545cda0e1f517c153b2f411230491cf1ce17efa","st":[24,550,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/gid"]},
"group#883e8bbe3d22e29dd54b70f31c7f62488cb5b2fc15fb7667488720d792163fb3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"883e8bbe3d22e29dd54b70f31c7f62488cb5b2fc15fb7667488720d792163fb3","st":[76,540,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/major"]},
"group#8eb2a5f75b176c5099c461e4092b35155a18aab34f6b8f23dbada79f164a003f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eb2a5f75b176c5099c461e4092b35155a18aab34f6b8f23dbada79f164a003f","st":[76,830,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/minor"]},
"group#f34c6510fc19abe58119f26753f969ce07a5aa4d2b31c8b939cf66d2ced4a3f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f34c6510fc19abe58119f26753f969ce07a5aa4d2b31c8b939cf66d2ced4a3f1","st":[70,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/mode"]},
"group#92467d4c6fba2bcdb8961cd20561e3d2b4069a54290e6f61b77ebd05cd71c229":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92467d4c6fba2bcdb8961cd20561e3d2b4069a54290e6f61b77ebd05cd71c229","st":[22,880,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/path"]},
"group#5d7d6018bced6104ae7b96b6828470ae537e90feaa7a5d46bc7588912667adf4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d7d6018bced6104ae7b96b6828470ae537e90feaa7a5d46bc7588912667adf4","st":[1,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/required"]},
"group#005bda82e983873956887d95b4667957b0f901cf3e0cf5eb7f846c2842f0e5d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"005bda82e983873956887d95b4667957b0f901cf3e0cf5eb7f846c2842f0e5d2","st":[70,380,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/source"]},
"group#cadca8baa1d3e27180a4d53604482b10e79dab15fe32797ec4edfd2e4ea0641b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cadca8baa1d3e27180a4d53604482b10e79dab15fe32797ec4edfd2e4ea0641b","st":[19,980,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/type"]},
"group#89e6e195b5db397161d73f6d98fdcbf86398a0e1ba5c6c3d3c37de94e3435f25":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_54","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":660,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"89e6e195b5db397161d73f6d98fdcbf86398a0e1ba5c6c3d3c37de94e3435f25","st":[72,650,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/uid"]},
"group#e76a1203d851e8cb22bc7847594817bb7f2c81d00cabe587fd26a1d3e2a33bc4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e76a1203d851e8cb22bc7847594817bb7f2c81d00cabe587fd26a1d3e2a33bc4","st":[65,790,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4"]},
"group#47b9f56bf1bf71620f187723a6030934abb85a3100936e14d60ae702bf37321b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"47b9f56bf1bf71620f187723a6030934abb85a3100936e14d60ae702bf37321b","st":[57,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/busnum"]},
"group#deb3d8b27ebd42b928cb4d08a72c3e4b760c2971d2bcf7b6d17adf17b762c793":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"deb3d8b27ebd42b928cb4d08a72c3e4b760c2971d2bcf7b6d17adf17b762c793","st":[57,670,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/devnum"]},
"group#bdf87957fce66dae448b035614db6e14cec84c1f7131f3e74b9b110f6238c2dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,1000],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bdf87957fce66dae448b035614db6e14cec84c1f7131f3e74b9b110f6238c2dd","st":[24,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/gid"]},
"group#42549920b8260bf8e48b1702e5b033a554fb654e64bae3fed9952e305fd22725":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42549920b8260bf8e48b1702e5b033a554fb654e64bae3fed9952e305fd22725","st":[70,650,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/mode"]},
"group#339c6ab7b67b176fba7aaaba9efa263ac3bb9f3882e796a800645fcd547424fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"339c6ab7b67b176fba7aaaba9efa263ac3bb9f3882e796a800645fcd547424fc","st":[57,630,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/productid"]},
"group#0d98c024630ffda70aaaebc346ab308d53d2f351c0a21fc0e638a72c4675edf9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d98c024630ffda70aaaebc346ab308d53d2f351c0a21fc0e638a72c4675edf9","st":[1,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/required"]},
"group#d86769a0d6ac0074c9b54f9c156fddb387c6820e2b91002f626f862333122de6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d86769a0d6ac0074c9b54f9c156fddb387c6820e2b91002f626f862333122de6","st":[57,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/serial"]},
"group#34222ce6ee7c5512be7f7bb506ba871f10ddd9a34779e2cb33f689983a50bdd3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34222ce6ee7c5512be7f7bb506ba871f10ddd9a34779e2cb33f689983a50bdd3","st":[19,980,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/type"]},
"group#72b060c28e227dce9d2f2cd21d7b74411530af1efca833bddf34b15e7aa125d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"72b060c28e227dce9d2f2cd21d7b74411530af1efca833bddf34b15e7aa125d0","st":[24,430,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/uid"]},
"group#6488b14c661ef6be98e6705817896a7c2fd9a4129832a4b2606e19fc80bfd8fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6488b14c661ef6be98e6705817896a7c2fd9a4129832a4b2606e19fc80bfd8fb","st":[57,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/vendorid"]},
"group#2ff3a9c6887243cd9194b33fb3eb2dc2a4adc61a807009c0629ee804f8d51674":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ff3a9c6887243cd9194b33fb3eb2dc2a4adc61a807009c0629ee804f8d51674","st":[65,750,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5"]},
"group#26a0544c203efe05a3cb3de8b5d449064a254e2ddf1c9ed0818d50b633bc60c1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26a0544c203efe05a3cb3de8b5d449064a254e2ddf1c9ed0818d50b633bc60c1","st":[24,450,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/gid"]},
"group#74850039ed3f70f5d4e4bbcc3c709dc006dd5f04341bb3376d6ada5095c5c53d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"74850039ed3f70f5d4e4bbcc3c709dc006dd5f04341bb3376d6ada5095c5c53d","st":[57,800,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/id"]},
"group#8467c71917bf5ffcc787491c5eceb7e4a06dc06a254b196c1eadce07b7e1fdb4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8467c71917bf5ffcc787491c5eceb7e4a06dc06a254b196c1eadce07b7e1fdb4","st":[57,350,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mdev"]},
"group#cf69740bfcb50e5f963f62deb966ba8bf1dd883db1639496d74d42f12c2fe4b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf69740bfcb50e5f963f62deb966ba8bf1dd883db1639496d74d42f12c2fe4b0","st":[70,220,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.ci"]},
"group#37e44e2b16e6e87bf684780af7f2fc5b6c840188e0ee3f64852a7709fa68ff2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37e44e2b16e6e87bf684780af7f2fc5b6c840188e0ee3f64852a7709fa68ff2e","st":[29,230,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.gi"]},
"group#b431e714ddbc68101fd1e998fe81fb3ecc98301045b75029a82653a9b5ebfb82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b431e714ddbc68101fd1e998fe81fb3ecc98301045b75029a82653a9b5ebfb82","st":[74,820,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.uuid"]},
"group#edb34985926416e0ce1931f483605f07737137f4709897403cb0e5cf35b42056":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"edb34985926416e0ce1931f483605f07737137f4709897403cb0e5cf35b42056","st":[66,430,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mode"]},
"group#965b8752dd37662e982657d3f5c3d4bf6ecb4521be16a4a42a858c2a1781ef7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"965b8752dd37662e982657d3f5c3d4bf6ecb4521be16a4a42a858c2a1781ef7f","st":[57,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/pci"]},
"group#9b03f9f6ad10fdb07fb62a87cbf7110f352883dc7b6e3694e444f123165f95f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b03f9f6ad10fdb07fb62a87cbf7110f352883dc7b6e3694e444f123165f95f2","st":[57,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/productid"]},
"group#b6c283811b2f033a31fb6044ad483b26d7e3c47d37c1aa481118ef952e7f31dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6c283811b2f033a31fb6044ad483b26d7e3c47d37c1aa481118ef952e7f31dc","st":[19,980,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/type"]},
"group#f4030016e31af07a59243641c0ef8c5648499d026933465e702a4f8658b69b33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,1000],"pii":[160,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f4030016e31af07a59243641c0ef8c5648499d026933465e702a4f8658b69b33","st":[24,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/uid"]},
"group#a10eaf205bc50779fcef72bed13120c4e5d4cce1a92b625ec141423b1a3d95d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a10eaf205bc50779fcef72bed13120c4e5d4cce1a92b625ec141423b1a3d95d2","st":[57,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/vendorid"]},
"group#3a55896d56c63b37ef3d18e87a6466bdb571ed2898bfc7b467a9dd2ad6999ba2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3a55896d56c63b37ef3d18e87a6466bdb571ed2898bfc7b467a9dd2ad6999ba2","st":[65,780,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6"]},
"group#8fa7163d0bbfb80707dd2ef3d11c438ef54692562b36b3ebb695e34b276207b0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fa7163d0bbfb80707dd2ef3d11c438ef54692562b36b3ebb695e34b276207b0","st":[34,990,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/hwaddr"]},
"group#9fcc7ec2e38cb2b1a16918168fb6e7664de1b54d7c99b6e996335eb3cf2040f5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fcc7ec2e38cb2b1a16918168fb6e7664de1b54d7c99b6e996335eb3cf2040f5","st":[62,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/mtu"]},
"group#2677ed858e889c7526843484388ec46fa7fa76010608886f7fecc7f522c7babd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2677ed858e889c7526843484388ec46fa7fa76010608886f7fecc7f522c7babd","st":[66,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/name"]},
"group#f538639df25d746ced78cc898be63a62559856a925711177d986f8616af630d7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f538639df25d746ced78cc898be63a62559856a925711177d986f8616af630d7","st":[57,680,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/parent"]},
"group#dd488fef54319b863278b33800e9ab7299c11689ef726a3a63755a7efb2f2475":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dd488fef54319b863278b33800e9ab7299c11689ef726a3a63755a7efb2f2475","st":[19,980,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/type"]},
"group#ca6d2f97d191909c41aa31db521c82f08925e35258e84ab839a9bc7fe0ed0688":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca6d2f97d191909c41aa31db521c82f08925e35258e84ab839a9bc7fe0ed0688","st":[65,700,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7"]},
"group#462d70d0e3c57ca8f78dff8ac1fbdcd248dff9c915a8e1357087998b12695836":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"462d70d0e3c57ca8f78dff8ac1fbdcd248dff9c915a8e1357087998b12695836","st":[24,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/gid"]},
"group#c46ead9bddf032d53781463f2d05421d4283641d095206dc0afd58fb744a478c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c46ead9bddf032d53781463f2d05421d4283641d095206dc0afd58fb744a478c","st":[66,330,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/mode"]},
"group#25a58f83d68e9ae0886c6927397bc6e4b3c5a5cd9c937502677f5b578f661112":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"25a58f83d68e9ae0886c6927397bc6e4b3c5a5cd9c937502677f5b578f661112","st":[1,370,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/nat"]},
"group#0fc48e51765851b43ed34311b9565b6c0ae67cb1cfafe49f863449f4c13b5412":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0fc48e51765851b43ed34311b9565b6c0ae67cb1cfafe49f863449f4c13b5412","st":[1,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/proxy_protocol"]},
"group#66affb787f5cdb1230319829e6c89e0467aafe03f547993c5836600da566b7db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66affb787f5cdb1230319829e6c89e0467aafe03f547993c5836600da566b7db","st":[24,500,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/security.gid"]},
"group#35fb840acb31a6cbec0d54c9dd6dcc4244d733795fb1e3f1798bab398bc8121e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,1000],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35fb840acb31a6cbec0d54c9dd6dcc4244d733795fb1e3f1798bab398bc8121e","st":[72,600,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/security.uid"]},
"group#6c8121a507d870fa00b5c6e5e3927e91028713ab0cc2f2864ce23f5d1770e3ca":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c8121a507d870fa00b5c6e5e3927e91028713ab0cc2f2864ce23f5d1770e3ca","st":[19,980,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/type"]},
"group#511f4338e5aed877ad8c912415cae410881044eb02e8fe0061dbb9118cac5086":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"511f4338e5aed877ad8c912415cae410881044eb02e8fe0061dbb9118cac5086","st":[24,650,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/uid"]},
"group#d4953218e9e433226791ef13e9af9e1cb21acca5edfb0f05e70ae1029b25a405":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d4953218e9e433226791ef13e9af9e1cb21acca5edfb0f05e70ae1029b25a405","st":[65,810,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8"]},
"group#98f895b717de5e0c6f247cd4adc34d7cdf8d11c1788ff2671d899e8a370d17e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"98f895b717de5e0c6f247cd4adc34d7cdf8d11c1788ff2671d899e8a370d17e7","st":[24,740,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/gid"]},
"group#2dba9c3ef69ec682f88384b69065fe8638aa9326d1a3bb99c9b0a21c85f8e2ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2dba9c3ef69ec682f88384b69065fe8638aa9326d1a3bb99c9b0a21c85f8e2ba","st":[70,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/mode"]},
"group#866b0dc836bcf1c1c0fec3a685a8fe64ae868534c756d38ba3cb8c87a37dd829":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"866b0dc836bcf1c1c0fec3a685a8fe64ae868534c756d38ba3cb8c87a37dd829","st":[57,360,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/pci"]},
"group#9bb379757d1927280d5cf7256d5d44d99246332915240ce43edfc93810314dc5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9bb379757d1927280d5cf7256d5d44d99246332915240ce43edfc93810314dc5","st":[57,630,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/productid"]},
"group#aebc974096ea41bf03fa5e75beab0bceab97fdc5ff3c02b41c6017d9fafe4846":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aebc974096ea41bf03fa5e75beab0bceab97fdc5ff3c02b41c6017d9fafe4846","st":[70,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/required"]},
"group#4389a83d98ca197c442355f25bedb216dcf4810b77936759402bc7b57871db87":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4389a83d98ca197c442355f25bedb216dcf4810b77936759402bc7b57871db87","st":[19,960,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/type"]},
"group#79e681363c7a6165e89cc0958df4031e44cf7f3407bef59ca0f3927f06412dd2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"79e681363c7a6165e89cc0958df4031e44cf7f3407bef59ca0f3927f06412dd2","st":[24,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/uid"]},
"group#d44e682b7d2832174a0cd7b7e6519cd4135486dfb0de6975fd3d9fe868a09682":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d44e682b7d2832174a0cd7b7e6519cd4135486dfb0de6975fd3d9fe868a09682","st":[24,450,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/vendorid"]},
"group#b556a6bc2ad3c384df018e9177d6387d8c891b0f8c1ed2a9d85c0ec527679620":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b556a6bc2ad3c384df018e9177d6387d8c891b0f8c1ed2a9d85c0ec527679620","st":[65,900,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9"]},
"group#a721d86f1dfac597fe3385756ad38e2566148b82df90536740d431cf3fbdd136":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a721d86f1dfac597fe3385756ad38e2566148b82df90536740d431cf3fbdd136","st":[19,990,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/type"]},
"group#85701a66f26298f80adf2a468b1962d7b3843c895bae74961f3057256302ccc7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[60,940],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85701a66f26298f80adf2a468b1962d7b3843c895bae74961f3057256302ccc7","st":[66,790,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config/field_type/map"]},
"group#a0c08605b4df95acad9004c79712d0ab109ce4ddbed742d4f24d510277db1645":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"structural_metadata","ip":[20,980],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0c08605b4df95acad9004c79712d0ab109ce4ddbed742d4f24d510277db1645","st":[5,930,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config/field_type/map/@key"]},
"group#efdb527bd9c15f930a6056a922c3039d6d9bf077d9e0eed3236f5774303e8292":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"efdb527bd9c15f930a6056a922c3039d6d9bf077d9e0eed3236f5774303e8292","st":[3,730,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array"]},
"group#bfb91e12a9b5ed6bb8525a32a135b525ee3ceb0397a98e93fb6419a6f6a7c8c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bfb91e12a9b5ed6bb8525a32a135b525ee3ceb0397a98e93fb6419a6f6a7c8c4","st":[65,860,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0"]},
"group#c7707d62e26f193a9626216037a60b89fe8072cbd0a26c771f172f16012bdffd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7707d62e26f193a9626216037a60b89fe8072cbd0a26c771f172f16012bdffd","st":[70,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/acceleration"]},
"group#0db9c0972e1a16c8aedfea29e43688df07544488429b1c737ec216c7655e4705":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0db9c0972e1a16c8aedfea29e43688df07544488429b1c737ec216c7655e4705","st":[29,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/boot.priority"]},
"group#bfcb90c3f79cebce4346a9329338e46243d8f0120a5014f4dc5a535fb41b9624":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfcb90c3f79cebce4346a9329338e46243d8f0120a5014f4dc5a535fb41b9624","st":[1,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/connected"]},
"group#191e5e2282a2f357bec62660d909950dd9df4a66028f780c026a4bee3a17f2a5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"191e5e2282a2f357bec62660d909950dd9df4a66028f780c026a4bee3a17f2a5","st":[1,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/gvrp"]},
"group#f5ea5295aee8dbd2679dd6654b1b92ebde61893af6ba7b499edbebd2553b5c2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f5ea5295aee8dbd2679dd6654b1b92ebde61893af6ba7b499edbebd2553b5c2d","st":[28,910,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/host_name"]},
"group#3fb238e58e904e57e0c3564791df83983f73b3ccf32179fda30ff1cde791b458":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[280,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3fb238e58e904e57e0c3564791df83983f73b3ccf32179fda30ff1cde791b458","st":[34,970,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/hwaddr"]},
"group#4dafa966be2770faeac2efa39becfcf3e23c9b92ecfe136ce6b9084c3a19415e":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1179","chunk_sha256":"cce6d6d9d362dc29230a480cd7e76105ebadb8aec1ddfe59eef80ea41d5cff35","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"4dafa966be2770faeac2efa39becfcf3e23c9b92ecfe136ce6b9084c3a19415e","st":[66,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/io.bus"]},
"group#2759caa93926d75aecac8048f33b048cffd4764b1b061a1a6d587323863a0872":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[340,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2759caa93926d75aecac8048f33b048cffd4764b1b061a1a6d587323863a0872","st":[31,960,1],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.address"]},
"group#74aee3177e18dc4adcfd75589d702890b4b050085018f436b5a20391a49b18f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"74aee3177e18dc4adcfd75589d702890b4b050085018f436b5a20391a49b18f1","st":[31,970,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.gateway"]},
"group#a99d55cac2ffbfe71493a175e1d7963cf2ec0c841b9de08e56ba44514de7bcae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[330,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a99d55cac2ffbfe71493a175e1d7963cf2ec0c841b9de08e56ba44514de7bcae","st":[31,700,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_address"]},
"group#e0b7cda76616167add20d690fc7d93f94a6d4a4f1c5ec9dfd50102304e030272":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e0b7cda76616167add20d690fc7d93f94a6d4a4f1c5ec9dfd50102304e030272","st":[66,390,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_tables"]},
"group#3d95b79a23a4c003fb5677d95d16b6b90a63e4a6c05b77073dbefd4b8f674dc6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3d95b79a23a4c003fb5677d95d16b6b90a63e4a6c05b77073dbefd4b8f674dc6","st":[66,350,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.routes"]},
"group#15116ac2b277d171227afa0ca18a024952464a485d140bae47edd551eab11aba":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15116ac2b277d171227afa0ca18a024952464a485d140bae47edd551eab11aba","st":[31,960,1],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.address"]},
"group#4a0238289c12112d53a8c49047fb97474b479096541fe7b0d3f858a1f802d0df":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4a0238289c12112d53a8c49047fb97474b479096541fe7b0d3f858a1f802d0df","st":[31,970,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.gateway"]},
"group#55a70006c220e2814fe79aa616d3d6b7f5827807759c1024bf8a6a5443b46fbf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"55a70006c220e2814fe79aa616d3d6b7f5827807759c1024bf8a6a5443b46fbf","st":[66,310,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.routes"]},
"group#70d432b3a9d122ca8b966925ee4a9327a5899e344fe0412fe1396361d810c107":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"70d432b3a9d122ca8b966925ee4a9327a5899e344fe0412fe1396361d810c107","st":[36,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.egress"]},
"group#423c95534178c682755eae7a8479d1bc8c183b3e4cbf9c0cb9cc825663b9a7fc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"423c95534178c682755eae7a8479d1bc8c183b3e4cbf9c0cb9cc825663b9a7fc","st":[36,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.ingress"]},
"group#7379f0e8b3a1ddf52fa815ca67a98202321e7547b01ebae7637a50ad2f6d21b3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7379f0e8b3a1ddf52fa815ca67a98202321e7547b01ebae7637a50ad2f6d21b3","st":[36,270,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.max"]},
"group#e8f6ed85306e775b5993883420b796eb861753f0155206a5939ec39071d23c38":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e8f6ed85306e775b5993883420b796eb861753f0155206a5939ec39071d23c38","st":[41,330,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.priority"]},
"group#7722f5905d8484b95fb72ab20aa41ea7aa1cd71ed3b0908609827efc4b31b9c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7722f5905d8484b95fb72ab20aa41ea7aa1cd71ed3b0908609827efc4b31b9c6","st":[66,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/mode"]},
"group#9bbedd6e51c7f4bfba13372d5a65650f995d2186db722c44dd0d430bdacd8a8d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bbedd6e51c7f4bfba13372d5a65650f995d2186db722c44dd0d430bdacd8a8d","st":[62,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/mtu"]},
"group#99886a34c638c5d9bba70fa3a799776b8cc22cfcaca5550bacecafa70a1e8a1c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"99886a34c638c5d9bba70fa3a799776b8cc22cfcaca5550bacecafa70a1e8a1c","st":[57,600,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/name"]},
"group#b2934d0d0bee8cc8bb7b7ea9940621eea2f098bbee3e911a43e427e4a5de8784":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2934d0d0bee8cc8bb7b7ea9940621eea2f098bbee3e911a43e427e4a5de8784","st":[57,390,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/network"]},
"group#fe536e82cbee920a23bfdc43b60f2d4e558964d568f13c03ad2ff44ca1d10fd4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe536e82cbee920a23bfdc43b60f2d4e558964d568f13c03ad2ff44ca1d10fd4","st":[70,370,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/parent"]},
"group#05b94e5092f589f9d4e73dab171a6eb8b7375fbfded2082852c042753419b1ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05b94e5092f589f9d4e73dab171a6eb8b7375fbfded2082852c042753419b1ab","st":[57,650,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/pci"]},
"group#957350cf912d4162b4d3bd380aac8d62299a5b479124b1ea729032873ad0e509":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"957350cf912d4162b4d3bd380aac8d62299a5b479124b1ea729032873ad0e509","st":[24,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/productid"]},
"group#1e10166f57b78c6bad85715a85e3ca5499c60758286f424aa55b94d2101f96b2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e10166f57b78c6bad85715a85e3ca5499c60758286f424aa55b94d2101f96b2","st":[8,350,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/queue.tx.length"]},
"group#3a4f2b00a900e95fc12fc75f3e112702f437402aec4077f0a1566cac4f9af06f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a4f2b00a900e95fc12fc75f3e112702f437402aec4077f0a1566cac4f9af06f","st":[66,450,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.acls"]},
"group#a0a179f58ad3397ab54b49e83135265b0d6fb575c3dbc768c59a113e350837f4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a0a179f58ad3397ab54b49e83135265b0d6fb575c3dbc768c59a113e350837f4","st":[1,360,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv4_filtering"]},
"group#93bc2dec56f586f361e8913d6d66e17efc6681e04df83e4dbf13e3fbcddcf52c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"93bc2dec56f586f361e8913d6d66e17efc6681e04df83e4dbf13e3fbcddcf52c","st":[1,460,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv6_filtering"]},
"group#4c263a2d9e8b601b6bb846cdaa22e0d79084f85519a17d28d5a92fa309ab3c48":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c263a2d9e8b601b6bb846cdaa22e0d79084f85519a17d28d5a92fa309ab3c48","st":[1,730,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.mac_filtering"]},
"group#1035387b1f349b204094064ee61e0ab97db7f9dc047bfb3cba1a073e93304bf5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1035387b1f349b204094064ee61e0ab97db7f9dc047bfb3cba1a073e93304bf5","st":[1,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.port_isolation"]},
"group#5c4e6e67d659d0c35c8344a17e563e191c6d366ea150b0c25c55bdbcdececff9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c4e6e67d659d0c35c8344a17e563e191c6d366ea150b0c25c55bdbcdececff9","st":[19,990,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/type"]},
"group#51c1254ae10ca1cc37c7a1a8d19a3551875325d979202cba1038455b93a62d7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51c1254ae10ca1cc37c7a1a8d19a3551875325d979202cba1038455b93a62d7a","st":[24,530,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vendorid"]},
"group#2544e11dc056a78a869df44128522be8161f67b04d7bf6195c276581e65bb0c3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2544e11dc056a78a869df44128522be8161f67b04d7bf6195c276581e65bb0c3","st":[66,190,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vlan"]},
"group#395d3bc3979a66250dc438fa4063292f8d13df0870c1c72b73a1bc8028c355ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"395d3bc3979a66250dc438fa4063292f8d13df0870c1c72b73a1bc8028c355ed","st":[1,300,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vlan.tagged"]},
"group#13e5ad2e776f2cf734866e6fc75225a5a7d9511dbac48573d248a4b091527296":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"13e5ad2e776f2cf734866e6fc75225a5a7d9511dbac48573d248a4b091527296","st":[57,470,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vrf"]},
"group#8e16cb27603966dfb463001079bb15dd6d3d2e7563d65739cac30dc3d33bc46d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8e16cb27603966dfb463001079bb15dd6d3d2e7563d65739cac30dc3d33bc46d","st":[65,750,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1"]},
"group#54d9e374f6689b29399569b24b9b50c022cb58ef7be72b0ad3fdd522417ab68d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"54d9e374f6689b29399569b24b9b50c022cb58ef7be72b0ad3fdd522417ab68d","st":[29,360,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/boot.priority"]},
"group#6852de4da5238b295cc7e747e6e4be4ee8cca311fcbe17000d611792d7192f87":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6852de4da5238b295cc7e747e6e4be4ee8cca311fcbe17000d611792d7192f87","st":[66,370,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/ceph.cluster_name"]},
"group#a49835a26db822d89a3e17b23d77cda3bb0ed6befa2ee78c1d233e37cedc1044":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"a49835a26db822d89a3e17b23d77cda3bb0ed6befa2ee78c1d233e37cedc1044","st":[73,890,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/ceph.user_name"]},
"group#9139c6eea061e6d2bc013b0981006c519d675320e29cfdae304449418abffe7f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9139c6eea061e6d2bc013b0981006c519d675320e29cfdae304449418abffe7f","st":[66,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/io.bus"]},
"group#23711ecaa76bd08b751e0f9734c0d41efab289f8472b67a3c02e41f0b036cfe5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"23711ecaa76bd08b751e0f9734c0d41efab289f8472b67a3c02e41f0b036cfe5","st":[66,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/io.cache"]},
"group#a408fe73463636ad11f71e3f575bd51dc9c7ef3be281958a9bcaf406b69cdef7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a408fe73463636ad11f71e3f575bd51dc9c7ef3be281958a9bcaf406b69cdef7","st":[62,400,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.max"]},
"group#6e165421cc96416062d34428488404a67f50addfcd1a42b062a73beb68c8f638":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6e165421cc96416062d34428488404a67f50addfcd1a42b062a73beb68c8f638","st":[36,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.read"]},
"group#0b57d0fdf75d901788d131c6db40c2e2fda632a4a0c43dffd7d9865fa09245df":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0b57d0fdf75d901788d131c6db40c2e2fda632a4a0c43dffd7d9865fa09245df","st":[62,470,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.write"]},
"group#8f17b363b6c4b5c8f97c3b05a8d4da39a4b4454dc95fc0c90425b6fab2b0f483":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8f17b363b6c4b5c8f97c3b05a8d4da39a4b4454dc95fc0c90425b6fab2b0f483","st":[22,930,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/path"]},
"group#9a6ee0792c733e6663684f96c98fef38b649e21f6a091a74b516c5d2dbceb564":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9a6ee0792c733e6663684f96c98fef38b649e21f6a091a74b516c5d2dbceb564","st":[57,700,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/pool"]},
"group#d6824137c9df67c7bef649bf622c0756a88309ce944dd44195932700a3ac82b6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d6824137c9df67c7bef649bf622c0756a88309ce944dd44195932700a3ac82b6","st":[66,660,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/propagation"]},
"group#926252505007c2565791b464e02bbe65d43b6f5e22f4b737e11a027b66bfe3c4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"926252505007c2565791b464e02bbe65d43b6f5e22f4b737e11a027b66bfe3c4","st":[66,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/raw.mount.options"]},
"group#448bcd9641c34368274004101a413b585f0249f7c5b69de84bb720da43316a97":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"448bcd9641c34368274004101a413b585f0249f7c5b69de84bb720da43316a97","st":[1,820,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/readonly"]},
"group#02255fe69e8270af14ea951cb1ad6dc1f87884286651aee8ebea1cb6bd74d823":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02255fe69e8270af14ea951cb1ad6dc1f87884286651aee8ebea1cb6bd74d823","st":[70,390,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/recursive"]},
"group#326f2ef5643006b5ce49b8945f6fcf7c2981814289f8d07c56c910ebb42bef95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"326f2ef5643006b5ce49b8945f6fcf7c2981814289f8d07c56c910ebb42bef95","st":[70,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/required"]},
"group#275ead64fc93ac3ff8179df6106935c4fa93e2c375c6b199986443304d2be02e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"275ead64fc93ac3ff8179df6106935c4fa93e2c375c6b199986443304d2be02e","st":[70,590,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/shift"]},
"group#2b67ed41a943e1d59992d87c00ed030f20a4b84f30b5a821b1c8b836709a45a6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b67ed41a943e1d59992d87c00ed030f20a4b84f30b5a821b1c8b836709a45a6","st":[62,1000,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/size"]},
"group#d54621952a01c1db63359570d3a2b42b34ad4a6bb53a6ebe0653c01f79d18538":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d54621952a01c1db63359570d3a2b42b34ad4a6bb53a6ebe0653c01f79d18538","st":[62,950,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/size.state"]},
"group#f0d776ac96033ff28c2dc6ea182cf34147f314e0c40ae59f56321fb889f0427f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0d776ac96033ff28c2dc6ea182cf34147f314e0c40ae59f56321fb889f0427f","st":[70,330,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/source"]},
"group#eb020f35d8b61089cf21159619d59a1b463095097c4f70e5d335c99cdbf3c3fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb020f35d8b61089cf21159619d59a1b463095097c4f70e5d335c99cdbf3c3fe","st":[19,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/type"]},
"group#2256a87495eac8473987cb064f6de547a85a766c7df564007de6b16b77d4cfb6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2256a87495eac8473987cb064f6de547a85a766c7df564007de6b16b77d4cfb6","st":[57,800,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/wwn"]},
"group#6f8eac8bac0fbc0f8f9d1b2c25486ce7b4f3d15e96dfa423f256276b901e8e61":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6f8eac8bac0fbc0f8f9d1b2c25486ce7b4f3d15e96dfa423f256276b901e8e61","st":[65,760,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10"]},
"group#d7e4262cc429a20801e2cc89b68aff2d28d496c6f82dd90fd27ecf87dc865758":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[60,950],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7e4262cc429a20801e2cc89b68aff2d28d496c6f82dd90fd27ecf87dc865758","st":[76,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/firmware"]},
"group#84e5530edc681618077c918562c9724c86b3efad037aa8be9d800b01bf2e0e6f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84e5530edc681618077c918562c9724c86b3efad037aa8be9d800b01bf2e0e6f","st":[19,1000,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/type"]},
"group#541185914e89f386cb3e4b28593fc9324d83659c2d2b41910accdb49c01ec557":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"541185914e89f386cb3e4b28593fc9324d83659c2d2b41910accdb49c01ec557","st":[65,740,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/11"]},
"group#2e1aa2df976b6ac85c279dd9688b1fa58215b08df98200d95e16eaa000c54f79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e1aa2df976b6ac85c279dd9688b1fa58215b08df98200d95e16eaa000c54f79","st":[19,1000,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/11/object/type"]},
"group#e3a9eeacb9763bfb0b4c5561d15d09c51c2dd33126ec7085b9666f297a8efe69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3a9eeacb9763bfb0b4c5561d15d09c51c2dd33126ec7085b9666f297a8efe69","st":[65,750,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2"]},
"group#66d63b1a060936f4eccbbd7fb809d3a05d0ddc872d97f9d6b8dd89c910324b02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66d63b1a060936f4eccbbd7fb809d3a05d0ddc872d97f9d6b8dd89c910324b02","st":[24,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/gid"]},
"group#635a4610859a33bed02911f1df2e4d6532abdee6551597a33287a1fd3eaa4fa5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"635a4610859a33bed02911f1df2e4d6532abdee6551597a33287a1fd3eaa4fa5","st":[41,320,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/major"]},
"group#2c26cd4d49aed228cfafad5b272e4a5ecd77d81e652615ae4d4ad82fcc8662a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c26cd4d49aed228cfafad5b272e4a5ecd77d81e652615ae4d4ad82fcc8662a6","st":[29,410,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/minor"]},
"group#c243323787b0510a8aeb68454b0855de43c776552d70a996416c07160cc309de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c243323787b0510a8aeb68454b0855de43c776552d70a996416c07160cc309de","st":[70,520,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/mode"]},
"group#63e8a3fb528ab853477f24398e318591019bd2ce6cb698c6ae0684da6a5fa199":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63e8a3fb528ab853477f24398e318591019bd2ce6cb698c6ae0684da6a5fa199","st":[22,870,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/path"]},
"group#4fd1cbe6fd4cfe525f06c06dfa7abf1527a406f7ac4a3b24d2557b0a355515cd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fd1cbe6fd4cfe525f06c06dfa7abf1527a406f7ac4a3b24d2557b0a355515cd","st":[1,350,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/required"]},
"group#5d675fd2821ad26693b752921813e3c5e6bd7c8038cfdb3cdbb3fa365ac6b488":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d675fd2821ad26693b752921813e3c5e6bd7c8038cfdb3cdbb3fa365ac6b488","st":[22,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/source"]},
"group#4b54eb4b5d7505ae1defc8db73d60daf4f84d5b71244e228a46b2f8a71e21f47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b54eb4b5d7505ae1defc8db73d60daf4f84d5b71244e228a46b2f8a71e21f47","st":[19,1000,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/type"]},
"group#9479ce62889a09d0088a0601e2af3a1364104d33e77c8cbe0e34e7fec0cc5ee3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9479ce62889a09d0088a0601e2af3a1364104d33e77c8cbe0e34e7fec0cc5ee3","st":[72,830,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/uid"]},
"group#34119a7835fcb831018f54b312b49b9f0a8996ff0866a1f737526bda2ebab52b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34119a7835fcb831018f54b312b49b9f0a8996ff0866a1f737526bda2ebab52b","st":[65,770,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3"]},
"group#94c603f3840c08e610c0298531fa3ba5ca1ff5ac538c5d268620646532409ed2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"94c603f3840c08e610c0298531fa3ba5ca1ff5ac538c5d268620646532409ed2","st":[24,550,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/gid"]},
"group#30f83a797538affbb3abe198baac94f0012f0cb567678bf872c1421eece43d17":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30f83a797538affbb3abe198baac94f0012f0cb567678bf872c1421eece43d17","st":[41,370,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/major"]},
"group#da8d8c099bd8d8ada754c585dd23f47c84c258cacfbc3b499764826426dea865":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da8d8c099bd8d8ada754c585dd23f47c84c258cacfbc3b499764826426dea865","st":[29,310,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/minor"]},
"group#a02d5967504761f1830259d5460e2610f42dab14feb61372fc005a4f35fdeaba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a02d5967504761f1830259d5460e2610f42dab14feb61372fc005a4f35fdeaba","st":[70,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/mode"]},
"group#9ff6a042d64c932a48054a436c38af7f122d10da29d92c0e1db9ddb135383d22":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ff6a042d64c932a48054a436c38af7f122d10da29d92c0e1db9ddb135383d22","st":[22,960,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/path"]},
"group#9b0682f99efbbc5fa124d9338c202845827a80df047daa6527a8a566ceffe48b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b0682f99efbbc5fa124d9338c202845827a80df047daa6527a8a566ceffe48b","st":[70,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/required"]},
"group#5c2fe3e8dac052fd5c2dbddc5a93af0804ce42c11b6c26a3413c58f4466f105b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c2fe3e8dac052fd5c2dbddc5a93af0804ce42c11b6c26a3413c58f4466f105b","st":[70,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/source"]},
"group#ce5094b90a3a06f9b24297ba77270a56db0d2e781d85b2135c3be8959b6d025b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce5094b90a3a06f9b24297ba77270a56db0d2e781d85b2135c3be8959b6d025b","st":[19,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/type"]},
"group#7f2cf4407ee033d5a3e358e34fd9ca25bbe931936d50f5b420a13d70b15290af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[20,990],"pii":[80,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7f2cf4407ee033d5a3e358e34fd9ca25bbe931936d50f5b420a13d70b15290af","st":[72,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/uid"]},
"group#0b671f54d898a029a2c22d891223316117267941014e1e1838ab1316468f54bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b671f54d898a029a2c22d891223316117267941014e1e1838ab1316468f54bd","st":[65,580,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4"]},
"group#d82771972a65b5a272606dfba3871bce84b5062bc03f4e61e87c1f1cf09aff10":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d82771972a65b5a272606dfba3871bce84b5062bc03f4e61e87c1f1cf09aff10","st":[57,690,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/busnum"]},
"group#52d0894a18bfacab3fb47a35d4dfdf3b2d0448f8fbc6d8f40a495f3fe47fb7a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"52d0894a18bfacab3fb47a35d4dfdf3b2d0448f8fbc6d8f40a495f3fe47fb7a4","st":[57,780,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/devnum"]},
"group#c4e2dd907b9519d19e69fc5ae0d34a6fba526a650736057c3e1dc9f784b34e2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c4e2dd907b9519d19e69fc5ae0d34a6fba526a650736057c3e1dc9f784b34e2d","st":[24,460,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/gid"]},
"group#1de63fe3930c47ff2d8a652a86045706b5b0d6331146dba445566eae9c5adeba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1de63fe3930c47ff2d8a652a86045706b5b0d6331146dba445566eae9c5adeba","st":[70,720,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/mode"]},
"group#1084281195f1c22ab9958b3052598d518db91eca4f9f7efbd1c444952b57477d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1084281195f1c22ab9958b3052598d518db91eca4f9f7efbd1c444952b57477d","st":[57,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/productid"]},
"group#8723a15ce6b6c98f270b5ac246fd4781787197556cef0b71746e2a33e7aac6ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8723a15ce6b6c98f270b5ac246fd4781787197556cef0b71746e2a33e7aac6ac","st":[70,560,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/required"]},
"group#d7aee5109d33a30e22888a116bc57eab55c9d4bfb9da0726f4f7eaf1728e68f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d7aee5109d33a30e22888a116bc57eab55c9d4bfb9da0726f4f7eaf1728e68f9","st":[57,760,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/serial"]},
"group#f5a3f97dd14634d723b698264813b953b496c039977440d61082cb5aa7c98f89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5a3f97dd14634d723b698264813b953b496c039977440d61082cb5aa7c98f89","st":[19,990,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/type"]},
"group#6fc3eb9011b3a0ebca50afefce1460e25c372fae62c27637678e55e8f027de5f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6fc3eb9011b3a0ebca50afefce1460e25c372fae62c27637678e55e8f027de5f","st":[57,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/uid"]},
"group#fca89d6b688ef8971e248ba798b08500fa9e3c4a86f3c3dce8266090a13544ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fca89d6b688ef8971e248ba798b08500fa9e3c4a86f3c3dce8266090a13544ce","st":[57,540,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/vendorid"]},
"group#7a31b644d82210e2adfdb769cc2a2018ef50db4b647611d8defab872d8734b35":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a31b644d82210e2adfdb769cc2a2018ef50db4b647611d8defab872d8734b35","st":[65,620,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5"]},
"group#e8de9cab76348e40b533e6674435d238150455be1019777460511c33dc482876":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8de9cab76348e40b533e6674435d238150455be1019777460511c33dc482876","st":[24,410,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/gid"]},
"group#7289d3d4e9014e629bd51d6ed75da31724df17d8149f8148b62e6958de71da1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7289d3d4e9014e629bd51d6ed75da31724df17d8149f8148b62e6958de71da1e","st":[57,800,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/id"]},
"group#afd0b650a87e85b101eb517e4d4043141835935ff9722c74ccb4d84adbef63bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"afd0b650a87e85b101eb517e4d4043141835935ff9722c74ccb4d84adbef63bc","st":[57,760,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mdev"]},
"group#971af761f6c9ae12b0e8a59d83229fa5331c6f52af61ed4960eb7f72545aeff2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"971af761f6c9ae12b0e8a59d83229fa5331c6f52af61ed4960eb7f72545aeff2","st":[29,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.ci"]},
"group#78159108b81923ccfdc10da68847af74075c17a301c4d38fe2abce3c07748835":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78159108b81923ccfdc10da68847af74075c17a301c4d38fe2abce3c07748835","st":[29,320,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.gi"]},
"group#050683a4fdec4b41bff6e46dd68e9d40c2e50122a0523e4fd13f5e5e45621128":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"050683a4fdec4b41bff6e46dd68e9d40c2e50122a0523e4fd13f5e5e45621128","st":[74,660,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.uuid"]},
"group#39f39d2a6a1277fd3c8084ff1734faa4fe31798a15155d66adf4de58afc4f9bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39f39d2a6a1277fd3c8084ff1734faa4fe31798a15155d66adf4de58afc4f9bb","st":[70,490,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mode"]},
"group#4411c1c293113eca2954db8047bb9d9eb350ab942ecfa82dc6ac2a6ac5219cb9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4411c1c293113eca2954db8047bb9d9eb350ab942ecfa82dc6ac2a6ac5219cb9","st":[57,720,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/pci"]},
"group#12265d2f78bf8a399e98fa11556dfe81b8f9842eba55585a97963f0da339583b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12265d2f78bf8a399e98fa11556dfe81b8f9842eba55585a97963f0da339583b","st":[57,490,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/productid"]},
"group#6c064c9d0c2f739a1946bd0c0f0134fdfe50dc13b21d8dd1044d804e7e2393b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c064c9d0c2f739a1946bd0c0f0134fdfe50dc13b21d8dd1044d804e7e2393b8","st":[19,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/type"]},
"group#d170f1f4821876b3316de2c29977d61c9ab52db1d6b6044eb2550400c0764e34":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d170f1f4821876b3316de2c29977d61c9ab52db1d6b6044eb2550400c0764e34","st":[72,520,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/uid"]},
"group#94c6f3760e31eac8168d4f06b12b9e5768d19043a1eddf083761b3408640ff3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94c6f3760e31eac8168d4f06b12b9e5768d19043a1eddf083761b3408640ff3c","st":[24,520,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/vendorid"]},
"group#78409d54f0d5bf1a4a68c8b7329e0a4e2573e4cbc4f6b16ec178f5369a0bb051":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"78409d54f0d5bf1a4a68c8b7329e0a4e2573e4cbc4f6b16ec178f5369a0bb051","st":[65,850,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6"]},
"group#8ea9cb1eb40a8c18d59da9303a12860fc039ee7f44a0eb44a908eab9af35430d":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_631","chunk_sha256":"2db60a89088f9ea75387bb5adf2bbad1135d5f40f1f6d045f2bd5c554a449591","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"8ea9cb1eb40a8c18d59da9303a12860fc039ee7f44a0eb44a908eab9af35430d","st":[34,970,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/hwaddr"]},
"group#5abe41ce67d9184bec0e688ee2106a1481431aaea4ef2e63cf7b129af0596439":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5abe41ce67d9184bec0e688ee2106a1481431aaea4ef2e63cf7b129af0596439","st":[62,640,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/mtu"]},
"group#5ae59b7ab61de1d86ae057180294ed346ce61852a0b74aad3f22ad329929e967":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ae59b7ab61de1d86ae057180294ed346ce61852a0b74aad3f22ad329929e967","st":[66,340,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/name"]},
"group#626062afefe86fb3b02733023427a790403b47a0d42de2c1b4d9cb061c77e481":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"626062afefe86fb3b02733023427a790403b47a0d42de2c1b4d9cb061c77e481","st":[57,780,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/parent"]},
"group#a43054e2e4508a1adc41399bf7294be09fba1d6ffd9ed6b0cf705c2be8e1b2c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a43054e2e4508a1adc41399bf7294be09fba1d6ffd9ed6b0cf705c2be8e1b2c2","st":[19,1000,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/type"]},
"group#03279a65ce401b9baf836c465094785833122922620e224c84cdfaa47b4c685e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"03279a65ce401b9baf836c465094785833122922620e224c84cdfaa47b4c685e","st":[65,920,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7"]},
"group#c9c4ad9a05877961d61f8885786516463617d42e697422845e8021667b52aec8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9c4ad9a05877961d61f8885786516463617d42e697422845e8021667b52aec8","st":[24,480,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/gid"]},
"group#19b45bf4f4f492460b7739a9fbf42d573c0d8467f6fec1f96cb7b7c0d36b12a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"19b45bf4f4f492460b7739a9fbf42d573c0d8467f6fec1f96cb7b7c0d36b12a2","st":[70,310,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/mode"]},
"group#f955308b5b1420eed729871a83e5fbc13b9b778002b72df7214105562611ce8d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f955308b5b1420eed729871a83e5fbc13b9b778002b72df7214105562611ce8d","st":[1,510,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/nat"]},
"group#530aa282583028ee0c3a832c83b96b2ab80fc12aec298d3d59180e8818af5c11":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"530aa282583028ee0c3a832c83b96b2ab80fc12aec298d3d59180e8818af5c11","st":[1,580,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/proxy_protocol"]},
"group#7a8dac02d66542a22266376dd668233c427a9d735b571b7da7e796356e153351":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a8dac02d66542a22266376dd668233c427a9d735b571b7da7e796356e153351","st":[24,450,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/security.gid"]},
"group#48dd46f90c459003ead01905b8b6e006f5ac49707815cd1009f6ad4269040db4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[260,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48dd46f90c459003ead01905b8b6e006f5ac49707815cd1009f6ad4269040db4","st":[72,930,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/security.uid"]},
"group#ea80feff938237494bf340b4b47227615f4a4cf158f19b5959d3749f348c578c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea80feff938237494bf340b4b47227615f4a4cf158f19b5959d3749f348c578c","st":[19,1000,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/type"]},
"group#2092c6ee8749bf0c359114052663e6003e89381f8fe675d173846646afd80151":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2092c6ee8749bf0c359114052663e6003e89381f8fe675d173846646afd80151","st":[72,710,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/uid"]},
"group#253a947c3b780dea5825f1ac0dbc15658798524a75ced905b459271f03ab0431":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"253a947c3b780dea5825f1ac0dbc15658798524a75ced905b459271f03ab0431","st":[65,820,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8"]},
"group#50de8038ea02604161b20036b932365963e86e4936947237a7605abcd0e42d52":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50de8038ea02604161b20036b932365963e86e4936947237a7605abcd0e42d52","st":[24,430,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/gid"]},
"group#4e4b2b03c8e3f0899c71bcfd58beb90ce0e95e509bc4f30bd89e5f0f0d194253":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4e4b2b03c8e3f0899c71bcfd58beb90ce0e95e509bc4f30bd89e5f0f0d194253","st":[70,390,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/mode"]},
"group#0491943cf918b08a6acf178285077dc2ab81fc5d876dfc42742cd69a86e1d8b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0491943cf918b08a6acf178285077dc2ab81fc5d876dfc42742cd69a86e1d8b3","st":[57,500,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/pci"]},
"group#96744566750c85dc74782638b9b4d7768e19b9110fc7dd9437cf72fd61cedc60":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96744566750c85dc74782638b9b4d7768e19b9110fc7dd9437cf72fd61cedc60","st":[24,530,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/productid"]},
"group#e29ab08bb68eb4872e33fc220440eda7ab9cfc44a21f94fde3aa90cb7ba5c86f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e29ab08bb68eb4872e33fc220440eda7ab9cfc44a21f94fde3aa90cb7ba5c86f","st":[1,420,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/required"]},
"group#f5a3c8b189cac4336dc188ab711cef49b40ced03f7bd2a20487a459acbd0feb6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5a3c8b189cac4336dc188ab711cef49b40ced03f7bd2a20487a459acbd0feb6","st":[19,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/type"]},
"group#e67ac97a947f08af30d193e844b4942b383d52bf66b92f98a77d303178ec49a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,1000],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e67ac97a947f08af30d193e844b4942b383d52bf66b92f98a77d303178ec49a3","st":[24,470,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/uid"]},
"group#dfab076161533ee99bba706c68a4c4f86c45fba38eab39629418dbeefda8bcfe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"dfab076161533ee99bba706c68a4c4f86c45fba38eab39629418dbeefda8bcfe","st":[24,440,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/vendorid"]},
"group#32d3673215de227a73a25bde6de356c0c849b48851b2cec2759b5371b32cebc8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"32d3673215de227a73a25bde6de356c0c849b48851b2cec2759b5371b32cebc8","st":[65,660,3],"unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9"]},
"group#66c54aec32f33c4373151539f334ea5e98221a8c5d9ea1ee1e4893e1daf35c17":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66c54aec32f33c4373151539f334ea5e98221a8c5d9ea1ee1e4893e1daf35c17","st":[19,1000,3],"unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/type"]},
"group#e0263ef7ef41aee13ea2f5621965503a6ba6f6be51f9d6234bf9c4970f0aeffb":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e0263ef7ef41aee13ea2f5621965503a6ba6f6be51f9d6234bf9c4970f0aeffb","st":[57,490,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/name"]},
"group#060afd669d162778ffbadee908756b9439a723e4d301879ab43fc71def63eef5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"060afd669d162778ffbadee908756b9439a723e4d301879ab43fc71def63eef5","st":[3,300,3],"unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/profiles/field_type/array"]},
"group#c8a36f64e237a6cee379d18f30272719bb5d35204ce6af353a8a382ddef64a78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[50,970],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c8a36f64e237a6cee379d18f30272719bb5d35204ce6af353a8a382ddef64a78","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args"]},
"group#02c768d95c69f88f618e6b714a8e2cdbc30a715c7fd9660c64091eceb16a23de":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[50,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02c768d95c69f88f618e6b714a8e2cdbc30a715c7fd9660c64091eceb16a23de","st":[65,880,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device","method_input:create_instance#/methods/create_instance/args/$defs/Device","method_input:update_device#/methods/update_device/args/$defs/Device"]},
"group#506873d944efc9351176c6cd1bc2946e98463703ecb225edd449a561ab094d28":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11089","chunk_sha256":"16e33e344daf97305af285e1ba787d8d15c90c95013a4b6d82e55e7e7a4a292f","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":680,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"506873d944efc9351176c6cd1bc2946e98463703ecb225edd449a561ab094d28","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/0","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/0","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/0"]},
"group#1e93884763b5d63cfebcd66b866f28c7fb805bba542c04e9320b21c4ec5d57a9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e93884763b5d63cfebcd66b866f28c7fb805bba542c04e9320b21c4ec5d57a9","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/0/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/0/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/0/properties/type"]},
"group#474764e420ce2d5679998b9f0d33fd7a6627090d8838be3674f0147be97ef27d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"474764e420ce2d5679998b9f0d33fd7a6627090d8838be3674f0147be97ef27d","st":[59,1000,2],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/1","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/1","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/1"]},
"group#d880cb5c39da8986815d7fb2562688ffd5b78686630b13b31dd5114532e84f46":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d880cb5c39da8986815d7fb2562688ffd5b78686630b13b31dd5114532e84f46","st":[19,1000,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/1/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/1/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/1/properties/type"]},
"group#f3fe57f33cc9423927352fd9626b6bb7f8ab2fd630dc30097c4f21b0d5b8ac6b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3fe57f33cc9423927352fd9626b6bb7f8ab2fd630dc30097c4f21b0d5b8ac6b","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/10","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/10","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/10"]},
"group#46d8f4d03554ffcb01e165d69c09be25da7134fcdaa612a590d71b92910fcf4a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46d8f4d03554ffcb01e165d69c09be25da7134fcdaa612a590d71b92910fcf4a","st":[19,990,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/10/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/10/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/10/properties/type"]},
"group#61f2bc2c8337f6a5797dfb2a960cba0a5ff3fea0ed6772731b940d07fda0dda3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"61f2bc2c8337f6a5797dfb2a960cba0a5ff3fea0ed6772731b940d07fda0dda3","st":[65,1000,2],"unstructured":"no","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/11","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/11","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/11"]},
"group#cf8b30f47769c683f2b13778e617951e222e0c44c0719108332771673fa4d125":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf8b30f47769c683f2b13778e617951e222e0c44c0719108332771673fa4d125","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/11/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/11/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/11/properties/type"]},
"group#89368e0b7b76810912493b92b251bfb41bf38111ffa656ec96b915118f196abe":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89368e0b7b76810912493b92b251bfb41bf38111ffa656ec96b915118f196abe","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/2","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/2","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/2"]},
"group#6ac0f2fe227ce16e543de05220a021345d8e4fd85e96688388fff54cb6d32ccd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ac0f2fe227ce16e543de05220a021345d8e4fd85e96688388fff54cb6d32ccd","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/2/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/2/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/2/properties/type"]},
"group#d3053c41a3988f4b1ff4921c40541bf1dcee4a20991ab614f4a703562aba992a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3053c41a3988f4b1ff4921c40541bf1dcee4a20991ab614f4a703562aba992a","st":[59,1000,2],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/3","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/3","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/3"]},
"group#06fb17d30233da7e215790709ebbd2e0ffa1863af63937fcf5b84cc06019b87e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06fb17d30233da7e215790709ebbd2e0ffa1863af63937fcf5b84cc06019b87e","st":[19,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/3/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/3/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/3/properties/type"]},
"group#c63ff369ef9f7183d2cdb2fb47507bc41dd896bed4f57b839f6dbe0e404d18f2":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1421","chunk_sha256":"05f847afe51467dc367eb480776da7b094dd284ec79738137e52df25bf08203a","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c63ff369ef9f7183d2cdb2fb47507bc41dd896bed4f57b839f6dbe0e404d18f2","st":[59,1000,2],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/4","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/4","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/4"]},
"group#06c8dcae238f6da96d2f09350bfae70100e8fa78eeb876c6f1c818188ddfd77b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06c8dcae238f6da96d2f09350bfae70100e8fa78eeb876c6f1c818188ddfd77b","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/4/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/4/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/4/properties/type"]},
"group#52b089038a4805db6187c448e2e060bd277bbb99707c7bb6873077b248546f47":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52b089038a4805db6187c448e2e060bd277bbb99707c7bb6873077b248546f47","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/5","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/5","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/5"]},
"group#1344915075d8e7e8e6352cab30a603aacfced4a98cf0f09a7c4b3e8ed55451d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1344915075d8e7e8e6352cab30a603aacfced4a98cf0f09a7c4b3e8ed55451d4","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/5/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/5/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/5/properties/type"]},
"group#d2f465395fa8dff2dccdb5427d851abe47f578b7da80e51861fe4f887f491d8d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2f465395fa8dff2dccdb5427d851abe47f578b7da80e51861fe4f887f491d8d","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/6","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/6","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/6"]},
"group#7c44dccca2872ff6b24702d2fd010327d7cbd3b48f693f983b28b4631a62f489":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c44dccca2872ff6b24702d2fd010327d7cbd3b48f693f983b28b4631a62f489","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/6/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/6/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/6/properties/type"]},
"group#eae776ce59733a2895b9c0beb63e5344c9d75f8a82564116382deb8725a83011":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1419","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"eae776ce59733a2895b9c0beb63e5344c9d75f8a82564116382deb8725a83011","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/7","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/7","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/7"]},
"group#1d3899744fff49c261d781490503ccd2007f32065be5dc59f2a5df24a7b1e11e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d3899744fff49c261d781490503ccd2007f32065be5dc59f2a5df24a7b1e11e","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/7/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/7/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/7/properties/type"]},
"group#d60b2795db3fb80441015cb57d2e7756c942b6d708de17dcbf6640284f91d95b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d60b2795db3fb80441015cb57d2e7756c942b6d708de17dcbf6640284f91d95b","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/8","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/8","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/8"]},
"group#6ed8a3719aebc91ba73dc2b7854f308925940ce94402df7e600d404a73cc0511":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ed8a3719aebc91ba73dc2b7854f308925940ce94402df7e600d404a73cc0511","st":[19,990,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/8/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/8/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/8/properties/type"]},
"group#235513212d06b1effbb12a81529d8ae75e1dabe376d767b8a62c03ecaf893c00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"235513212d06b1effbb12a81529d8ae75e1dabe376d767b8a62c03ecaf893c00","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/9","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/9","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/9"]},
"group#61ae0415032b4c88d71ea29a0381d065679973b65940090d703ea7e7cafd2c22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61ae0415032b4c88d71ea29a0381d065679973b65940090d703ea7e7cafd2c22","st":[19,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/9/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/9/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/9/properties/type"]},
"group#17c04854ddc21a7c02027a02f1637e50789b13beda0df4e9113c971ddb2091e7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"17c04854ddc21a7c02027a02f1637e50789b13beda0df4e9113c971ddb2091e7","st":[65,980,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice","method_input:update_device#/methods/update_device/args/$defs/DiskDevice"]},
"group#ecce0b7c3cd37458580856c75244e5b4f24eb09a1f4e46afe11862aebef29bd6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecce0b7c3cd37458580856c75244e5b4f24eb09a1f4e46afe11862aebef29bd6","st":[65,970,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice","method_input:update_device#/methods/update_device/args/$defs/GpuDevice"]},
"group#db9f40ed4af721a1eb24153be3725fc749de2b156d3eceba77c448618cc0adcc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db9f40ed4af721a1eb24153be3725fc749de2b156d3eceba77c448618cc0adcc","st":[65,970,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice"]},
"group#03b6990c8ec14177cd8f955b771e956db3f605466320b12db99d3060f41779f4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03b6990c8ec14177cd8f955b771e956db3f605466320b12db99d3060f41779f4","st":[65,970,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice","method_input:update_device#/methods/update_device/args/$defs/NicDevice"]},
"group#a4556dbc4740e1cb34775cfbf25772abf5e53dfae7c6dd6b6b42cd552dd100fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a4556dbc4740e1cb34775cfbf25772abf5e53dfae7c6dd6b6b42cd552dd100fd","st":[65,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice","method_input:update_device#/methods/update_device/args/$defs/PciDevice"]},
"group#e3940059e8e6d5a5bf01d5f8eaa5bb31462de36549332c0b1633da42fb23e184":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3940059e8e6d5a5bf01d5f8eaa5bb31462de36549332c0b1633da42fb23e184","st":[65,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice"]},
"group#811700e4dca152f8998efd57ebfc4b77d17080c1edb8b981c7ae7b3996d4045b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"811700e4dca152f8998efd57ebfc4b77d17080c1edb8b981c7ae7b3996d4045b","st":[65,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice","method_input:update_device#/methods/update_device/args/$defs/TpmDevice"]},
"group#fcf8f43a30a4830dc9394c0f02a157185db62d9e75f12121624bf483306c1667":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcf8f43a30a4830dc9394c0f02a157185db62d9e75f12121624bf483306c1667","st":[65,980,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice","method_input:update_device#/methods/update_device/args/$defs/UnixDevice"]},
"group#70503cb6a495124d9182b2cc550be91062efadf45bc9d66d8b96e9821e8e411d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70503cb6a495124d9182b2cc550be91062efadf45bc9d66d8b96e9821e8e411d","st":[65,970,3],"unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice"]},
"group#c680e8a50bc1d6747dbc23ecbb1ae652c8dba51b6dbfa12afa2af06533244d09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c680e8a50bc1d6747dbc23ecbb1ae652c8dba51b6dbfa12afa2af06533244d09","st":[65,970,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice","method_input:update_device#/methods/update_device/args/$defs/UsbDevice"]},
"group#aa0530bb60a5f385587bcc96f045959d9dd7c149294f19d79f79d2c5de9a49de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa0530bb60a5f385587bcc96f045959d9dd7c149294f19d79f79d2c5de9a49de","st":[59,620,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/device"]},
"group#c9cd55e5dff3b818b24408c857d282073ee292fcc0aa47db4b7724bf3c58ae06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9cd55e5dff3b818b24408c857d282073ee292fcc0aa47db4b7724bf3c58ae06","st":[57,770,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/device_name"]},
"group#8fce134b2dd1a9b775c729ee2e87cb9e7720924bcd2f0e805eceb4d126562f1c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fce134b2dd1a9b775c729ee2e87cb9e7720924bcd2f0e805eceb4d126562f1c","st":[57,750,3],"unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/instance_name"]},
"group#2fc1e02bae2dd1324d7bc6708e58be21c36dd875f9d8448c9e7fd0ed6d776756":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2fc1e02bae2dd1324d7bc6708e58be21c36dd875f9d8448c9e7fd0ed6d776756","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns"]},
"group#df8ac5983acdba58893cd0e2b5f8df5ebf97742b3430a2fbdb7e680129025b70":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"df8ac5983acdba58893cd0e2b5f8df5ebf97742b3430a2fbdb7e680129025b70","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_device#/methods/add_device/returns/properties/changed"]},
"group#d0e2fec7d5679ac64f20f6efddbd8f558637ba478a2d8baa4dfc393ca7ac61e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0e2fec7d5679ac64f20f6efddbd8f558637ba478a2d8baa4dfc393ca7ac61e4","st":[57,740,3],"unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/device_name"]},
"group#bdda4335e96b1d10e6795dc6f742152f61a1405dfdf5e324eb88f4998033cfad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bdda4335e96b1d10e6795dc6f742152f61a1405dfdf5e324eb88f4998033cfad","st":[57,680,3],"unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/instance_name"]},
"group#235e748fa01e2a6fc969767590dd933dc3d12ee57bf3bfde672cd446d0fab15c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"arbitrary_content","ip":[30,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"235e748fa01e2a6fc969767590dd933dc3d12ee57bf3bfde672cd446d0fab15c","st":[6,930,3],"unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/response"]},
"group#26d7577e18fc77047fcb677a631fddb86d3daf06b42399d0cffabea51d9b5e5b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"26d7577e18fc77047fcb677a631fddb86d3daf06b42399d0cffabea51d9b5e5b","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args"]},
"group#941e9983834b417071657bfafcf39e8c2ff9eac11b80239def1f2afe30f6118b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"941e9983834b417071657bfafcf39e8c2ff9eac11b80239def1f2afe30f6118b","st":[65,1000,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice"]},
"group#57230e1ee6fe82f2e18c05562cd868ea7ee5c693bd6d1d23a11fc0e8c332022d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57230e1ee6fe82f2e18c05562cd868ea7ee5c693bd6d1d23a11fc0e8c332022d","st":[58,1000,2],"unstructured":"no","targets":["method_input:create_instance#/methods/create_instance/args/additionalProperties"]},
"group#660f15334119df30d792306a8985fdff9371d46902f30f93d7e312cab70a6e83":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c65e0a452fd7407e03ac48fc_structured-v3_75","chunk_sha256":"02ac7782d3b2849f66198dbb512120af2858b89094289bc7d7fd8b5b6cf457ea","source_sha256":"1741492ee076bc7eee19f5091908673014e049839449e1429de0fb279a2279b3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/catalog.cleaned.json","version_id":"ver_c65e0a452fd7407e03ac48fc"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":820,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"660f15334119df30d792306a8985fdff9371d46902f30f93d7e312cab70a6e83","st":[66,690,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/config/additionalProperties"]},
"group#370acd3e837924f5664b4a6c72deee259912fb02f1a49f77bf8d2f70485e150a":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1823","chunk_sha256":"e3c33a0b431d678bf62ebcb020e48e9b3eea85862f3b9c6459e74d3b33251682","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"370acd3e837924f5664b4a6c72deee259912fb02f1a49f77bf8d2f70485e150a","st":[59,1000,2],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/devices/items"]},
"group#f5446f377e2e9329082416a3ab0c288feb41a2c5b600bb9be376713c3e4fb48e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5446f377e2e9329082416a3ab0c288feb41a2c5b600bb9be376713c3e4fb48e","st":[66,460,3],"unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/profiles/items"]},
"group#a816359c3c5a081ef6ab665a2aea208239028ee4b1b27921faf19057640a9ce8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a816359c3c5a081ef6ab665a2aea208239028ee4b1b27921faf19057640a9ce8","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create_instance#/methods/create_instance/returns"]},
"group#79fecc38618a71495d1f1c334d79b65782206f51ac973b64985e56a3787b9d5d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2512","chunk_sha256":"c68874696e980ae11fa340966f1ccc5f68cb74df5ace19eb27c6e26bd0665a12","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":530,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"79fecc38618a71495d1f1c334d79b65782206f51ac973b64985e56a3787b9d5d","st":[3,1000,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/changes"]},
"group#0512fe55bea40520a17554e23a1f757dc2befa73b91d3b92a50e5a07059a1a10":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[30,970],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0512fe55bea40520a17554e23a1f757dc2befa73b91d3b92a50e5a07059a1a10","st":[66,810,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/changes/items"]},
"group#754ac7aa84984caca2848db1b59eca8f62b01741fcb78a102604e279f204a4b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"754ac7aa84984caca2848db1b59eca8f62b01741fcb78a102604e279f204a4b9","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_instance#/methods/create_instance/returns/properties/created"]},
"group#29ccd2926336996f13bcaa553e1f69e1be45287cc0a2608b9b73e95f63dcc463":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"29ccd2926336996f13bcaa553e1f69e1be45287cc0a2608b9b73e95f63dcc463","st":[57,850,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/name"]},
"group#4d76521ba15c9b38eb9b2ec8704a7a4537e2b034c7be68642a64ec575d5551d9":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":760,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"4d76521ba15c9b38eb9b2ec8704a7a4537e2b034c7be68642a64ec575d5551d9","st":[74,710,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/native_uuid"]},
"group#192855aced7d349991498ef1aa9c0fe4a57ab395db16f2cee3809752cae335bf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"192855aced7d349991498ef1aa9c0fe4a57ab395db16f2cee3809752cae335bf","st":[24,670,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/operation_id"]},
"group#8371af337b75f8f53724283dd9b1d297620d7aaa929635e8123832b1c11c0299":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8371af337b75f8f53724283dd9b1d297620d7aaa929635e8123832b1c11c0299","st":[64,970,3],"unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/phase"]},
"group#f2dd33056b55103f41e487f3bd868125dd77f7e5c0910d42b8d7f24a9cd2d03c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2dd33056b55103f41e487f3bd868125dd77f7e5c0910d42b8d7f24a9cd2d03c","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_instance#/methods/create_instance/returns/properties/replayed"]},
"group#7621acebd0f143f06b4afdf3a3c37bb2cdf56fe7adc720d4fc7f371fd0c43cd5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7621acebd0f143f06b4afdf3a3c37bb2cdf56fe7adc720d4fc7f371fd0c43cd5","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_instance#/methods/delete_instance/args"]},
"group#7ac8ada66068d848b582040ff8c2ec2f04b15f043039c9f5b56c58adb2fd46fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ac8ada66068d848b582040ff8c2ec2f04b15f043039c9f5b56c58adb2fd46fb","st":[57,840,3],"unstructured":"yes","targets":["method_input:delete_instance#/methods/delete_instance/args/properties/name"]},
"group#3669606b080f36f681053d8ebb00caba3d629952836a6bdbacab57fabe9ea55f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3669606b080f36f681053d8ebb00caba3d629952836a6bdbacab57fabe9ea55f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns"]},
"group#0361f0f76cb6db9b82e1dc5bc41d1e8e17fd3762cf9d2a717712edd237334754":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0361f0f76cb6db9b82e1dc5bc41d1e8e17fd3762cf9d2a717712edd237334754","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/deleted"]},
"group#5b429564a74a884b05fed87939db3a47f8555c5be8214e01f00cf64cfdb34c0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b429564a74a884b05fed87939db3a47f8555c5be8214e01f00cf64cfdb34c0c","st":[57,770,3],"unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/name"]},
"group#439dca3ff9cb9435ca92490a59d0b9da70e9576c6034e3dc96506c8337fb0768":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[30,970],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"439dca3ff9cb9435ca92490a59d0b9da70e9576c6034e3dc96506c8337fb0768","st":[70,600,3],"unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/response"]},
"group#503b73206ff9e04f17b75cb95f18c8c19ab66b6c3a376f73b3ddf287e6776644":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[40,960],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"503b73206ff9e04f17b75cb95f18c8c19ab66b6c3a376f73b3ddf287e6776644","st":[65,1000,2],"unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args"]},
"group#ce6c07830903f3b22bde80229c94957f24b50f2ce73aa26d2e0bdb1eb2b74eb0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[60,940],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ce6c07830903f3b22bde80229c94957f24b50f2ce73aa26d2e0bdb1eb2b74eb0","st":[4,940,3],"unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/command"]},
"group#a24371587745acca668d382528eeb96eff5300d4e98aaf96ececf61728fab1c6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[50,950],"pii":[370,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a24371587745acca668d382528eeb96eff5300d4e98aaf96ececf61728fab1c6","st":[4,960,3],"unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/command/items"]},
"group#99dbada8c895dcb488a465980171fdcdabd88c99d760b23edd244517fab404d8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99dbada8c895dcb488a465980171fdcdabd88c99d760b23edd244517fab404d8","st":[57,850,3],"unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/name"]},
"group#b5fde909636da4b3ba9422d2e141f17d0114a26c593ccaa528221b48f2b425b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[50,960],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b5fde909636da4b3ba9422d2e141f17d0114a26c593ccaa528221b48f2b425b0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns"]},
"group#21418b1aeb6d49b70a27a17f53988eab98956fee5b72e092af937a1c2768d2fa":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"21418b1aeb6d49b70a27a17f53988eab98956fee5b72e092af937a1c2768d2fa","st":[1,1000,3],"unstructured":"no","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/completed"]},
"group#0fa3e1d774529aac1befb69261d8d3328494d5b42b68a8aa6bf7fd6577df09b1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0fa3e1d774529aac1befb69261d8d3328494d5b42b68a8aa6bf7fd6577df09b1","st":[30,950,3],"unstructured":"no","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/exit_code"]},
"group#332b3c627402146505cf61cd40bf9f209090d437fbdd8bfd4a083bbc54213ba7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[20,980],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"332b3c627402146505cf61cd40bf9f209090d437fbdd8bfd4a083bbc54213ba7","st":[57,740,3],"unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/name"]},
"group#c7e14e8009af1bcd8042f17f4bdf3f6809d4907854108b15224e3fa58c9c836c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[100,900],"pii":[410,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7e14e8009af1bcd8042f17f4bdf3f6809d4907854108b15224e3fa58c9c836c","st":[70,560,3],"unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/response"]},
"group#49621472b849e1de215ce9c5b6313be53cd587943df20b186bf4b7cdb0e74d9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[80,920],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"49621472b849e1de215ce9c5b6313be53cd587943df20b186bf4b7cdb0e74d9b","st":[20,520,3],"unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/stderr"]},
"group#c67cbd2d82ae5844797ab20a69300d1d641ca5bf2a524c477d27c6a1a9d25348":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[120,880],"pii":[430,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c67cbd2d82ae5844797ab20a69300d1d641ca5bf2a524c477d27c6a1a9d25348","st":[66,570,3],"unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/stdout"]},
"group#2d8b9f9bcda4434cb212a2b4a0edd7ccf4fe78b0d5aa775b38046da63f526787":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d8b9f9bcda4434cb212a2b4a0edd7ccf4fe78b0d5aa775b38046da63f526787","st":[65,1000,2],"unstructured":"yes","targets":["method_input:freeze_instance#/methods/freeze_instance/args"]},
"group#ebd05a78c30f4a36678692549821c8f440748fa603cf93a1bcab46b6b0448dd1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebd05a78c30f4a36678692549821c8f440748fa603cf93a1bcab46b6b0448dd1","st":[57,870,3],"unstructured":"yes","targets":["method_input:freeze_instance#/methods/freeze_instance/args/properties/name"]},
"group#7f2a1a4e16dc1b260fdef1d3595f8be97d539a7b0ae0c8b24a18acd26f110cb3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,970],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f2a1a4e16dc1b260fdef1d3595f8be97d539a7b0ae0c8b24a18acd26f110cb3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns"]},
"group#c48c3da3f939072c1049fc0fa6daf83520f6b3c65c747cc140c0e08301979a57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c48c3da3f939072c1049fc0fa6daf83520f6b3c65c747cc140c0e08301979a57","st":[1,1000,3],"unstructured":"no","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/changed"]},
"group#701863f4a2af455624b8b02fde1c6e11585fe50196bb7cede9c02b97d0d82801":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"701863f4a2af455624b8b02fde1c6e11585fe50196bb7cede9c02b97d0d82801","st":[57,840,3],"unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/name"]},
"group#6eabc47bf5fd4a1fe9434aa6e06fc3489e7a638712c12cbf92a651f912e131b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[40,960],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6eabc47bf5fd4a1fe9434aa6e06fc3489e7a638712c12cbf92a651f912e131b2","st":[70,630,3],"unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/response"]},
"group#5a2f2cdd2bd9262112c3f3ed467f930308b1ad620ef81fddf600839328dafa1b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5a2f2cdd2bd9262112c3f3ed467f930308b1ad620ef81fddf600839328dafa1b","st":[64,990,3],"unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/state"]},
"group#26e18a7dec9e25d7cda7e05f054d19c5bb8bdef4220a3f637b3611046a73cf77":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[50,950],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"26e18a7dec9e25d7cda7e05f054d19c5bb8bdef4220a3f637b3611046a73cf77","st":[65,1000,2],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args"]},
"group#e43930c83cb95162e68ff2711734b119a84b6bb2218da3fd9e8b926cf707d3e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[70,940],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e43930c83cb95162e68ff2711734b119a84b6bb2218da3fd9e8b926cf707d3e2","st":[66,460,3],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/config/additionalProperties"]},
"group#958e90a388d1ee7fc0eb999c30fb95508747226fbdd6a5ec3a59690546628e84":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"958e90a388d1ee7fc0eb999c30fb95508747226fbdd6a5ec3a59690546628e84","st":[65,1000,2],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices/additionalProperties"]},
"group#3c1a54046e5b16c81f10ed5bbacf67f36b503d3f67f9ee2fbc080c994c8fa326":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[40,960],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c1a54046e5b16c81f10ed5bbacf67f36b503d3f67f9ee2fbc080c994c8fa326","st":[70,420,3],"unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices/additionalProperties/additionalProperties"]},
"group#1531e3498a0530281c634ed03dd569264529a93a400b031edfd3fcf01ed31d88":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1531e3498a0530281c634ed03dd569264529a93a400b031edfd3fcf01ed31d88","st":[65,1000,2],"unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns"]},
"group#cd4beed33a14c14e1b6439ce4b4e7e50913e173bbe6c21d2372a51953243e57e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd4beed33a14c14e1b6439ce4b4e7e50913e173bbe6c21d2372a51953243e57e","st":[3,1000,3],"unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/changes"]},
"group#38556f9aa84cc69bce1d9850d2022506d30425abd098f1d0d9a54a69c68373e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[40,960],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38556f9aa84cc69bce1d9850d2022506d30425abd098f1d0d9a54a69c68373e1","st":[66,800,3],"unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/changes/items"]},
"group#568b95951f753aa99e83d4067365eb5355c77abe48117b7fc9e64fbcd9b8beac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"568b95951f753aa99e83d4067365eb5355c77abe48117b7fc9e64fbcd9b8beac","st":[57,830,3],"unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/name"]},
"group#ad9fb893ea89016e0832a0e609a34c24838f33e85097369dfa8038344e4aace7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ad9fb893ea89016e0832a0e609a34c24838f33e85097369dfa8038344e4aace7","st":[1,1000,3],"unstructured":"no","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/updated"]},
"group#b02f2c2038c959c62c691dfe101c5371540645bc0011f29aed877a65e26cccb5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b02f2c2038c959c62c691dfe101c5371540645bc0011f29aed877a65e26cccb5","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args"]},
"group#ca098d957761c4c26f2c93c5e5ef768f99b1dae2f9e3d802a043dc6f7ee325e9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca098d957761c4c26f2c93c5e5ef768f99b1dae2f9e3d802a043dc6f7ee325e9","st":[58,1000,2],"unstructured":"no","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args/additionalProperties"]},
"group#999be1b30d7a2ff097b0343b2c3c869b0aed423a6f9880941700d00478a3837e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"999be1b30d7a2ff097b0343b2c3c869b0aed423a6f9880941700d00478a3837e","st":[24,590,3],"unstructured":"yes","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args/properties/operation_id"]},
"group#03b97cb966a71a6cafb19f18291ae2699962879344495f2583a9f9990ded61fc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"03b97cb966a71a6cafb19f18291ae2699962879344495f2583a9f9990ded61fc","st":[65,1000,2],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns"]},
"group#fd82161c764daa9a3e5a4a992260045ab93c544ecd11d465c5074a721e45d676":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fd82161c764daa9a3e5a4a992260045ab93c544ecd11d465c5074a721e45d676","st":[3,1000,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/changes"]},
"group#429445cf32acb136b0e0e2748ed2880eea19929b32a2e27b6d4f98a8192d32b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"429445cf32acb136b0e0e2748ed2880eea19929b32a2e27b6d4f98a8192d32b7","st":[66,790,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/changes/items"]},
"group#6dc1029e651d81aebdcb68575d9daad1d885661172370fd6efff7bd027eedd46":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6dc1029e651d81aebdcb68575d9daad1d885661172370fd6efff7bd027eedd46","st":[1,1000,3],"unstructured":"no","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/created"]},
"group#010fa8271098b89f7d342b8d4a417136717bfe52a8f83cc39c0008246b660915":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[20,980],"pii":[140,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"010fa8271098b89f7d342b8d4a417136717bfe52a8f83cc39c0008246b660915","st":[57,770,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/name"]},
"group#74e828ec833ddd3919add6fe81f57a2fac739e967892b7a6e8ae86a58d3709d8":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"74e828ec833ddd3919add6fe81f57a2fac739e967892b7a6e8ae86a58d3709d8","st":[74,730,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/native_uuid"]},
"group#a10144905b0d6163254834d5971825e04e27b3fdb4beea95d97c8b6f749682b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a10144905b0d6163254834d5971825e04e27b3fdb4beea95d97c8b6f749682b2","st":[24,530,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/operation_id"]},
"group#e58c517d7cf27c8f325d091b5aeab2ac0c2a1844a03bd954a30c7e8e9166f46f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e58c517d7cf27c8f325d091b5aeab2ac0c2a1844a03bd954a30c7e8e9166f46f","st":[64,710,3],"unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/phase"]},
"group#05b4bcc5d1e1c05a6b394a4ce7cb80d52df68f007a8b78af6eaaa0cc2fa0592e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"05b4bcc5d1e1c05a6b394a4ce7cb80d52df68f007a8b78af6eaaa0cc2fa0592e","st":[1,1000,3],"unstructured":"no","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/replayed"]},
"group#be3dcbc02515ffcb8a4ebd7463c36ded0329dd1987977fc6a0dde26b3bd227fc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"be3dcbc02515ffcb8a4ebd7463c36ded0329dd1987977fc6a0dde26b3bd227fc","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args"]},
"group#48d58d45d4bcfc37cee09232eee9f3e9f2a5d4476a6fc7b0b9ade266d414ef1f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48d58d45d4bcfc37cee09232eee9f3e9f2a5d4476a6fc7b0b9ade266d414ef1f","st":[57,850,3],"unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args/properties/device_name"]},
"group#69dfb481210b5f4fee53d5f4ee992e6d1d7114a693a24af8e9b2cc6ea20c4c02":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69dfb481210b5f4fee53d5f4ee992e6d1d7114a693a24af8e9b2cc6ea20c4c02","st":[57,950,3],"unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args/properties/instance_name"]},
"group#aef6164376108047cabd691e012394f6a45c6eed9ca6a2bb27fd529db5b1f23d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"aef6164376108047cabd691e012394f6a45c6eed9ca6a2bb27fd529db5b1f23d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns"]},
"group#63ca5311a3fcc34fb6e4aa5499450277d22d872e75cd34e174a946e014178bd7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"63ca5311a3fcc34fb6e4aa5499450277d22d872e75cd34e174a946e014178bd7","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_device#/methods/remove_device/returns/properties/changed"]},
"group#58338b7999b842483336bae389c760a5675768e4435499f86b97846e41436f69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58338b7999b842483336bae389c760a5675768e4435499f86b97846e41436f69","st":[57,880,3],"unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/device_name"]},
"group#7d2d464cd84381b7ae90113e3766757c9678d00c7e572826cc764b1d8ab1b819":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d2d464cd84381b7ae90113e3766757c9678d00c7e572826cc764b1d8ab1b819","st":[57,940,3],"unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/instance_name"]},
"group#ec7795f5abfebe0dfc0ca3c18afc151607cfe5793e932c575ef64ac5d118bcf9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec7795f5abfebe0dfc0ca3c18afc151607cfe5793e932c575ef64ac5d118bcf9","st":[6,490,3],"unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/response"]},
"group#3a4bcfa47cbe2fc6f9295be0b0f254dde29bdb0d786862c02de758118f143f3c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3a4bcfa47cbe2fc6f9295be0b0f254dde29bdb0d786862c02de758118f143f3c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:restart_instance#/methods/restart_instance/args"]},
"group#0a189c85bb1ee59e098a1512fc10ecdac93a8e6944d49d467341dd5456e64fa2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"0a189c85bb1ee59e098a1512fc10ecdac93a8e6944d49d467341dd5456e64fa2","st":[1,1000,3],"unstructured":"no","targets":["method_input:restart_instance#/methods/restart_instance/args/properties/force"]},
"group#a82c26fb5e8b859b8bfe13fc982d6152efbbf7d9db9ad288d0a582ec221ccf03":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a82c26fb5e8b859b8bfe13fc982d6152efbbf7d9db9ad288d0a582ec221ccf03","st":[57,940,3],"unstructured":"yes","targets":["method_input:restart_instance#/methods/restart_instance/args/properties/name"]},
"group#2b660351e6f878c598812435c2cbd3622440158a70ea69223a02ed9d9d7c6507":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b660351e6f878c598812435c2cbd3622440158a70ea69223a02ed9d9d7c6507","st":[65,1000,2],"unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns"]},
"group#6d3c6c5e714c428e0ef500d456b70cfa56960d00b1df6577fcd8b898814f9dcd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6d3c6c5e714c428e0ef500d456b70cfa56960d00b1df6577fcd8b898814f9dcd","st":[1,1000,3],"unstructured":"no","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/changed"]},
"group#73aa0154ac25632dfd171e218303c0ef679ab0f4100c1989506563f620e6a5e9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73aa0154ac25632dfd171e218303c0ef679ab0f4100c1989506563f620e6a5e9","st":[57,950,3],"unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/name"]},
"group#1c7bc251b46bd874d445a56ab4642e2e7e6d71b3995e2650f759ea2990fa73f3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[30,970],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c7bc251b46bd874d445a56ab4642e2e7e6d71b3995e2650f759ea2990fa73f3","st":[6,490,3],"unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/response"]},
"group#b5df2c84c06940c69daf83a0783445b1a8ab1cb3c81a70a58dccc1382785ce01":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b5df2c84c06940c69daf83a0783445b1a8ab1cb3c81a70a58dccc1382785ce01","st":[64,990,3],"unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/state"]},
"group#229b3ea1c0993c51935c8f4ca2020a23a6ec261f9b995a29aacafce7a0ef7e05":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"229b3ea1c0993c51935c8f4ca2020a23a6ec261f9b995a29aacafce7a0ef7e05","st":[65,1000,2],"unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args"]},
"group#4c35614816e981470d42087d6234cf35680ca774b6fa0cedb7b9c9580827052d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c35614816e981470d42087d6234cf35680ca774b6fa0cedb7b9c9580827052d","st":[57,810,3],"unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args/properties/name"]},
"group#23e720034ea863ff4a02c830f51cfb5b6f807ecb3fac83c3d7f36d9634a00f6d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23e720034ea863ff4a02c830f51cfb5b6f807ecb3fac83c3d7f36d9634a00f6d","st":[57,890,3],"unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args/properties/snapshot_name"]},
"group#e53e78de8a1c2a1e1189fb58f3954c1341945a5f1d67257be110ce63d8e7859a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e53e78de8a1c2a1e1189fb58f3954c1341945a5f1d67257be110ce63d8e7859a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns"]},
"group#b4b17eef2a29058606ef3cd17efe38839320c2b56ef3d12e9cbcede5b02763b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b4b17eef2a29058606ef3cd17efe38839320c2b56ef3d12e9cbcede5b02763b1","st":[1,1000,3],"unstructured":"no","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/created"]},
"group#f774915256cc3b13b884679fbf72e10a15906465bdca7b3e571d9afbcceee208":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f774915256cc3b13b884679fbf72e10a15906465bdca7b3e571d9afbcceee208","st":[57,740,3],"unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/name"]},
"group#df67a69a769bb19d828840c25118e5fd8f88c104fee66ce8438cb34a5830f9a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df67a69a769bb19d828840c25118e5fd8f88c104fee66ce8438cb34a5830f9a5","st":[70,620,3],"unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/response"]},
"group#9cee9d0b1e3a709d7269defbecf3d2bf3e029e5effdc65b1267249bca2b6a5f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cee9d0b1e3a709d7269defbecf3d2bf3e029e5effdc65b1267249bca2b6a5f4","st":[57,840,3],"unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/snapshot_name"]},
"group#0a00d21d4f07d2d9187f9308fbcb3ddd3ac541fd9a41a54ef3040d2f51383a36":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0a00d21d4f07d2d9187f9308fbcb3ddd3ac541fd9a41a54ef3040d2f51383a36","st":[65,1000,2],"unstructured":"yes","targets":["method_input:start_instance#/methods/start_instance/args"]},
"group#543051cf19a590d63385db43d0e940ff347deb5a6e49664dbf7d0fb73dfdf5ac":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"543051cf19a590d63385db43d0e940ff347deb5a6e49664dbf7d0fb73dfdf5ac","st":[57,910,3],"unstructured":"yes","targets":["method_input:start_instance#/methods/start_instance/args/properties/name"]},
"group#8700e3b133744c81c192d71ab634101767b4e8eab515309c717b2eb16b4ee093":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8700e3b133744c81c192d71ab634101767b4e8eab515309c717b2eb16b4ee093","st":[65,1000,2],"unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns"]},
"group#c1eb302beba32b4c5770b2b4b02388f04ecfb93e820ddefc1c732cef937353d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c1eb302beba32b4c5770b2b4b02388f04ecfb93e820ddefc1c732cef937353d8","st":[1,1000,3],"unstructured":"no","targets":["method_result:start_instance#/methods/start_instance/returns/properties/changed"]},
"group#e69b6ccd2681e827d11e8ac04d4cc35df57867efcbef278ce24c2d070830f56c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e69b6ccd2681e827d11e8ac04d4cc35df57867efcbef278ce24c2d070830f56c","st":[57,860,3],"unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/name"]},
"group#9b0f168230830cc4b417878274d18579b5dea15aef850fc982975ffd3f1b79fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b0f168230830cc4b417878274d18579b5dea15aef850fc982975ffd3f1b79fe","st":[70,650,3],"unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/response"]},
"group#10da57120b02872d0d3d1cf270d4ce234c793521ec3834c0f18af595bfd958eb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"10da57120b02872d0d3d1cf270d4ce234c793521ec3834c0f18af595bfd958eb","st":[64,990,3],"unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/state"]},
"group#6006fe3bc58e882ec029b3d1cddf009e4c7e3e204e33a65a3328ba5665e97ed5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6006fe3bc58e882ec029b3d1cddf009e4c7e3e204e33a65a3328ba5665e97ed5","st":[65,1000,2],"unstructured":"yes","targets":["method_input:stop_instance#/methods/stop_instance/args"]},
"group#c879d3d17d442776d8fa8843919c4962fd74647ecc9a23eaee99c630e9ed2488":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c879d3d17d442776d8fa8843919c4962fd74647ecc9a23eaee99c630e9ed2488","st":[1,1000,3],"unstructured":"no","targets":["method_input:stop_instance#/methods/stop_instance/args/properties/force"]},
"group#11131e31517d9e9c3f9766036012e1bb4ac90328049b7ebce4bb8d2945097760":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11131e31517d9e9c3f9766036012e1bb4ac90328049b7ebce4bb8d2945097760","st":[57,920,3],"unstructured":"yes","targets":["method_input:stop_instance#/methods/stop_instance/args/properties/name"]},
"group#3746bdb3efb064fa2b638f7c60135c35573d03a05c329c52b855fb88d4cc557d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[20,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3746bdb3efb064fa2b638f7c60135c35573d03a05c329c52b855fb88d4cc557d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns"]},
"group#bf459613021a46cae866434f404adb802993987215434fdca0cb76e63a1e0871":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"bf459613021a46cae866434f404adb802993987215434fdca0cb76e63a1e0871","st":[1,1000,3],"unstructured":"no","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/changed"]},
"group#6164992e731636b707cf5be3b87389bd7737bdb622b27d938ad7018af889f399":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6164992e731636b707cf5be3b87389bd7737bdb622b27d938ad7018af889f399","st":[57,910,3],"unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/name"]},
"group#130b1af814e1b99e57c06cdf110c186cfabbedf0523f531006fac2b343940822":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"130b1af814e1b99e57c06cdf110c186cfabbedf0523f531006fac2b343940822","st":[70,600,3],"unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/response"]},
"group#fb05df0a2a85c592aeb60074afd44eac8005f3c8503d5c08b7435f7263ce820a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"fb05df0a2a85c592aeb60074afd44eac8005f3c8503d5c08b7435f7263ce820a","st":[64,980,3],"unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/state"]},
"group#905487255b6e1b9ebd5421177381da90ff4f881b541e2612a17305499dcb2b5e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"905487255b6e1b9ebd5421177381da90ff4f881b541e2612a17305499dcb2b5e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:unfreeze_instance#/methods/unfreeze_instance/args"]},
"group#4d6a06f81553b810e66e28712b2e3c19232a1ed12f31bf7ba2821ae5cf84acea":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d6a06f81553b810e66e28712b2e3c19232a1ed12f31bf7ba2821ae5cf84acea","st":[57,880,3],"unstructured":"yes","targets":["method_input:unfreeze_instance#/methods/unfreeze_instance/args/properties/name"]},
"group#1b558d413206ad38368c4d95935567a185986dd4bdb6872988564dca7927140b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1b558d413206ad38368c4d95935567a185986dd4bdb6872988564dca7927140b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns"]},
"group#1a706cf209aa7bc4edbf232346ffa5bbb2a95986337452ac98161e524097d4c8":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_da35d48538d90cd7c9e7716b_structured-v3_799","chunk_sha256":"a84fe29cfd528f03c25e755697df9ff59afaddea68e0ef367f4e6c27195acf0b","source_sha256":"0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json","version_id":"ver_da35d48538d90cd7c9e7716b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"1a706cf209aa7bc4edbf232346ffa5bbb2a95986337452ac98161e524097d4c8","st":[1,1000,3],"unstructured":"no","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/changed"]},
"group#b06a642aedad57a291162a5b4740eb49412a3ebe474c98bda7fa8084f032d2fb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b06a642aedad57a291162a5b4740eb49412a3ebe474c98bda7fa8084f032d2fb","st":[57,910,3],"unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/name"]},
"group#5e901764f13acb2cac68bd7ec55759e08851089ac24b32544a3cb49d14bf6b70":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e901764f13acb2cac68bd7ec55759e08851089ac24b32544a3cb49d14bf6b70","st":[6,500,3],"unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/response"]},
"group#6bfa9187fa70782a7470cb6e30e680ac2ad254d800a892460443c3da33a84cca":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6bfa9187fa70782a7470cb6e30e680ac2ad254d800a892460443c3da33a84cca","st":[64,980,3],"unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/state"]},
"group#1af2026055a9f721a0c2ea10a84668c427bb0109243f0b9184114f88178f34f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1af2026055a9f721a0c2ea10a84668c427bb0109243f0b9184114f88178f34f7","st":[65,1000,2],"unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args"]},
"group#e15b86abdc457a5791003077c37998dc1c389c2589f15a3814c11c04d81fa2c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e15b86abdc457a5791003077c37998dc1c389c2589f15a3814c11c04d81fa2c4","st":[59,660,3],"unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/device"]},
"group#1bc08bf1659defa40d1c4e57fbb5dd701746f5d7b4bc8d735723745ca0a40a83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1bc08bf1659defa40d1c4e57fbb5dd701746f5d7b4bc8d735723745ca0a40a83","st":[57,770,3],"unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/device_name"]},
"group#a9c2fe22090c5591a6785c42c873b37d9d027ac6926921179920b51ede55bbb7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9c2fe22090c5591a6785c42c873b37d9d027ac6926921179920b51ede55bbb7","st":[57,780,3],"unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/instance_name"]},
"group#2c996645c2ddceb9c3c210d9f0c941c59eec88a915be710699d1195d6ec89542":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2c996645c2ddceb9c3c210d9f0c941c59eec88a915be710699d1195d6ec89542","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns"]},
"group#9224cb62e96e4e3878645bcd9d4a2a64f426e27aa17bbd46af4c99c3fc8f9ac0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9224cb62e96e4e3878645bcd9d4a2a64f426e27aa17bbd46af4c99c3fc8f9ac0","st":[1,1000,3],"unstructured":"no","targets":["method_result:update_device#/methods/update_device/returns/properties/changed"]},
"group#6520d2d0aa334cd41e248319bd9add7c5ee1063f87ac3c0d1f1d269069d5f090":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6520d2d0aa334cd41e248319bd9add7c5ee1063f87ac3c0d1f1d269069d5f090","st":[57,710,3],"unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/device_name"]},
"group#ea4da85d002b478cff41c5bb0e6f0213fa46ca76e8ececfdb47f4dab352e4c58":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea4da85d002b478cff41c5bb0e6f0213fa46ca76e8ececfdb47f4dab352e4c58","st":[57,820,3],"unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/instance_name"]},
"group#5a8fdb4ff502be10bb59bb657a904b95f435b557403321fb81c82509e4f2d720":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[30,970],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a8fdb4ff502be10bb59bb657a904b95f435b557403321fb81c82509e4f2d720","st":[6,700,3],"unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/response"]}
}"####,
    }
}
// End source-owned Jev field context.
