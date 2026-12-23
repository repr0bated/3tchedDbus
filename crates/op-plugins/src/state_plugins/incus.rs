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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"11ffb2df8fbf9767c6c425fedadf88261388a0a868048793188071b22b0bc9ca","unstructured":"no"} */ /// Instance status: "Running", "Stopped", "Frozen"
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07dc21c6ebc234f4c51a7d2602fbe8a38534c8d23fbb0858cb564dbed4e97bf6","unstructured":"no"} */ /// Instance type: "container" or "virtual-machine"
    #[serde(rename = "type")]
    pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"987cd95e5963f2d27edd6106c2fa4994749f756618da910ecc3135f43aa64213","unstructured":"no"} */ /// Numeric status code from the Incus API (read-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<i64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13ba8a0c2edec9d07695b5debcd321bc9c680ad91496dacc90e2c253e0180bbc","unstructured":"yes"} */ /// Source image reference, used only at creation time (`incus init <image>`).
    /// Not part of the official `InstancePut`; derived from config on read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"388a2f898508e38c865b015bd079713f069b136ada4850d48896eb24bbe92a3c","unstructured":"yes"} */ /// Preferred storage pool used during initial creation (creation hint only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_pool: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_2252","chunk_sha256":"a3741fc951d67322de8dc2f2d99a3f839af9277f211238b9628a6b690f1ae36f","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b22f50ffe1a7bb5f312c2b9dcde64adc9a3baea35a8417940245d5f785575107","unstructured":"yes"} */ /// Applied profiles (e.g. ["default"])
    #[serde(default)]
    pub profiles: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"fc19f9454ef8af2235dd84ff29aec3d5be369d48fb7d9a3387f6d28fc516d2ff","unstructured":"yes"} */ /// Human-readable description
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"34a25cd253cfbaed756886f652766630efcf1fb1ef3a7ecb29b0e2a2ce6fdb4d","unstructured":"yes"} */ /// CPU architecture (e.g. "x86_64")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9b2f349f0987e6367a45782a6d2b13543b53568bc8527f04fb93aee5ec2a723","unstructured":"no"} */ /// Delete instance on shutdown
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3cf09cdbf53629a4f41fb75efb044525056f48fd13be9180ba70b30e52b0e232","unstructured":"no"} */ /// Whether saved state exists on disk
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stateful: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"dcba33aa875b2762fe8e9a1aaec0e27922a1ab620ae48e030484bbd6f672a700","unstructured":"unresolved"} */ /// Creation timestamp (ISO8601)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f907ae9bbc7e09fe005215b9ec6867ee02f7ad7368329ce3d515666d202c2b87","unstructured":"unresolved"} */ /// Last start timestamp (ISO8601)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"295ba801c706dacfc9711ab0b20588127e29711a2401983b91353a41d572a25c","unstructured":"yes"} */ /// Cluster member location ("none" on single-node)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2535c3c8a2dcf453577e9194ac21884e71875d201e83893013e447c5ed3bc7f","unstructured":"yes"} */ /// Incus project name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"02a9b5b169a0a2014f070aac5a3d43ac11d0d1aa60ea08d350d44b22c53ab23e","unstructured":"yes"} */ /// Instance configuration key-value pairs (`InstancePut.config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba057e56c39fd4c78f3cea0d6596a390ea0b6cef774a0123c2d8c8de3e17f4cf","unstructured":"yes"} */ /// Typed device definitions (`InstancePut.devices`). Proxy sockets, NICs,
    /// disks, GPUs, etc. are all variants of [`Device`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<NamedDevice>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"41ae4244fd43bba57d8c7dde65cde05e553ad3bf97b11e925f65fff6f8cfb9f5","unstructured":"yes"} */ /// Expanded (profile-merged) config, read-only (`Instance.expanded_config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expanded_config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1be01b722a997011b4a7f99e4f5cdb1065773b9f3e8a9a8a3e522f23c5485ae2","unstructured":"yes"} */ /// Expanded (profile-merged) devices, read-only (`Instance.expanded_devices`).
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"08390abe298c23a83bb20cac0367c63d452643b750e4c2f344d7f3302fb9dc52","unstructured":"yes"} */ /// Server assigned; omit or leave empty. Caller naming is rejected.
    #[serde(default)]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b677e7d97e698919db1e4470e08fa033259e626cc543e0386b7c0a5b8c6f207","unstructured":"unresolved"} */ /// Caller-generated canonical UUID, pinned to the authenticated request.
    pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"516b8b79a040af49939ce4dc69e1f7b89ab7294bb5bee19ca9e22cb8ca090216","unstructured":"unresolved"} */ /// Explicit source: image (default) or empty.
    #[serde(default = "default_source_mode")]
    pub source_mode: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9b22c52068776ee5e0b4eaec20377f8d62cd590c1443c65ae43d0270e352c7fd","unstructured":"no"} */ /// Instance type: container or virtual-machine
    #[serde(default = "default_instance_type")]
    pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f082054169c92f8cdbc11644bbd98d98e52252926b73aeb4e310fa70dc1840e8","unstructured":"yes"} */ /// Local image alias/fingerprint, local:<alias>, or images:<alias>.
    #[serde(default)]
    pub image: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9f2656af4fab9ca2d6a79008d008bf3ef1f2be2d0f346de0bb4ac12a882f00cf","unstructured":"yes"} */ /// Profile names to apply
    #[serde(default)]
    pub profiles: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_46d3d1c2d1ae4f8caddc431c_structured-v2_334","chunk_sha256":"eb6416b551585ea535f5c9a7397dd216aba671e7f76ee6855ed702ed5e90adb1","source_sha256":"993e36ff992829ab3beb02e2a207a923eaf2e08b6673a27ad9ae0b1fb56e5ad7","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LI-SaaS-baseline-resolved-profile_catalog.json","version_id":"ver_46d3d1c2d1ae4f8caddc431c"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"d96432eabc591823981ec376d03e479744b2ae4cc53a354d4d73a8fad3f8c5fc","unstructured":"yes"} */ /// Configuration key-value pairs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fee4b005eb7f5a8dce0cc5725e68143f2133f65af0c7bbf203b5ebaad7d54931","unstructured":"yes"} */ /// Device definitions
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4ef73311c312b89f60b86aa8c567a1ad4e61623934402c26a7b4fa5215f003c6","unstructured":"yes"} */ /// Instance name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1200","chunk_sha256":"9a384c02eaae95027bad71fbe214ff5d7aced0e7fed1c2537362b3e1aae6ef0c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c08b61193ed1cf74d076ee74247c17bcbc80bc143a370473ef7062fe7a1ce84b","unstructured":"yes"} */ /// Configuration updates
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"167224d6feecc4248443234bcb00f60a1058fe2ad3dffee78f67469b35e3b0ae","unstructured":"yes"} */ /// Device updates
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
"group#11ffb2df8fbf9767c6c425fedadf88261388a0a868048793188071b22b0bc9ca":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"11ffb2df8fbf9767c6c425fedadf88261388a0a868048793188071b22b0bc9ca","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/status"]},
"group#07dc21c6ebc234f4c51a7d2602fbe8a38534c8d23fbb0858cb564dbed4e97bf6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07dc21c6ebc234f4c51a7d2602fbe8a38534c8d23fbb0858cb564dbed4e97bf6","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/type"]},
"group#987cd95e5963f2d27edd6106c2fa4994749f756618da910ecc3135f43aa64213":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"987cd95e5963f2d27edd6106c2fa4994749f756618da910ecc3135f43aa64213","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/status_code"]},
"group#13ba8a0c2edec9d07695b5debcd321bc9c680ad91496dacc90e2c253e0180bbc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13ba8a0c2edec9d07695b5debcd321bc9c680ad91496dacc90e2c253e0180bbc","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/image"]},
"group#388a2f898508e38c865b015bd079713f069b136ada4850d48896eb24bbe92a3c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"388a2f898508e38c865b015bd079713f069b136ada4850d48896eb24bbe92a3c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/storage_pool"]},
"group#b22f50ffe1a7bb5f312c2b9dcde64adc9a3baea35a8417940245d5f785575107":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_2252","chunk_sha256":"a3741fc951d67322de8dc2f2d99a3f839af9277f211238b9628a6b690f1ae36f","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b22f50ffe1a7bb5f312c2b9dcde64adc9a3baea35a8417940245d5f785575107","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/profiles"]},
"group#fc19f9454ef8af2235dd84ff29aec3d5be369d48fb7d9a3387f6d28fc516d2ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"fc19f9454ef8af2235dd84ff29aec3d5be369d48fb7d9a3387f6d28fc516d2ff","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/description"]},
"group#34a25cd253cfbaed756886f652766630efcf1fb1ef3a7ecb29b0e2a2ce6fdb4d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"34a25cd253cfbaed756886f652766630efcf1fb1ef3a7ecb29b0e2a2ce6fdb4d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/architecture"]},
"group#f9b2f349f0987e6367a45782a6d2b13543b53568bc8527f04fb93aee5ec2a723":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9b2f349f0987e6367a45782a6d2b13543b53568bc8527f04fb93aee5ec2a723","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/ephemeral"]},
"group#3cf09cdbf53629a4f41fb75efb044525056f48fd13be9180ba70b30e52b0e232":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3cf09cdbf53629a4f41fb75efb044525056f48fd13be9180ba70b30e52b0e232","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/stateful"]},
"group#dcba33aa875b2762fe8e9a1aaec0e27922a1ab620ae48e030484bbd6f672a700":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"dcba33aa875b2762fe8e9a1aaec0e27922a1ab620ae48e030484bbd6f672a700","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/created_at"]},
"group#f907ae9bbc7e09fe005215b9ec6867ee02f7ad7368329ce3d515666d202c2b87":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f907ae9bbc7e09fe005215b9ec6867ee02f7ad7368329ce3d515666d202c2b87","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/last_used_at"]},
"group#295ba801c706dacfc9711ab0b20588127e29711a2401983b91353a41d572a25c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"295ba801c706dacfc9711ab0b20588127e29711a2401983b91353a41d572a25c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/location"]},
"group#f2535c3c8a2dcf453577e9194ac21884e71875d201e83893013e447c5ed3bc7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2535c3c8a2dcf453577e9194ac21884e71875d201e83893013e447c5ed3bc7f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/project"]},
"group#02a9b5b169a0a2014f070aac5a3d43ac11d0d1aa60ea08d350d44b22c53ab23e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"02a9b5b169a0a2014f070aac5a3d43ac11d0d1aa60ea08d350d44b22c53ab23e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config"]},
"group#ba057e56c39fd4c78f3cea0d6596a390ea0b6cef774a0123c2d8c8de3e17f4cf":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba057e56c39fd4c78f3cea0d6596a390ea0b6cef774a0123c2d8c8de3e17f4cf","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices"]},
"group#41ae4244fd43bba57d8c7dde65cde05e553ad3bf97b11e925f65fff6f8cfb9f5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"41ae4244fd43bba57d8c7dde65cde05e553ad3bf97b11e925f65fff6f8cfb9f5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config"]},
"group#1be01b722a997011b4a7f99e4f5cdb1065773b9f3e8a9a8a3e522f23c5485ae2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1be01b722a997011b4a7f99e4f5cdb1065773b9f3e8a9a8a3e522f23c5485ae2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices"]},
"group#08390abe298c23a83bb20cac0367c63d452643b750e4c2f344d7f3302fb9dc52":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"08390abe298c23a83bb20cac0367c63d452643b750e4c2f344d7f3302fb9dc52","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/name"]},
"group#0b677e7d97e698919db1e4470e08fa033259e626cc543e0386b7c0a5b8c6f207":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b677e7d97e698919db1e4470e08fa033259e626cc543e0386b7c0a5b8c6f207","unstructured":"unresolved","targets":["method_input:create_instance#/methods/create_instance/args/properties/operation_id"]},
"group#516b8b79a040af49939ce4dc69e1f7b89ab7294bb5bee19ca9e22cb8ca090216":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"516b8b79a040af49939ce4dc69e1f7b89ab7294bb5bee19ca9e22cb8ca090216","unstructured":"unresolved","targets":["method_input:create_instance#/methods/create_instance/args/properties/source_mode"]},
"group#9b22c52068776ee5e0b4eaec20377f8d62cd590c1443c65ae43d0270e352c7fd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9b22c52068776ee5e0b4eaec20377f8d62cd590c1443c65ae43d0270e352c7fd","unstructured":"no","targets":["method_input:create_instance#/methods/create_instance/args/properties/instance_type"]},
"group#f082054169c92f8cdbc11644bbd98d98e52252926b73aeb4e310fa70dc1840e8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f082054169c92f8cdbc11644bbd98d98e52252926b73aeb4e310fa70dc1840e8","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/image"]},
"group#9f2656af4fab9ca2d6a79008d008bf3ef1f2be2d0f346de0bb4ac12a882f00cf":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9f2656af4fab9ca2d6a79008d008bf3ef1f2be2d0f346de0bb4ac12a882f00cf","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/profiles"]},
"group#d96432eabc591823981ec376d03e479744b2ae4cc53a354d4d73a8fad3f8c5fc":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_46d3d1c2d1ae4f8caddc431c_structured-v2_334","chunk_sha256":"eb6416b551585ea535f5c9a7397dd216aba671e7f76ee6855ed702ed5e90adb1","source_sha256":"993e36ff992829ab3beb02e2a207a923eaf2e08b6673a27ad9ae0b1fb56e5ad7","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LI-SaaS-baseline-resolved-profile_catalog.json","version_id":"ver_46d3d1c2d1ae4f8caddc431c"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"d96432eabc591823981ec376d03e479744b2ae4cc53a354d4d73a8fad3f8c5fc","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/config"]},
"group#fee4b005eb7f5a8dce0cc5725e68143f2133f65af0c7bbf203b5ebaad7d54931":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fee4b005eb7f5a8dce0cc5725e68143f2133f65af0c7bbf203b5ebaad7d54931","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/devices"]},
"group#4ef73311c312b89f60b86aa8c567a1ad4e61623934402c26a7b4fa5215f003c6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4ef73311c312b89f60b86aa8c567a1ad4e61623934402c26a7b4fa5215f003c6","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/name"]},
"group#c08b61193ed1cf74d076ee74247c17bcbc80bc143a370473ef7062fe7a1ce84b":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1200","chunk_sha256":"9a384c02eaae95027bad71fbe214ff5d7aced0e7fed1c2537362b3e1aae6ef0c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c08b61193ed1cf74d076ee74247c17bcbc80bc143a370473ef7062fe7a1ce84b","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/config"]},
"group#167224d6feecc4248443234bcb00f60a1058fe2ad3dffee78f67469b35e3b0ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"167224d6feecc4248443234bcb00f60a1058fe2ad3dffee78f67469b35e3b0ae","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices"]},
"group#13c9c8d79dc514afeedcc01d38d685028afad22eb1816e6a428fcb98d9f6a9b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"13c9c8d79dc514afeedcc01d38d685028afad22eb1816e6a428fcb98d9f6a9b6","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice/properties/name","state#/fields/instances/field_type/array/object/devices/field_type/array/object/name","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/name"]},
"group#61a42bb52393e7f323a07c1691ad08e07fe2b7a2b0d471cbfa37671ff62e62c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61a42bb52393e7f323a07c1691ad08e07fe2b7a2b0d471cbfa37671ff62e62c5","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice/properties/device","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device"]},
"group#b4cdcc6e77e1d866a2a320b3dc8869a7c9b3caab91303cca580119db3c555937":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b4cdcc6e77e1d866a2a320b3dc8869a7c9b3caab91303cca580119db3c555937","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/nictype","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/nictype","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/nictype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/nictype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/nictype"]},
"group#feb3e46a6e8e5c57809ef06646bced9b96a767e080288c669b0b53388e477268":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"feb3e46a6e8e5c57809ef06646bced9b96a767e080288c669b0b53388e477268","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/network","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/network","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/network"]},
"group#78d1ce5b88f476f271e6bfbd100d81993281e3ecb92e80c8372278d4162c35ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78d1ce5b88f476f271e6bfbd100d81993281e3ecb92e80c8372278d4162c35ed","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/parent","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/parent","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/parent"]},
"group#7429f0a805034d8865b24b60ce712b1974bf332362d487907dde1024e4c89146":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7429f0a805034d8865b24b60ce712b1974bf332362d487907dde1024e4c89146","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/name","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/name","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/name"]},
"group#d225c5a5a6a3ab8cc0700931daf443f43448466d8fcfa83e8f89d07cc10a0932":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d225c5a5a6a3ab8cc0700931daf443f43448466d8fcfa83e8f89d07cc10a0932","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/hwaddr","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/hwaddr","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/hwaddr"]},
"group#eff127dc0cd94d5f29e1ae2a33f83e8ff11706e279f46971dd6e27493ebc1d37":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eff127dc0cd94d5f29e1ae2a33f83e8ff11706e279f46971dd6e27493ebc1d37","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/host_name","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/host_name","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/host_name"]},
"group#dcbbfb23f19625670bac85741c0c3b152786dcedcf5f55a1c924db6a72302205":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dcbbfb23f19625670bac85741c0c3b152786dcedcf5f55a1c924db6a72302205","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/mtu","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/mtu","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/mtu"]},
"group#32f02932055db6c9a9c6ef1f3ae89d74f3f73039a2931dc2bc6797dc438c841a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"32f02932055db6c9a9c6ef1f3ae89d74f3f73039a2931dc2bc6797dc438c841a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/boot.priority","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/boot.priority","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/boot.priority"]},
"group#11788c9083017d130179b19bc157cb3b55f7411d8667c0ef0dcad1ac985e5a6d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11788c9083017d130179b19bc157cb3b55f7411d8667c0ef0dcad1ac985e5a6d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vlan","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vlan","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vlan"]},
"group#29f984d4be61f65c6b5b40670bc10b293ef4b4eca01fc0247f9a6b357c34cbee":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"29f984d4be61f65c6b5b40670bc10b293ef4b4eca01fc0247f9a6b357c34cbee","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vlan.tagged","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vlan.tagged","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vlan.tagged"]},
"group#4aa1aab5756d331239dfbc349ba0fde5d0cea84825f77d3135a4e5ec2a84ff8e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4aa1aab5756d331239dfbc349ba0fde5d0cea84825f77d3135a4e5ec2a84ff8e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/mode"]},
"group#8e6441fc486b11405c999c160e07706856a368b9fdfbaf271f581ed6684f423b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e6441fc486b11405c999c160e07706856a368b9fdfbaf271f581ed6684f423b","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.address"]},
"group#f01ab7ab0162d4c087ed0ad03d31710ce38d2651ebee499f4c12e7ef6611ffa3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f01ab7ab0162d4c087ed0ad03d31710ce38d2651ebee499f4c12e7ef6611ffa3","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.gateway","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.gateway","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.gateway"]},
"group#32cbdd12e7654d2010da72fbca0e849541abc7fa873f2bd5452d10a340ebaf53":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"32cbdd12e7654d2010da72fbca0e849541abc7fa873f2bd5452d10a340ebaf53","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.routes","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.routes","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.routes"]},
"group#e6f36d8f5962d05e1309b3bb90e4e0670b198c896ed4cf2eee1f7e904bb99efd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6f36d8f5962d05e1309b3bb90e4e0670b198c896ed4cf2eee1f7e904bb99efd","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.host_address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.host_address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.host_address"]},
"group#5ee5cf62a95f95ff365edc2fd609a39d76c9ab79be36014fd087c1bc8b78941e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5ee5cf62a95f95ff365edc2fd609a39d76c9ab79be36014fd087c1bc8b78941e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv4.host_tables","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv4.host_tables","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv4.host_tables"]},
"group#76ada847866b7d069d77ad3c9999edda0bce335cc0340f272065b396454da5f4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76ada847866b7d069d77ad3c9999edda0bce335cc0340f272065b396454da5f4","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.address","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.address","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.address"]},
"group#b49450cef7d25af17463e0cc8c3877fcee5aec20d504aa1b5713bf1bff188a5d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b49450cef7d25af17463e0cc8c3877fcee5aec20d504aa1b5713bf1bff188a5d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.gateway","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.gateway","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.gateway"]},
"group#2d2ee435ec5f61bbee760b18355d5aadb6a1492c2b9094d7351a50d1f8e40527":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2d2ee435ec5f61bbee760b18355d5aadb6a1492c2b9094d7351a50d1f8e40527","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/ipv6.routes","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/ipv6.routes","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/ipv6.routes"]},
"group#b2967e57d9775123e0dffa137b208c137c9d6ecb4e348dcfcfa8eb4c5311e65e":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_531","chunk_sha256":"f931926fbc37d240d16a8902f6ff8084c7eac78fdacfd1f160e1fd51100176ef","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b2967e57d9775123e0dffa137b208c137c9d6ecb4e348dcfcfa8eb4c5311e65e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.egress","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.egress","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.egress"]},
"group#1d4598d81cc636eff9172cc4ece3eff607c544a989f363b26557028f281c851f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1d4598d81cc636eff9172cc4ece3eff607c544a989f363b26557028f281c851f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.ingress","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.ingress","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.ingress"]},
"group#97cb61c3123f458c5b0007ecacdedf3024fbe62d37e22d3d179d61a05819a593":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"97cb61c3123f458c5b0007ecacdedf3024fbe62d37e22d3d179d61a05819a593","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.max","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.max","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.max"]},
"group#011ed5f23dc0204ba6077b9b59b75b8513a54d397ad08a5976d5dd9baf2b098b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"011ed5f23dc0204ba6077b9b59b75b8513a54d397ad08a5976d5dd9baf2b098b","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/limits.priority","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/limits.priority","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/limits.priority"]},
"group#b2d71d369305914e0492f22872ccfb1338cfdbbf76d4228c9a9c085df3343015":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b2d71d369305914e0492f22872ccfb1338cfdbbf76d4228c9a9c085df3343015","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/queue.tx.length","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/queue.tx.length","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/queue.tx.length"]},
"group#ca579c7611cdcb026bd308c59461a2713ab5d464c049854bcbf792a38f0e6341":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca579c7611cdcb026bd308c59461a2713ab5d464c049854bcbf792a38f0e6341","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/io.bus","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/io.bus","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/io.bus"]},
"group#31f806a7dffabfb03da0455ea691285cbccdd40a2285e3d49dff6258fc6a09ad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"31f806a7dffabfb03da0455ea691285cbccdd40a2285e3d49dff6258fc6a09ad","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/gvrp","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/gvrp","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/gvrp"]},
"group#67b86a55e7231f214ef5be2a84ca65026b039e9cbb68af2dd2020a8c0f5adcb2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67b86a55e7231f214ef5be2a84ca65026b039e9cbb68af2dd2020a8c0f5adcb2","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/connected","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/connected","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/connected"]},
"group#f8bfa9295fea9bd9b637ddc75f6166e3d83a75fa91c85a0b1ad2d40c9bf5674a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f8bfa9295fea9bd9b637ddc75f6166e3d83a75fa91c85a0b1ad2d40c9bf5674a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/acceleration","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/acceleration","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/acceleration"]},
"group#bdc4fd31a8f9e140a8ba6158eefdcb06eed477b5e5d23d4c67171c1fd57c2191":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bdc4fd31a8f9e140a8ba6158eefdcb06eed477b5e5d23d4c67171c1fd57c2191","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vrf","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vrf","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vrf"]},
"group#2933e7ed28fee22d657271257ed848625ee0006d0f9c6babe5a5787b17826d0a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2933e7ed28fee22d657271257ed848625ee0006d0f9c6babe5a5787b17826d0a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/pci"]},
"group#d3a464d2145692bc59a37d117fe35c2c3cae9e0f65c4eb39b67a58267ddab64f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3a464d2145692bc59a37d117fe35c2c3cae9e0f65c4eb39b67a58267ddab64f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/vendorid"]},
"group#45854bff0480dba4f6aad8ab445378182dd49b4b4b4e1e0a11aa2293ad58c8b6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"45854bff0480dba4f6aad8ab445378182dd49b4b4b4e1e0a11aa2293ad58c8b6","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/productid"]},
"group#66123cb32ed07753d1b2a196eb9586b018304a81b43194322b6cee278020f41b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"66123cb32ed07753d1b2a196eb9586b018304a81b43194322b6cee278020f41b","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.mac_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.mac_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.mac_filtering"]},
"group#f35aafc25ec4edccb7e419a3e3d1da8a33d04d77f6186dd5d9873950d1a495bf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f35aafc25ec4edccb7e419a3e3d1da8a33d04d77f6186dd5d9873950d1a495bf","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.ipv4_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.ipv4_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.ipv4_filtering"]},
"group#112b9e7d1b0490a1d00babd9ce99ac6cf7ddf9d425b4733716ba64bf799e10be":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"112b9e7d1b0490a1d00babd9ce99ac6cf7ddf9d425b4733716ba64bf799e10be","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.ipv6_filtering","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.ipv6_filtering","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.ipv6_filtering"]},
"group#a96ccdbb5b3bb56dfe9348c3e783120abbf8a1f6c33905b4b24372d48e1867eb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a96ccdbb5b3bb56dfe9348c3e783120abbf8a1f6c33905b4b24372d48e1867eb","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.port_isolation","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.port_isolation","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.port_isolation"]},
"group#826535864d58a3ea694b8b2442897870cc23f7764d2ea1bec067ddbdb586ba8e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"826535864d58a3ea694b8b2442897870cc23f7764d2ea1bec067ddbdb586ba8e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice/properties/security.acls","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice/properties/security.acls","method_input:update_device#/methods/update_device/args/$defs/NicDevice/properties/security.acls"]},
"group#ebd0f94db101a42f497f2c97f297891cef7781216d48ce6c51d40469ff4f3f22":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebd0f94db101a42f497f2c97f297891cef7781216d48ce6c51d40469ff4f3f22","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/path"]},
"group#a3f350e223d3f3ae2b65e7a2c8ad04dd129220ff198be8389c8e0e12db6e7542":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3f350e223d3f3ae2b65e7a2c8ad04dd129220ff198be8389c8e0e12db6e7542","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/source","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/source","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/source"]},
"group#34b3ab3e7c65282a9dcd0269e73bc2c231aac1603465b8472b9cdf806c7f1691":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34b3ab3e7c65282a9dcd0269e73bc2c231aac1603465b8472b9cdf806c7f1691","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/source_identity","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/source_identity","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/source_identity","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/source_identity","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/source_identity"]},
"group#a153a4ca93cd31fa6e666f498b0bc560e1324ae07c6cda8c1908b73f6ddff488":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a153a4ca93cd31fa6e666f498b0bc560e1324ae07c6cda8c1908b73f6ddff488","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/pool","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/pool","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/pool"]},
"group#893b43fd81f486e5332afb9cbffd1373d36ee12fafd0d7e4791a237f410fbddc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"893b43fd81f486e5332afb9cbffd1373d36ee12fafd0d7e4791a237f410fbddc","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/readonly","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/readonly","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/readonly"]},
"group#9917b3925be1b712d6f0114f7162dd2a3dcd35cd3cec93eb0f88cb3aed1b78a6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9917b3925be1b712d6f0114f7162dd2a3dcd35cd3cec93eb0f88cb3aed1b78a6","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/required"]},
"group#340986d4b822a636c1dddfeb97aa1e684d984e32a0fe7f055193546fa9261dff":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"340986d4b822a636c1dddfeb97aa1e684d984e32a0fe7f055193546fa9261dff","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/recursive","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/recursive","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/recursive"]},
"group#d9005794dd5bf17b505ece4d1a1d7509d95bf2d05c9815e52cbfcd38dc85450e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9005794dd5bf17b505ece4d1a1d7509d95bf2d05c9815e52cbfcd38dc85450e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/shift","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/shift","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/shift"]},
"group#7264ac31c0f26a5a7f8d81e8dd63fcc4a1935278baa34eba710802c9c7537c2a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7264ac31c0f26a5a7f8d81e8dd63fcc4a1935278baa34eba710802c9c7537c2a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/size","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/size","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/size"]},
"group#e5e91532f44e31f80dce0fded84b9b286145a5b87fe39b159cf251fd6a24da55":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5e91532f44e31f80dce0fded84b9b286145a5b87fe39b159cf251fd6a24da55","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/size.state","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/size.state","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/size.state"]},
"group#96546d9fd80b5f3641af52a19cc2f5adb95dea800dfd3bd44a3ba2b443b02cbd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"96546d9fd80b5f3641af52a19cc2f5adb95dea800dfd3bd44a3ba2b443b02cbd","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/boot.priority","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/boot.priority","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/boot.priority"]},
"group#4cc95d9815dbcc85d7bbafe631fcfabac956631848914452c8eb3e0a2ae27fd5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cc95d9815dbcc85d7bbafe631fcfabac956631848914452c8eb3e0a2ae27fd5","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.read","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.read","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.read"]},
"group#57a5f2e1d684ecb19b0653af4b935bd6a862a3bc3e88fcf3ac25cbed6cd012ed":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57a5f2e1d684ecb19b0653af4b935bd6a862a3bc3e88fcf3ac25cbed6cd012ed","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.write","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.write","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.write"]},
"group#d790211b3da803f005d4302e4076a2554a4467b061aa2df755aa17f2a3febe6c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d790211b3da803f005d4302e4076a2554a4467b061aa2df755aa17f2a3febe6c","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/limits.max","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/limits.max","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/limits.max"]},
"group#89e946febca931926fb24e7cfd8cf1c85a97eb0a670ecd1da6930a9a579cd60e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"89e946febca931926fb24e7cfd8cf1c85a97eb0a670ecd1da6930a9a579cd60e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/io.bus","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/io.bus","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/io.bus"]},
"group#fa7b682c0fc0d23848ea0405bedce48330c50fdafef31c928cb5c2e9873c33e9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fa7b682c0fc0d23848ea0405bedce48330c50fdafef31c928cb5c2e9873c33e9","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/io.cache","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/io.cache","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/io.cache"]},
"group#4c608afaf9fa4ca44edcd7dc6b5203f28e7a57f67023df686d921f0179c3fc65":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c608afaf9fa4ca44edcd7dc6b5203f28e7a57f67023df686d921f0179c3fc65","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/propagation","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/propagation","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/propagation"]},
"group#2f5632644088bcb36bdc6b84909d11903f6f39eab39c0d4995a72ea943216471":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2f5632644088bcb36bdc6b84909d11903f6f39eab39c0d4995a72ea943216471","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/raw.mount.options","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/raw.mount.options","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/raw.mount.options"]},
"group#882dc9c7094c74fb392ded80808ae34c1a804f9eed032fb7a44a7d7d484eec54":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"882dc9c7094c74fb392ded80808ae34c1a804f9eed032fb7a44a7d7d484eec54","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/ceph.cluster_name","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/ceph.cluster_name","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/ceph.cluster_name"]},
"group#4b40483d8f80543989772cb6080c9e92a6a03230369abf10bbbff7cf025c09a2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b40483d8f80543989772cb6080c9e92a6a03230369abf10bbbff7cf025c09a2","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/ceph.user_name","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/ceph.user_name","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/ceph.user_name"]},
"group#21c72df76a7923a8e9a1364259da78ae32fc8bbbbc4a9e67ff12aadb4012375a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"21c72df76a7923a8e9a1364259da78ae32fc8bbbbc4a9e67ff12aadb4012375a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice/properties/wwn","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice/properties/wwn","method_input:update_device#/methods/update_device/args/$defs/DiskDevice/properties/wwn"]},
"group#34b6176f91139c2c3673f0517093d35e731cedae4d4a651fe366471499bd903e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34b6176f91139c2c3673f0517093d35e731cedae4d4a651fe366471499bd903e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/source","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/source","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/source"]},
"group#f00b9d4ccbb061043d5924207a77664b646136c773e7b3fae7ec79e42000ea04":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f00b9d4ccbb061043d5924207a77664b646136c773e7b3fae7ec79e42000ea04","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/path"]},
"group#c1c67371241825ee49068f285a3cb5be3eeeec37821c6bbc9c0970120824ef64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1c67371241825ee49068f285a3cb5be3eeeec37821c6bbc9c0970120824ef64","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/uid"]},
"group#c97b48c9f3f2e915b819f7f0bbc3e82ca221f2fe5e985b024f00d42565818488":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c97b48c9f3f2e915b819f7f0bbc3e82ca221f2fe5e985b024f00d42565818488","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/gid"]},
"group#aadf81cbea0ce3c20091302d3b4e75a5e2b13a9caa329383dbfaf4154e807318":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aadf81cbea0ce3c20091302d3b4e75a5e2b13a9caa329383dbfaf4154e807318","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/mode"]},
"group#2da027c3e0093d03fbc3e81e7833e5c723244b5660aa7447fa89c266f71f9ca6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2da027c3e0093d03fbc3e81e7833e5c723244b5660aa7447fa89c266f71f9ca6","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/major","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/major","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/major"]},
"group#cf994bf0c3660deeced7d2739c4d6ee924008c0997f9f08b35d1952c6ae15d12":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf994bf0c3660deeced7d2739c4d6ee924008c0997f9f08b35d1952c6ae15d12","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/minor","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/minor","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/minor"]},
"group#17c9f2f360b67087ebd736e211d4e68bff36d6219a1429d2de0de2f3f3b617f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"17c9f2f360b67087ebd736e211d4e68bff36d6219a1429d2de0de2f3f3b617f1","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UnixDevice/properties/required"]},
"group#1366487f039f58779d785ff156c942b9304c3a0c7f098c681865f8a54bd1aaad":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_1054","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"1366487f039f58779d785ff156c942b9304c3a0c7f098c681865f8a54bd1aaad","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/vendorid"]},
"group#910a3159b2d5fd74e479835e58d99eda0c2b9c0e373f0a00862a311a6b9cb5b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"910a3159b2d5fd74e479835e58d99eda0c2b9c0e373f0a00862a311a6b9cb5b1","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/productid"]},
"group#f19629c794c326f6c1cacf08fc26f7c3a53add6204f46401df3aa2577d6bd6db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f19629c794c326f6c1cacf08fc26f7c3a53add6204f46401df3aa2577d6bd6db","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/busnum","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/busnum","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/busnum"]},
"group#a7676e89d379b47501464e8cbaa00a5d523e6181200741eeb42aae5d26c8cdc7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a7676e89d379b47501464e8cbaa00a5d523e6181200741eeb42aae5d26c8cdc7","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/devnum","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/devnum","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/devnum"]},
"group#c4070eb9e0e1d86b32196493d7614f4afcbbc335cac410793e6a9e1d0ca24e88":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12032","chunk_sha256":"8d30dcda30f167f7609e982c973c8ee66b24a6661c0843a5027209731ed00620","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"c4070eb9e0e1d86b32196493d7614f4afcbbc335cac410793e6a9e1d0ca24e88","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/serial","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/serial","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/serial"]},
"group#06895827917101c4bca26cba23739139eb8af48f5659d60ff38f59777f6a5dc9":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1818","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"06895827917101c4bca26cba23739139eb8af48f5659d60ff38f59777f6a5dc9","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/uid"]},
"group#26ede139b8c51f2c850386e13ecce30b0954994aee2c29b400c4048589e51505":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26ede139b8c51f2c850386e13ecce30b0954994aee2c29b400c4048589e51505","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/gid"]},
"group#77fc8d4f751edc5051c9ecb1573793c35b0fd1d32565fe95024af52aeff6355c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"77fc8d4f751edc5051c9ecb1573793c35b0fd1d32565fe95024af52aeff6355c","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/mode"]},
"group#a5b272484a2690405017af1001e7efe4e3f69e4bcf8b1ec1bead38132c22b411":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5b272484a2690405017af1001e7efe4e3f69e4bcf8b1ec1bead38132c22b411","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UsbDevice/properties/required"]},
"group#c083fa25fb67373fa920e82fd38b10018d86941676c2129b8f0f28918890a773":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c083fa25fb67373fa920e82fd38b10018d86941676c2129b8f0f28918890a773","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/gputype","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/gputype","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/gputype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/gputype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/gputype"]},
"group#cca6edccedef9b7fd4b59c574cf389f50862b10dc71e5b0340b0def6b131b308":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2632","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"cca6edccedef9b7fd4b59c574cf389f50862b10dc71e5b0340b0def6b131b308","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/id","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/id","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/id"]},
"group#218964e9bc6345732998554f2ccab262b0c372a588c6697954592997c0b2d60e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"218964e9bc6345732998554f2ccab262b0c372a588c6697954592997c0b2d60e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/pci"]},
"group#54a381d6f1e60bc0d2701d70ef8f71956df0884462c4594585b10c343a2a0a2f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"54a381d6f1e60bc0d2701d70ef8f71956df0884462c4594585b10c343a2a0a2f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/vendorid"]},
"group#754892ac48fd3114b5612381a010b7416c33e0588903dbaf9436eb20f5a1f769":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"754892ac48fd3114b5612381a010b7416c33e0588903dbaf9436eb20f5a1f769","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/productid"]},
"group#33410b50b5f2952a5270845b6918fcddec05b0a2d9e2c29322c17ad60a98680a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33410b50b5f2952a5270845b6918fcddec05b0a2d9e2c29322c17ad60a98680a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/uid"]},
"group#5ed9f9ae13a756f4464cab1fce67e5ba2a3f0701e1f8b1ea9dd0e44cbc1e40b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ed9f9ae13a756f4464cab1fce67e5ba2a3f0701e1f8b1ea9dd0e44cbc1e40b1","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/gid"]},
"group#9ffed78d3b3f22523604c083c930b2165ceb751a2852e31082c8a08c4bb39f17":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ffed78d3b3f22523604c083c930b2165ceb751a2852e31082c8a08c4bb39f17","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mode"]},
"group#549c92f750c60291f6fde20c40d5fbfa3f7e5429dd992473f14b2b91e6c82ca0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"549c92f750c60291f6fde20c40d5fbfa3f7e5429dd992473f14b2b91e6c82ca0","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mdev","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mdev","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mdev"]},
"group#108864dc8cde2f267ef87d4afdafbdf79aeed6b3b869987bed36f73a753fc881":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"108864dc8cde2f267ef87d4afdafbdf79aeed6b3b869987bed36f73a753fc881","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.ci","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.ci","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.ci"]},
"group#58905f00adcb0693743494bacbb80c876b59780a3a8b87adc499665dfc3e715b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58905f00adcb0693743494bacbb80c876b59780a3a8b87adc499665dfc3e715b","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.gi","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.gi","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.gi"]},
"group#1a4b95a689470863bf7ac95490db3a51174e841b9e1925f5c6ac76df117b5e99":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_639","chunk_sha256":"e9e965f22fd7684a8a69c375b1e112fc7ccd300d85bf54162aa332b43d30619c","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"1a4b95a689470863bf7ac95490db3a51174e841b9e1925f5c6ac76df117b5e99","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice/properties/mig.uuid","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice/properties/mig.uuid","method_input:update_device#/methods/update_device/args/$defs/GpuDevice/properties/mig.uuid"]},
"group#4cbb6d9aa2a2ebb2eeb97e2e55f8f51e9bdc1fca7b842d8aa78f26fc70978c46":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4cbb6d9aa2a2ebb2eeb97e2e55f8f51e9bdc1fca7b842d8aa78f26fc70978c46","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/nictype","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/nictype","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/nictype","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/nictype","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/nictype"]},
"group#0a0124de5f7bc22019e0b79bb4fe3b83b71e73d13ca7e2e5456f9c24790da269":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"0a0124de5f7bc22019e0b79bb4fe3b83b71e73d13ca7e2e5456f9c24790da269","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/parent","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/parent","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/parent"]},
"group#d8025b5a572374213d34dc64c4348b7c2bd2c2d1b0ae571546c8691e30d439c5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d8025b5a572374213d34dc64c4348b7c2bd2c2d1b0ae571546c8691e30d439c5","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/name","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/name","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/name"]},
"group#5939d5fd76ef22d503d7d11452be7c78405b08b93c57d40e85f03143000d0fcd":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1785","chunk_sha256":"9a5160e9568334e3e3a4b42f6464ce53631d4a8fb3c162af2181d8f5915bc4f9","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"5939d5fd76ef22d503d7d11452be7c78405b08b93c57d40e85f03143000d0fcd","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/hwaddr","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/hwaddr","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/hwaddr"]},
"group#4c2760d5d0e46a2f96096122f433a262b32a12834e0c5a62199c228eb903be35":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c2760d5d0e46a2f96096122f433a262b32a12834e0c5a62199c228eb903be35","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice/properties/mtu","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice/properties/mtu","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice/properties/mtu"]},
"group#51f66725d49107fac628052e55592c175528ee7d30a654b8a4915a6dfcfb1e94":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4634","chunk_sha256":"2df5cd214f3543daf8d7275b8acd358ac8345a034515d4e6c04d8d8c068bf591","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"51f66725d49107fac628052e55592c175528ee7d30a654b8a4915a6dfcfb1e94","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/connect","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/connect","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/connect","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/connect","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/connect"]},
"group#d9cc0e8c1ffca47bbfea113e325d2807d13f87a9c1b019c36ebe6a3103a2212a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d9cc0e8c1ffca47bbfea113e325d2807d13f87a9c1b019c36ebe6a3103a2212a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/listen","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/listen","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/listen","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/listen","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/listen"]},
"group#a93ef51077b725f4bd0ac4e2485927e249a9b597e5c3b6777a0a79352627bec5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a93ef51077b725f4bd0ac4e2485927e249a9b597e5c3b6777a0a79352627bec5","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/bind","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/bind","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/bind","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/bind","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/bind"]},
"group#d21ee51ee18a3923c55e8064c7dfec261c5f075297fbd87be846c1ef8ab9448f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d21ee51ee18a3923c55e8064c7dfec261c5f075297fbd87be846c1ef8ab9448f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/nat","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/nat","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/nat"]},
"group#390eb3a90fe46e742c703001e2ee526c5fcc19d950232836da4f43d0e95b6419":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"390eb3a90fe46e742c703001e2ee526c5fcc19d950232836da4f43d0e95b6419","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/proxy_protocol","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/proxy_protocol","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/proxy_protocol"]},
"group#eb301d444d4cd6b25f67cde34c8902d6cc80ba94285f5d30ba749082200b2c00":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb301d444d4cd6b25f67cde34c8902d6cc80ba94285f5d30ba749082200b2c00","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/uid"]},
"group#928e8339de64880f3165139eb6bb3e3e61663a254a66bea1e0e5091820d20108":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"928e8339de64880f3165139eb6bb3e3e61663a254a66bea1e0e5091820d20108","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/gid"]},
"group#aba8a8c87b7bfaf1c0a1c00fb98296b6a858c8a337354dd8f72b47e7a72c0a35":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aba8a8c87b7bfaf1c0a1c00fb98296b6a858c8a337354dd8f72b47e7a72c0a35","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/mode"]},
"group#9d71ee89cf993e0d170a65a9d47e4853ebde74834c657632f1a5f3379f94d478":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d71ee89cf993e0d170a65a9d47e4853ebde74834c657632f1a5f3379f94d478","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/security.uid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/security.uid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/security.uid"]},
"group#ab07eb5c9d0ffb60ba8bfae8a2dd34be74c2ddac3f7a4e5f4110027c089b3154":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab07eb5c9d0ffb60ba8bfae8a2dd34be74c2ddac3f7a4e5f4110027c089b3154","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice/properties/security.gid","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice/properties/security.gid","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice/properties/security.gid"]},
"group#a36aa352c6622dbf151d455b877c89553c31db93deb34d43c721e8b9621a2b41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a36aa352c6622dbf151d455b877c89553c31db93deb34d43c721e8b9621a2b41","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/vendorid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/vendorid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/vendorid"]},
"group#989813f011d41fce665ede355d5b3e2f926172bf0bd6c2a4df8e1798a52f068e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"989813f011d41fce665ede355d5b3e2f926172bf0bd6c2a4df8e1798a52f068e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/productid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/productid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/productid"]},
"group#8268a6d0db8dfc1df56452d718e701d386fd33556315ca50b6a164f044700188":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8268a6d0db8dfc1df56452d718e701d386fd33556315ca50b6a164f044700188","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/pci","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/pci","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/pci"]},
"group#8eb0eff291f28dae27b5bf25093138f7943a6133cb10c56405150e33c2e61bd1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eb0eff291f28dae27b5bf25093138f7943a6133cb10c56405150e33c2e61bd1","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/uid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/uid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/uid"]},
"group#0e43fda1de3a1b810afd4d6408d4e0ae149f6f627c83336e2183922d1d6469fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e43fda1de3a1b810afd4d6408d4e0ae149f6f627c83336e2183922d1d6469fc","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/gid","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/gid","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/gid"]},
"group#23bc5ab5d1cad360fa9956f0cfafc9b6f7e82606f9f40ed6dd0d7962f9a5511d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"23bc5ab5d1cad360fa9956f0cfafc9b6f7e82606f9f40ed6dd0d7962f9a5511d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/mode","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/mode","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/mode"]},
"group#c7c203b89dd6c5a4e55f4043d08aad7bb86d2cd1a6d7eaea77befe1cb3f3fc1d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7c203b89dd6c5a4e55f4043d08aad7bb86d2cd1a6d7eaea77befe1cb3f3fc1d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice/properties/required","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice/properties/required","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice/properties/required"]},
"group#0573e26939825b4dc563b6e4625e2b282ff00a7364451d94cfc10189f9d5212f":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11723","chunk_sha256":"a43cf6f1d8e7041d174e480d5615e993dadfe8d25fff0f331a22aa5154ddcd4c","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0573e26939825b4dc563b6e4625e2b282ff00a7364451d94cfc10189f9d5212f","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice/properties/path","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice/properties/path","method_input:update_device#/methods/update_device/args/$defs/TpmDevice/properties/path","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/path","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/path"]},
"group#55ed544db6c692eb8dc123dabef56302195f4b184e86749ec34ec455f29b5011":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"55ed544db6c692eb8dc123dabef56302195f4b184e86749ec34ec455f29b5011","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice/properties/pathrm","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice/properties/pathrm","method_input:update_device#/methods/update_device/args/$defs/TpmDevice/properties/pathrm","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/pathrm","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/pathrm"]},
"group#d63cb10f16d8681b688e90f5e223d9ba323287d61e2ecd7609f827d879cf0d46":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d63cb10f16d8681b688e90f5e223d9ba323287d61e2ecd7609f827d879cf0d46","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice/properties/address","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice/properties/address","method_input:update_device#/methods/update_device/args/$defs/PciDevice/properties/address","state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/address","state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/address"]},
"group#fa003c8e750fb44092b6d74e185b9fb383e7595d926071ec239de11731caa015":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_60","chunk_sha256":"116c7cce223a7a884f424c307284a2e3a9d14d0b0faf12a8c40dd5ea2a5c8766","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fa003c8e750fb44092b6d74e185b9fb383e7595d926071ec239de11731caa015","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice/properties/firmware","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice/properties/firmware","method_input:update_device#/methods/update_device/args/$defs/PciDevice/properties/firmware"]},
"group#0338fb9d541c0b0320f780a649c3cd711b92d01b038e301402035a763325f382":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0338fb9d541c0b0320f780a649c3cd711b92d01b038e301402035a763325f382","unstructured":"yes","targets":["state#/fields/instances"]},
"group#2a015454cc57a9437688eecdf8c3e93ecc928ba45b1f0a83a08a6b1f60252a46":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a015454cc57a9437688eecdf8c3e93ecc928ba45b1f0a83a08a6b1f60252a46","unstructured":"yes","targets":["state#/fields/instances/field_type/array"]},
"group#b305b7732315dd56f630a658d8ade72db7a2f30f80bdea4220cabb59d8f51932":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b305b7732315dd56f630a658d8ade72db7a2f30f80bdea4220cabb59d8f51932","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config/field_type/map"]},
"group#bcda20cc3cde7463655cf6e4db18beeddbbfd23d9ce9b72593845ffd3458105f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcda20cc3cde7463655cf6e4db18beeddbbfd23d9ce9b72593845ffd3458105f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/config/field_type/map/@key"]},
"group#37b031285314de931bb27a78eb05982e8bae2e2cff462cf3934bac737b680b7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"37b031285314de931bb27a78eb05982e8bae2e2cff462cf3934bac737b680b7b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array"]},
"group#1387055c1b35066223b0175c94d666d3e4fc9adb4c02f26916c404127f67581c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1387055c1b35066223b0175c94d666d3e4fc9adb4c02f26916c404127f67581c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0"]},
"group#f85f4145bab316bb01ddc30a4ad2b2686d0cc96f2889de45b0ef3cbafb5de6bf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f85f4145bab316bb01ddc30a4ad2b2686d0cc96f2889de45b0ef3cbafb5de6bf","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/acceleration"]},
"group#86e398ad56da7a23e0a1e64354c2afc0683e216aeef30b4e8f37b27f2d232629":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"86e398ad56da7a23e0a1e64354c2afc0683e216aeef30b4e8f37b27f2d232629","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/boot.priority"]},
"group#952db0affe79afb8850d48ab9eef76fff09a92648cf561feee073692b71db2b3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"952db0affe79afb8850d48ab9eef76fff09a92648cf561feee073692b71db2b3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/connected"]},
"group#26f68ffddfc16c5cd1b015f75003c35a92ee4a1d16cffa58abf0db8fb013a5ee":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"26f68ffddfc16c5cd1b015f75003c35a92ee4a1d16cffa58abf0db8fb013a5ee","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/gvrp"]},
"group#a819f86cb88f62a50e0898c774cd326192cae54ed9f8befd96d7ec112973188f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a819f86cb88f62a50e0898c774cd326192cae54ed9f8befd96d7ec112973188f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/host_name"]},
"group#e108573ac88e10160d57070b98cd29d36f1b40f89dab685b530b07495e68d3a0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e108573ac88e10160d57070b98cd29d36f1b40f89dab685b530b07495e68d3a0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/hwaddr"]},
"group#fe2cba39c1283f8dac4b6600e0028298b8c6b927d30b40dc031c02fad15f626e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fe2cba39c1283f8dac4b6600e0028298b8c6b927d30b40dc031c02fad15f626e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/io.bus"]},
"group#9b8940fce7e1eda1de0ca960ff703b2168dbdc23a0f8c10b140eb151ee47dec1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b8940fce7e1eda1de0ca960ff703b2168dbdc23a0f8c10b140eb151ee47dec1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.address"]},
"group#6d657cf792fbb1ef4a5825aaaf0dbb93f030772675858f22317a4fff87719378":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6d657cf792fbb1ef4a5825aaaf0dbb93f030772675858f22317a4fff87719378","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.gateway"]},
"group#822aab05520233782293e954cc155f4eb6548e1567b2b0676eb21619e6721d1f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"822aab05520233782293e954cc155f4eb6548e1567b2b0676eb21619e6721d1f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_address"]},
"group#34b74334acfb77bd9c3efbe3d08f2a2d5cb5ab30fff439caf6548b039cee3629":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34b74334acfb77bd9c3efbe3d08f2a2d5cb5ab30fff439caf6548b039cee3629","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_tables"]},
"group#ec5ba1e19fc91a86c539c22f0cb92dafdc9efc9376aaa1401e85539d6e709c06":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ec5ba1e19fc91a86c539c22f0cb92dafdc9efc9376aaa1401e85539d6e709c06","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.routes"]},
"group#5b673c369dc0f32e51b7ca693eda2665e1b685aff028177763a449d10a2d218b":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_baa9c5ddd43e21cbf29d395f_structured-v3_21","chunk_sha256":"eb1204018c0f3825c417af2a229183ff082bd8ddcfae7da48737ff0b06049a06","source_sha256":"fab2956552a748c651335beb9cd6b43e3a6035abe33c783e0e887c71a4ad71d1","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/rules/rev4/ssp.sch","version_id":"ver_baa9c5ddd43e21cbf29d395f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5b673c369dc0f32e51b7ca693eda2665e1b685aff028177763a449d10a2d218b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.address"]},
"group#8eb80fc867f351128d3cfa8c83f55fe7bc938c53b9ade6faf6ac42e6101cf577":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8eb80fc867f351128d3cfa8c83f55fe7bc938c53b9ade6faf6ac42e6101cf577","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.gateway"]},
"group#243804ed5c8297c38f8639ba0724e7ab2c6417169827604999ac2fc221e1b5bc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"243804ed5c8297c38f8639ba0724e7ab2c6417169827604999ac2fc221e1b5bc","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.routes"]},
"group#11dada6d098699830c69ee6460c0fb772337da4900c8600481f4b6934cf902c7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"11dada6d098699830c69ee6460c0fb772337da4900c8600481f4b6934cf902c7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.egress"]},
"group#f3e0c3ad8e6c38a4741b55815594a024ceeaa171647111d683d2a86db807c4e1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f3e0c3ad8e6c38a4741b55815594a024ceeaa171647111d683d2a86db807c4e1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.ingress"]},
"group#d367b4b3da64c1c71cffda5a93f36a3e966cbf1d8354a35c1d68b63fa08be00e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d367b4b3da64c1c71cffda5a93f36a3e966cbf1d8354a35c1d68b63fa08be00e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.max"]},
"group#07d286bf7c9bf1286e61b6cc46881463671f6917d0497d140e04bededd97b536":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"07d286bf7c9bf1286e61b6cc46881463671f6917d0497d140e04bededd97b536","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/limits.priority"]},
"group#c5b8710d8fda0c2b50ef09a8f3af01a7c1bc07f7d3edd73186b4951ad48ff36c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c5b8710d8fda0c2b50ef09a8f3af01a7c1bc07f7d3edd73186b4951ad48ff36c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/mode"]},
"group#b7931935c6e8a7712811fe19ade7da4b11ba59d8ca298545ca4ddc36fc98cad0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b7931935c6e8a7712811fe19ade7da4b11ba59d8ca298545ca4ddc36fc98cad0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/mtu"]},
"group#73d1c792145442a0f77ac30ba9de85b29188a5c5a19c553bc73281a654e0979b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73d1c792145442a0f77ac30ba9de85b29188a5c5a19c553bc73281a654e0979b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/name"]},
"group#293753f56442533564911e3619e10f6a0915c2a691fcc37841f07279f03c4a60":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"293753f56442533564911e3619e10f6a0915c2a691fcc37841f07279f03c4a60","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/network"]},
"group#232a26898f105f7afd7528689e64345e9ce698b0d91a6402e21ff8d428e1d0a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"232a26898f105f7afd7528689e64345e9ce698b0d91a6402e21ff8d428e1d0a6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/parent"]},
"group#0ecb48ee8ed3ae177a7ce36314444aa59eb3f5e58b99bcbb3adebb61fed4a7f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ecb48ee8ed3ae177a7ce36314444aa59eb3f5e58b99bcbb3adebb61fed4a7f6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/pci"]},
"group#8147a94914b439e6ec1a050fed847e00f892cfd5e1778ecda7c40c2817f676ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8147a94914b439e6ec1a050fed847e00f892cfd5e1778ecda7c40c2817f676ce","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/productid"]},
"group#c74c6ace326d546de5290ef6351d8aad3c878138ee86dd256bd96a58a05bf0fe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c74c6ace326d546de5290ef6351d8aad3c878138ee86dd256bd96a58a05bf0fe","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/queue.tx.length"]},
"group#a552c4540538a5073266de6550dcf6a074661ee2cbb9523107fbf0c1bd65c878":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a552c4540538a5073266de6550dcf6a074661ee2cbb9523107fbf0c1bd65c878","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.acls"]},
"group#eabc35e4a73da7e8ace0ee59386b648650b38f650f77b5ac0ae5828c819a94f2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eabc35e4a73da7e8ace0ee59386b648650b38f650f77b5ac0ae5828c819a94f2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv4_filtering"]},
"group#748e9a632414a779c43520bf2359913747619db26bf7b9b8a500f5c907863d8b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"748e9a632414a779c43520bf2359913747619db26bf7b9b8a500f5c907863d8b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv6_filtering"]},
"group#cf5a19d8f07e4d83f91038e256e7950986537046337bcf68e57fcc2752427817":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cf5a19d8f07e4d83f91038e256e7950986537046337bcf68e57fcc2752427817","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.mac_filtering"]},
"group#2e067e69f01bfdb07c6d68738c960692422fa9cb86ef57163e546d03fe7eed35":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2e067e69f01bfdb07c6d68738c960692422fa9cb86ef57163e546d03fe7eed35","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/security.port_isolation"]},
"group#d074befdcb6d18272a94ff45d803cc125e79b79495ab87dacbb3498fb13b09a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d074befdcb6d18272a94ff45d803cc125e79b79495ab87dacbb3498fb13b09a0","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/type"]},
"group#9bb1d1ba6724289de0a9c0f5e8392dd661e5664a34b768665409144cd1db6840":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bb1d1ba6724289de0a9c0f5e8392dd661e5664a34b768665409144cd1db6840","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vendorid"]},
"group#43233b4a52b248e548bac8d0aa1e11b4cb590c1f2d25b34afc85ff175f82eb63":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"43233b4a52b248e548bac8d0aa1e11b4cb590c1f2d25b34afc85ff175f82eb63","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vlan"]},
"group#617b2925ad4526f260379d8b529569752b86820576e44d23f12d3e15a2bf7599":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"617b2925ad4526f260379d8b529569752b86820576e44d23f12d3e15a2bf7599","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vlan.tagged"]},
"group#821cfb3d5cbaee447085caab639af64f08672c2a3ff1b890f980943b78d7b68e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"821cfb3d5cbaee447085caab639af64f08672c2a3ff1b890f980943b78d7b68e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/0/object/vrf"]},
"group#5df14b8476e46f7f5d9ec79d93d0f9ab340ffd9606312c5f326289d7d98d2bea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5df14b8476e46f7f5d9ec79d93d0f9ab340ffd9606312c5f326289d7d98d2bea","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1"]},
"group#df9fe41c6ae636ba560a36fca9ea83c330f6c1c14e54d64000fefde3c347cdfd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"df9fe41c6ae636ba560a36fca9ea83c330f6c1c14e54d64000fefde3c347cdfd","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/boot.priority"]},
"group#961be30e146e640ca3ed2ba7cd0b25e708ed0fc1e5ebf0075c497a2298482ede":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"961be30e146e640ca3ed2ba7cd0b25e708ed0fc1e5ebf0075c497a2298482ede","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/ceph.cluster_name"]},
"group#c58d73ac1dee29c1eadfbbbab7696961d80d6ce0a24fd2a7b5b3ba818f0c2b88":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c58d73ac1dee29c1eadfbbbab7696961d80d6ce0a24fd2a7b5b3ba818f0c2b88","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/ceph.user_name"]},
"group#4b63a81725df33fce327c61805946430b12e743d1d3044355dcae8671697d680":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4b63a81725df33fce327c61805946430b12e743d1d3044355dcae8671697d680","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/io.bus"]},
"group#f66feaf826a1f1765047cf78d0ab7314dea1cd538b4c9578ee526df2305958bd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f66feaf826a1f1765047cf78d0ab7314dea1cd538b4c9578ee526df2305958bd","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/io.cache"]},
"group#211bc2be7307bbaa76285c59f34d5cbce9db610f59c9edf2e230b365e51c5a65":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"211bc2be7307bbaa76285c59f34d5cbce9db610f59c9edf2e230b365e51c5a65","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.max"]},
"group#362a3508dbd424e9e5c4dd3fbc307101c3826b1564980e32e85de8fba58f84c7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"362a3508dbd424e9e5c4dd3fbc307101c3826b1564980e32e85de8fba58f84c7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.read"]},
"group#596373ec3a6f8804d1f5615b929b683bb78c946bf6114689a541b25d0ec78f66":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"596373ec3a6f8804d1f5615b929b683bb78c946bf6114689a541b25d0ec78f66","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/limits.write"]},
"group#b812bab374ae34d046b8f00d444abc480aa64c81f57a5743c5f0e9d7ed8c5099":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b812bab374ae34d046b8f00d444abc480aa64c81f57a5743c5f0e9d7ed8c5099","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/path"]},
"group#652a4f3a2a6a5b05a7e5e9b2955d0be9ac9e81e18439d8409bb62a6b8578dcd5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"652a4f3a2a6a5b05a7e5e9b2955d0be9ac9e81e18439d8409bb62a6b8578dcd5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/pool"]},
"group#61c31ae4f54fe4fa863f03f0bf976d4fc738df4457ffded1226785d5ccb17d75":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"61c31ae4f54fe4fa863f03f0bf976d4fc738df4457ffded1226785d5ccb17d75","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/propagation"]},
"group#30c8c194cb45a428510b830fc8c97fb71aa73360ababf9a7efdda69b28077a06":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"30c8c194cb45a428510b830fc8c97fb71aa73360ababf9a7efdda69b28077a06","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/raw.mount.options"]},
"group#6b9404d3e8fdc05ada71f3ab51131762dcb89d2283061720eacc240a033bb0ed":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6b9404d3e8fdc05ada71f3ab51131762dcb89d2283061720eacc240a033bb0ed","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/readonly"]},
"group#47d97670c8c9d59fa84a04d5880c573b3a2aba075cb8964bf17c7068b2814669":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"47d97670c8c9d59fa84a04d5880c573b3a2aba075cb8964bf17c7068b2814669","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/recursive"]},
"group#b9d72021b4011c94194848dbb6899676e5f4c756b79905cb39e9234bfe05ff75":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b9d72021b4011c94194848dbb6899676e5f4c756b79905cb39e9234bfe05ff75","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/required"]},
"group#62297da2ea7eaeb40f672b7ec4d2ea7a46c067578b8a84c4c0c292c150b2720b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"62297da2ea7eaeb40f672b7ec4d2ea7a46c067578b8a84c4c0c292c150b2720b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/shift"]},
"group#1e23d408e7976cbdd5ea30782e3e5a5ecf424fd95ca45cc00297ddcb08bcee32":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e23d408e7976cbdd5ea30782e3e5a5ecf424fd95ca45cc00297ddcb08bcee32","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/size"]},
"group#c4c32f1ae0c31be5a069142facbb4358a82155a1df602cfc617379e978c1618c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c4c32f1ae0c31be5a069142facbb4358a82155a1df602cfc617379e978c1618c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/size.state"]},
"group#f5c1a67bf41d3793773f2e6493e5b30fe894ebd50b03eb4443dd31f2f5d75851":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5c1a67bf41d3793773f2e6493e5b30fe894ebd50b03eb4443dd31f2f5d75851","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/source"]},
"group#67828452b32487abb298c9a97a0a411a1290fc77eada71d226e93268298256cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67828452b32487abb298c9a97a0a411a1290fc77eada71d226e93268298256cc","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/type"]},
"group#5c401e4ad6146ea2bd8de1b1699570df7131bc5d108ff20cf48b772883f832a3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5c401e4ad6146ea2bd8de1b1699570df7131bc5d108ff20cf48b772883f832a3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/1/object/wwn"]},
"group#59440f061418ca6e22c3a51ff8ce2822ba9dc3fb5929becf278fd8219842c13c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"59440f061418ca6e22c3a51ff8ce2822ba9dc3fb5929becf278fd8219842c13c","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10"]},
"group#52d8da49167e6f4c27ccb9c0860830bfa68eb1392b03799ef1a3c0b509fc7c26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52d8da49167e6f4c27ccb9c0860830bfa68eb1392b03799ef1a3c0b509fc7c26","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/firmware"]},
"group#0622e2bba3680c23f50deb05a4cc04c4c06b7725051127463e9b89e106564ed9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0622e2bba3680c23f50deb05a4cc04c4c06b7725051127463e9b89e106564ed9","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/10/object/type"]},
"group#1a695e04157f09d0670bad8ab53957f90ca7fbf746dd4b26342f00a64b761042":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1a695e04157f09d0670bad8ab53957f90ca7fbf746dd4b26342f00a64b761042","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/11"]},
"group#1f5ee59c6259ee96b131cc4caeb97badbc00b2e8c8d562fa4dcc2525ea987262":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_51bbe785b2ad7aa5ac3087e7_structured-v3_3","chunk_sha256":"37fc7a2d98959d949c67fb5e8620a871bfde8c730604f6db5711aa018e2a3b20","source_sha256":"36c920396bcadbb6d764bbf0dc3c9f464830912aed8f3b189120463bc679bc2b","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/content/rev5/resources/xml/fedramp_values.xml","version_id":"ver_51bbe785b2ad7aa5ac3087e7"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1f5ee59c6259ee96b131cc4caeb97badbc00b2e8c8d562fa4dcc2525ea987262","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/11/object/type"]},
"group#4d6991cca681af371d36b1e4549cc237b32eb8555040fdb82cf9bd31c5dfeec8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4d6991cca681af371d36b1e4549cc237b32eb8555040fdb82cf9bd31c5dfeec8","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2"]},
"group#98a34789de0edf9a23b76f1861c33c67e0be93f244ec0e7a203298e8d23b3941":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98a34789de0edf9a23b76f1861c33c67e0be93f244ec0e7a203298e8d23b3941","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/gid"]},
"group#16173229e57c227c2cd2da0c135b1a3f74d25f267044bd7ab5f3619873c578bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16173229e57c227c2cd2da0c135b1a3f74d25f267044bd7ab5f3619873c578bd","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/major"]},
"group#12cde634a8bca636bc4e58697b0fb8d2807ebca7373676e560ea2170b238a2e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12cde634a8bca636bc4e58697b0fb8d2807ebca7373676e560ea2170b238a2e6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/minor"]},
"group#025fda96b1e8ed706e7166d3c0ea8ef423b11961b7e6810513ef1412a9797cdd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"025fda96b1e8ed706e7166d3c0ea8ef423b11961b7e6810513ef1412a9797cdd","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/mode"]},
"group#922125e1adc4b16339340694c7614ca8fef9408ba97c3f5b09060eddad1fb72a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"922125e1adc4b16339340694c7614ca8fef9408ba97c3f5b09060eddad1fb72a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/path"]},
"group#4ca71e6e55701dce7b50452b1845ae4db73811a053a1b0761330131f8da88a95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ca71e6e55701dce7b50452b1845ae4db73811a053a1b0761330131f8da88a95","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/required"]},
"group#90bdb6921e31a17f0c41efc429483e3e2e224d85f5655e3b20bfc4be6fa29d78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90bdb6921e31a17f0c41efc429483e3e2e224d85f5655e3b20bfc4be6fa29d78","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/source"]},
"group#73f5d08c2fc368623f4d8f931d1dfc04c3b678e03e31e9d0377e405689f7ead6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73f5d08c2fc368623f4d8f931d1dfc04c3b678e03e31e9d0377e405689f7ead6","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/type"]},
"group#fd7179a51bcd7b85d25e7ebd1804ee96329d1a587b75560927ea4200826e6e3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fd7179a51bcd7b85d25e7ebd1804ee96329d1a587b75560927ea4200826e6e3c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/2/object/uid"]},
"group#8773d001d088861cb0e308a49edcf71d407bc3419d7e1a3852c6ee259ffe9777":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8773d001d088861cb0e308a49edcf71d407bc3419d7e1a3852c6ee259ffe9777","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3"]},
"group#308b62b6700c661d0d846152c1805270c03db5ef516af37317b9392dbaf5644d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"308b62b6700c661d0d846152c1805270c03db5ef516af37317b9392dbaf5644d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/gid"]},
"group#3c42c6e66c16aa937ee4550a40ef38516692dcf6c8b9d941c909ee55922b1138":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c42c6e66c16aa937ee4550a40ef38516692dcf6c8b9d941c909ee55922b1138","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/major"]},
"group#17eb830c545301bff508bc2adf373a4d78345270534d650b39ed569411997362":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17eb830c545301bff508bc2adf373a4d78345270534d650b39ed569411997362","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/minor"]},
"group#f977bd5543ba0366be5adeadd94f703488dcf86bf3a7a391dacab061f58cbf5b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f977bd5543ba0366be5adeadd94f703488dcf86bf3a7a391dacab061f58cbf5b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/mode"]},
"group#c7602ef6bbcf9ba1b64fb642f7535512a7b23b9afd367d825158601a00b3d836":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7602ef6bbcf9ba1b64fb642f7535512a7b23b9afd367d825158601a00b3d836","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/path"]},
"group#c4a1ccb9a645057b9b2d94e415e24a6534c42381d6716c9a0256a0cf3c68366b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4a1ccb9a645057b9b2d94e415e24a6534c42381d6716c9a0256a0cf3c68366b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/required"]},
"group#28d22f2d35291a99036f64b4db339630aeed3496bee50d26896a2394b6001b1b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28d22f2d35291a99036f64b4db339630aeed3496bee50d26896a2394b6001b1b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/source"]},
"group#cdcc26e251c06ebfa398303f1bfaf311f8f899da611b0da1143b5016fbf3df48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdcc26e251c06ebfa398303f1bfaf311f8f899da611b0da1143b5016fbf3df48","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/type"]},
"group#e0b404a9eae9cf0dc96a40d50d10798df45132ae4cbb8fc83ec7e2d4aaf9025d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_54","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"e0b404a9eae9cf0dc96a40d50d10798df45132ae4cbb8fc83ec7e2d4aaf9025d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/3/object/uid"]},
"group#ae97b1b1a7692e20fa01c93fcfaa0aa7d2d63237b853e894f8d9566f23415995":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae97b1b1a7692e20fa01c93fcfaa0aa7d2d63237b853e894f8d9566f23415995","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4"]},
"group#3b745e281abdc74e20447bf9666fafcd196c76097a6f6b83be942a1acda194c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3b745e281abdc74e20447bf9666fafcd196c76097a6f6b83be942a1acda194c7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/busnum"]},
"group#f802ac098ff5586a1563acc1c6de15c1e8bb442b54511f12bcf36c0a3d7bcd5b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f802ac098ff5586a1563acc1c6de15c1e8bb442b54511f12bcf36c0a3d7bcd5b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/devnum"]},
"group#bf7b4f544f507f1b4db33586651060054d13fc5f1985d604cfccfad6634d6953":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bf7b4f544f507f1b4db33586651060054d13fc5f1985d604cfccfad6634d6953","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/gid"]},
"group#466d2baa4e4bad72276d576de3dbc57f63b7b99aa686650fc7873950841be4e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"466d2baa4e4bad72276d576de3dbc57f63b7b99aa686650fc7873950841be4e3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/mode"]},
"group#bee7f4e7e04280393f43b762a43ce0ed3e900fb3b3d056533356244f01fb2645":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bee7f4e7e04280393f43b762a43ce0ed3e900fb3b3d056533356244f01fb2645","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/productid"]},
"group#f6c08052320b715eda242f8db14cfc128c34aa0bfdb389aaff19303edd5319df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6c08052320b715eda242f8db14cfc128c34aa0bfdb389aaff19303edd5319df","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/required"]},
"group#a981bdf434ee55e5ba516351b361990f9b64aee9d42a0a6bf8d41c3ab616f720":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a981bdf434ee55e5ba516351b361990f9b64aee9d42a0a6bf8d41c3ab616f720","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/serial"]},
"group#8bb660e7c55e19531af46a59bff8dfbc2c9c6d5a2bf4256d14c4ed4c4640014f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8bb660e7c55e19531af46a59bff8dfbc2c9c6d5a2bf4256d14c4ed4c4640014f","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/type"]},
"group#1c21aacd624141e97c6da149a51ec99dfc160ae2e549dd7ee13fa2983921f086":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1c21aacd624141e97c6da149a51ec99dfc160ae2e549dd7ee13fa2983921f086","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/uid"]},
"group#3d7761916465e20e0599d8be57f603cb360a29800265e3a30c80c95408adeb2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d7761916465e20e0599d8be57f603cb360a29800265e3a30c80c95408adeb2d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/4/object/vendorid"]},
"group#2852fb97e5e949d7905d5a3f848a3b15b3ba8fb123cc59ed9bf37f19c80f60e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2852fb97e5e949d7905d5a3f848a3b15b3ba8fb123cc59ed9bf37f19c80f60e2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5"]},
"group#06e6cae5aae6cafaeb17c893910cae1bdcad0e6e363ea9cc42339b52d8619b4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06e6cae5aae6cafaeb17c893910cae1bdcad0e6e363ea9cc42339b52d8619b4f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/gid"]},
"group#c02c25dbc5fc892d848f624892f671773adfc42b076952757f4a3636d62b4fa5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c02c25dbc5fc892d848f624892f671773adfc42b076952757f4a3636d62b4fa5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/id"]},
"group#ce734f2d9551d75a2d7642d3304d8ede8d6ae27d12e2094d98056138528c7c76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce734f2d9551d75a2d7642d3304d8ede8d6ae27d12e2094d98056138528c7c76","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mdev"]},
"group#8441f49b31dda4305fc6792a756ba8975315244d6451e8700d2577e4883d1b9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8441f49b31dda4305fc6792a756ba8975315244d6451e8700d2577e4883d1b9f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.ci"]},
"group#6e8d5f7368e09e90e4a2d4b65af3d142d14911a73da7bdcf4153c46b03a2c380":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e8d5f7368e09e90e4a2d4b65af3d142d14911a73da7bdcf4153c46b03a2c380","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.gi"]},
"group#f2b9519b687fd56cdbc3a6bf8ef91a14dc1b9925ade8bdde997cde05e5d1d23d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2b9519b687fd56cdbc3a6bf8ef91a14dc1b9925ade8bdde997cde05e5d1d23d","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mig.uuid"]},
"group#31ee77c605f565f317e178e00713ef67135eff7a5a4228dbdd697dafa83e5060":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31ee77c605f565f317e178e00713ef67135eff7a5a4228dbdd697dafa83e5060","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/mode"]},
"group#6ee0c1929682b26c5a3bd0a8d7a93402a6a640f01a9ddb8d52993ab54e64931a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ee0c1929682b26c5a3bd0a8d7a93402a6a640f01a9ddb8d52993ab54e64931a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/pci"]},
"group#57f99f71e871f536a0cb071a57b017f1f28dac68c37d5037c6cc88f1c721b62a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57f99f71e871f536a0cb071a57b017f1f28dac68c37d5037c6cc88f1c721b62a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/productid"]},
"group#1b4caaa6bb15d05c72e022994e844aec6ba9cf4d6ef3a7147915bdf7f15cfbfa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b4caaa6bb15d05c72e022994e844aec6ba9cf4d6ef3a7147915bdf7f15cfbfa","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/type"]},
"group#fd03097fe86a0fcfe93d187e31d71e3a0b567b8290b9d0081bc793d59f197aa0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fd03097fe86a0fcfe93d187e31d71e3a0b567b8290b9d0081bc793d59f197aa0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/uid"]},
"group#a8beee717d5a20c632cca2bd3b0e123bdacd9154d3e5998b408aa591672633b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a8beee717d5a20c632cca2bd3b0e123bdacd9154d3e5998b408aa591672633b8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/5/object/vendorid"]},
"group#c7370652a990fdf97ac1677e6bc105c2b9cedb2d7148e2ed44106fb5b06cf029":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c7370652a990fdf97ac1677e6bc105c2b9cedb2d7148e2ed44106fb5b06cf029","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6"]},
"group#2c6d6a6fad77096d22d53b5a5264f13335d6471c60f5179b8974f944b8c3181c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c6d6a6fad77096d22d53b5a5264f13335d6471c60f5179b8974f944b8c3181c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/hwaddr"]},
"group#3e20c5e662ecb6734780513f81647cf39e38f4d1f7f799f3c8b26b1d15b0fd8b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e20c5e662ecb6734780513f81647cf39e38f4d1f7f799f3c8b26b1d15b0fd8b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/mtu"]},
"group#1761f3328f9b0183fe6a5be82f5be79744812a9bb966f385781635e1eebf17dc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1761f3328f9b0183fe6a5be82f5be79744812a9bb966f385781635e1eebf17dc","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/name"]},
"group#4b5d2858b08e849d7d9d814104d92523828bff0c134205123f0940c3fb462d54":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b5d2858b08e849d7d9d814104d92523828bff0c134205123f0940c3fb462d54","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/parent"]},
"group#30f1216f8d3942002f96bc5e180486a397e062e3f6b19708a9051891338ad4cf":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"30f1216f8d3942002f96bc5e180486a397e062e3f6b19708a9051891338ad4cf","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/6/object/type"]},
"group#69967964595d4c5acba96c383f74d53ed92857af5bda1bc3c3417f1256f5ea8f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"69967964595d4c5acba96c383f74d53ed92857af5bda1bc3c3417f1256f5ea8f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7"]},
"group#104351f7c597dfbaa42d8faff6040fd39adfbe720014f9cd1c31535f680b32d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"104351f7c597dfbaa42d8faff6040fd39adfbe720014f9cd1c31535f680b32d6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/gid"]},
"group#8bf8f9aed60b085bffa7839f9ff511529350fec27459038d1193e306d1dc60a2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8bf8f9aed60b085bffa7839f9ff511529350fec27459038d1193e306d1dc60a2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/mode"]},
"group#a4b2f05e69277221c5509db41dad7838294659c7434099926e1cb0ad32f2c4b8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a4b2f05e69277221c5509db41dad7838294659c7434099926e1cb0ad32f2c4b8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/nat"]},
"group#f2f2928427b7d96a31f45240195e3ad7a3abcbdb1b6e373af56598ede9bc5bb2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f2f2928427b7d96a31f45240195e3ad7a3abcbdb1b6e373af56598ede9bc5bb2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/proxy_protocol"]},
"group#ba3c97c79fd11a2399c76a66574d7bf599c2c193dee72f05a9e3da3f4553629c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba3c97c79fd11a2399c76a66574d7bf599c2c193dee72f05a9e3da3f4553629c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/security.gid"]},
"group#079047834f4bbff31f8f957ce715d1f43a9a835ae39789bcfa14cba256ca3d75":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"079047834f4bbff31f8f957ce715d1f43a9a835ae39789bcfa14cba256ca3d75","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/security.uid"]},
"group#97d3e0de33f8989eafd6df54d89938efdad267a183809c01e83a4649c776be04":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97d3e0de33f8989eafd6df54d89938efdad267a183809c01e83a4649c776be04","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/type"]},
"group#527801ea64858dab3d2d933ce6b2fa9d8806ab301bb62bd5ae056d73200c2dd2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"527801ea64858dab3d2d933ce6b2fa9d8806ab301bb62bd5ae056d73200c2dd2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/7/object/uid"]},
"group#d7265e9fa8466a92e2ae09b313faf9bf50fa2941fdb7b0dbdd3b8ae1168efc0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d7265e9fa8466a92e2ae09b313faf9bf50fa2941fdb7b0dbdd3b8ae1168efc0a","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8"]},
"group#3d8ddaf3ca0250762b99b57a1ac047bc79367971f237af121ff1c9ba61932474":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3d8ddaf3ca0250762b99b57a1ac047bc79367971f237af121ff1c9ba61932474","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/gid"]},
"group#5e5d63a4399bef4e5f58318429f7a9f75a7945dac926df341f9629e752f44e2a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e5d63a4399bef4e5f58318429f7a9f75a7945dac926df341f9629e752f44e2a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/mode"]},
"group#6e01eda8fc8aa56fe6d94f0286e292b6e0ed54971b6d2c5bed69bfa19c7d598b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e01eda8fc8aa56fe6d94f0286e292b6e0ed54971b6d2c5bed69bfa19c7d598b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/pci"]},
"group#863f576c255a69ce80149d03e5079d3d014e553026a64d6a1c8be2ae7da1cd5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"863f576c255a69ce80149d03e5079d3d014e553026a64d6a1c8be2ae7da1cd5a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/productid"]},
"group#a14370e77c8465f5df75e81e30bd162feb3f9c57f364406533d913e5a5cb8314":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a14370e77c8465f5df75e81e30bd162feb3f9c57f364406533d913e5a5cb8314","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/required"]},
"group#5976871bb95cef5cdac4d4721a439c2093e0c9b7bce2093396d2e0be19ce4534":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5976871bb95cef5cdac4d4721a439c2093e0c9b7bce2093396d2e0be19ce4534","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/type"]},
"group#7491b72fc94cc8f653e248b4b30ffb9a678a09f869f185157146f45a84802ca5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7491b72fc94cc8f653e248b4b30ffb9a678a09f869f185157146f45a84802ca5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/uid"]},
"group#291677fee9fb1b45ce73c0cc129848b6735c5fa153895d0bb08ea5885a0b7315":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"291677fee9fb1b45ce73c0cc129848b6735c5fa153895d0bb08ea5885a0b7315","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/8/object/vendorid"]},
"group#7467aee779f7d18a91d6aa1f8de9ca2a94b3eb2a18008bee09f56ed0e946655c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7467aee779f7d18a91d6aa1f8de9ca2a94b3eb2a18008bee09f56ed0e946655c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9"]},
"group#6cc34e202ddb687e458d6b557fa4857bfb7ad5eb3cad671b9d4bf1c4a75907f8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cc34e202ddb687e458d6b557fa4857bfb7ad5eb3cad671b9d4bf1c4a75907f8","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/devices/field_type/array/object/device/field_type/one_of/9/object/type"]},
"group#5558c4cb8e9cbc9c447887a2808b46754137e147b0cd78b03cdb633b5ff57f9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5558c4cb8e9cbc9c447887a2808b46754137e147b0cd78b03cdb633b5ff57f9f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config/field_type/map"]},
"group#22aa8676befc87f43aa916eb17a6b65eca597c1e1bbe60a05149783ce985b363":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22aa8676befc87f43aa916eb17a6b65eca597c1e1bbe60a05149783ce985b363","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_config/field_type/map/@key"]},
"group#568252cd7b696527af892d87c99b85f8c3fb923e673621d9ca9758cc70c39161":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"568252cd7b696527af892d87c99b85f8c3fb923e673621d9ca9758cc70c39161","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array"]},
"group#70e8cef2dbf2f1726caa035ed9e1e5a3381c8e68c3db9c65794f46ecadd178ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"70e8cef2dbf2f1726caa035ed9e1e5a3381c8e68c3db9c65794f46ecadd178ec","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0"]},
"group#ef1948dbb482e8984e023cafbdc523ae09e00298171a9532de1e8d2d318e6225":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef1948dbb482e8984e023cafbdc523ae09e00298171a9532de1e8d2d318e6225","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/acceleration"]},
"group#c054cdab4f45d8c11ec3ec9c30549145def4ee011f5dd18124fc456deaa8adca":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c054cdab4f45d8c11ec3ec9c30549145def4ee011f5dd18124fc456deaa8adca","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/boot.priority"]},
"group#e10bf2b2b1516099c784c263c34aa9a84fcc15e3977bded968bea814d5e01af2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e10bf2b2b1516099c784c263c34aa9a84fcc15e3977bded968bea814d5e01af2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/connected"]},
"group#3adac58565cd0f9c9faa36e1bbdf43a05525783a983e9619074989301b9d007b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3adac58565cd0f9c9faa36e1bbdf43a05525783a983e9619074989301b9d007b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/gvrp"]},
"group#59e52bcbb5853d39408afe15fccb036a5bb00225372f06d61d40b75a2908b5c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"59e52bcbb5853d39408afe15fccb036a5bb00225372f06d61d40b75a2908b5c8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/host_name"]},
"group#850386fcba4bfae2257a7d7d127db2b260868273b9dfc9dee421a4ec2e3dfe40":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"850386fcba4bfae2257a7d7d127db2b260868273b9dfc9dee421a4ec2e3dfe40","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/hwaddr"]},
"group#42d260d66b4bc7677626b588c16882d494b7b870e2e235253f1e52f1e6be462d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1179","chunk_sha256":"cce6d6d9d362dc29230a480cd7e76105ebadb8aec1ddfe59eef80ea41d5cff35","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"42d260d66b4bc7677626b588c16882d494b7b870e2e235253f1e52f1e6be462d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/io.bus"]},
"group#f689bc785a9ed3f3b1a525e2414be42dd6adef22f0625f2fc64eb7f3e15491f6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f689bc785a9ed3f3b1a525e2414be42dd6adef22f0625f2fc64eb7f3e15491f6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.address"]},
"group#1ae0e4af78778e1f657d4ac86f48d7e74b7d293845b3d03052afa32376af5c61":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1ae0e4af78778e1f657d4ac86f48d7e74b7d293845b3d03052afa32376af5c61","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.gateway"]},
"group#a3fb1d9ed000b63b990cd122fa9060c825855cf0820ca9879af1c0c650d1eece":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3fb1d9ed000b63b990cd122fa9060c825855cf0820ca9879af1c0c650d1eece","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_address"]},
"group#9dc90c630592566d558d039736c7c06522a26ec10f3d083d692f175982a6929d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9dc90c630592566d558d039736c7c06522a26ec10f3d083d692f175982a6929d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.host_tables"]},
"group#9c3ceae70a614291b100548064cd310e4ddd4071c54104ea0707796045792dc6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9c3ceae70a614291b100548064cd310e4ddd4071c54104ea0707796045792dc6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv4.routes"]},
"group#2be32b397e97ec5f4a71ab2af5c07c25a661fe70b786de559623ac57de0d4caf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2be32b397e97ec5f4a71ab2af5c07c25a661fe70b786de559623ac57de0d4caf","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.address"]},
"group#c195655dffc415e1f33c70531f47765fa2204086e698c73f5c891e220996e417":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c195655dffc415e1f33c70531f47765fa2204086e698c73f5c891e220996e417","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.gateway"]},
"group#fa216d7ccf903f04e9294a489710aed2102522229a24198c18813ae78df94902":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fa216d7ccf903f04e9294a489710aed2102522229a24198c18813ae78df94902","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/ipv6.routes"]},
"group#84b2ae7e9cf3fbc560d383c388bf3e3ec3ca6fa63d1496cc24f4b1acb32c7d94":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"84b2ae7e9cf3fbc560d383c388bf3e3ec3ca6fa63d1496cc24f4b1acb32c7d94","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.egress"]},
"group#d18a2947d332d7a77ca086368c2109c0e51cca94796a7f44ea52beb354831d70":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d18a2947d332d7a77ca086368c2109c0e51cca94796a7f44ea52beb354831d70","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.ingress"]},
"group#850f14a77beb1b65382bd8e84fea0bb1ae32969d266d729283681f970e004351":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"850f14a77beb1b65382bd8e84fea0bb1ae32969d266d729283681f970e004351","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.max"]},
"group#a56d1ec005b40a1e860268078f839a3e8d62b3e582faa865b015ca7b2c353141":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a56d1ec005b40a1e860268078f839a3e8d62b3e582faa865b015ca7b2c353141","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/limits.priority"]},
"group#d906aafd9095a4be75c49ff73cb05dda29c605f09cf8b15de70756e3310ed494":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d906aafd9095a4be75c49ff73cb05dda29c605f09cf8b15de70756e3310ed494","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/mode"]},
"group#fe7de15b00f710c7d99e03f2643864c5e16a1dcb138b38e95d49be58421ba363":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe7de15b00f710c7d99e03f2643864c5e16a1dcb138b38e95d49be58421ba363","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/mtu"]},
"group#3d92457c2be2f26b66be40a249b749e1705d67acecda8e2214a998fe5be137d3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3d92457c2be2f26b66be40a249b749e1705d67acecda8e2214a998fe5be137d3","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/name"]},
"group#c798b728522cd4047f3b0a6e1557a69ccc06e636efe8fb12cb8d77d9f8428e29":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c798b728522cd4047f3b0a6e1557a69ccc06e636efe8fb12cb8d77d9f8428e29","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/network"]},
"group#dbdcb8696e4dd3e0ccbb11c767d8ab5ab2ef5d17d63f4526628d1dd6b36df04b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbdcb8696e4dd3e0ccbb11c767d8ab5ab2ef5d17d63f4526628d1dd6b36df04b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/parent"]},
"group#884fec346db3c8dccb259ec472cfa0143904128c529f9d7947261c2a92b1d6f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"884fec346db3c8dccb259ec472cfa0143904128c529f9d7947261c2a92b1d6f2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/pci"]},
"group#e9cb1b327efedd038b80d392487117c3d5b979df5731afcf013fe76e96f0c5cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9cb1b327efedd038b80d392487117c3d5b979df5731afcf013fe76e96f0c5cb","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/productid"]},
"group#0ca5a403da213f22c2fa22e6be312a91221102659fb2bc8a8fbcb86c51f44621":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ca5a403da213f22c2fa22e6be312a91221102659fb2bc8a8fbcb86c51f44621","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/queue.tx.length"]},
"group#c0d0a5f6a88777821f09c4791945dff9f876136f80fcf5104f510b87054e48a1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0d0a5f6a88777821f09c4791945dff9f876136f80fcf5104f510b87054e48a1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.acls"]},
"group#7c4a42fd5e8d6bd679b81e12e16cfc858d3c5b615233cc28b1ecae05e199a03d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7c4a42fd5e8d6bd679b81e12e16cfc858d3c5b615233cc28b1ecae05e199a03d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv4_filtering"]},
"group#5d1d6092e231349b0d45a1f16ecba4ce6d6c44e9f720220c4c1ae5fd7d15efea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5d1d6092e231349b0d45a1f16ecba4ce6d6c44e9f720220c4c1ae5fd7d15efea","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.ipv6_filtering"]},
"group#8523ca68915a6602bfeafceb48a3b82334606c6917c13ba9533467334536cadf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8523ca68915a6602bfeafceb48a3b82334606c6917c13ba9533467334536cadf","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.mac_filtering"]},
"group#acaadc1c1ef5dabd4ee349b45310ec9e6c3da0768dc65d36f7b21484a6125104":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"acaadc1c1ef5dabd4ee349b45310ec9e6c3da0768dc65d36f7b21484a6125104","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/security.port_isolation"]},
"group#22bbc800a63bdd5aa273972fae061d8b42a0278ae29de92360d44f82c08c1d26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22bbc800a63bdd5aa273972fae061d8b42a0278ae29de92360d44f82c08c1d26","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/type"]},
"group#e166cb403b6a82b36fa87c5ea726a8203d659dff60f977f82f2adc3e9e3398bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e166cb403b6a82b36fa87c5ea726a8203d659dff60f977f82f2adc3e9e3398bc","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vendorid"]},
"group#1418e4e992099b256af8ce1b888cff8cd5fcb6bd49a4f6130b2b174b026cf86e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1418e4e992099b256af8ce1b888cff8cd5fcb6bd49a4f6130b2b174b026cf86e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vlan"]},
"group#3ae267bf72ac2a4dee5571b94753f1a07dfe7e6308c700815bc9d0fd1ee25703":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3ae267bf72ac2a4dee5571b94753f1a07dfe7e6308c700815bc9d0fd1ee25703","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vlan.tagged"]},
"group#7e71b1f83c42e3c44cbfc8ba0a30de5ce14ff4e643eb59f11f3ad2480d6936bf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7e71b1f83c42e3c44cbfc8ba0a30de5ce14ff4e643eb59f11f3ad2480d6936bf","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/0/object/vrf"]},
"group#19db7514c5615f6f4ae95e2e8e0f2a2539eb05363e86d5ae38ecaebb7860a472":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"19db7514c5615f6f4ae95e2e8e0f2a2539eb05363e86d5ae38ecaebb7860a472","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1"]},
"group#f64349728f64bc2d723ad62fcd3d3b7dd5e6361142bcff75a31fabcd50198993":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f64349728f64bc2d723ad62fcd3d3b7dd5e6361142bcff75a31fabcd50198993","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/boot.priority"]},
"group#f92d1b2da0bc33bfdf82c6bb550a84341b31d14a0854a2a5bc732bf181fc7a83":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f92d1b2da0bc33bfdf82c6bb550a84341b31d14a0854a2a5bc732bf181fc7a83","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/ceph.cluster_name"]},
"group#ecfb9bca00c3ea44de77613c1d718ceff11bcdb0042119a153a0f076f99015c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"ecfb9bca00c3ea44de77613c1d718ceff11bcdb0042119a153a0f076f99015c5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/ceph.user_name"]},
"group#95a1ea1f8ec0dc562361f027255f1476b06800cacbb33991b265701190cba2f2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"95a1ea1f8ec0dc562361f027255f1476b06800cacbb33991b265701190cba2f2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/io.bus"]},
"group#9453433321526631e89006eb3ad7f8080acbf36eff26ee0953926f3e4c8a59ed":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9453433321526631e89006eb3ad7f8080acbf36eff26ee0953926f3e4c8a59ed","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/io.cache"]},
"group#5ab8d06ee0184b94b760d654c47ee114be35e20fa9761b6e1e539a982377cd8f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5ab8d06ee0184b94b760d654c47ee114be35e20fa9761b6e1e539a982377cd8f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.max"]},
"group#a36dbec0ed1944edbc2ee6ca2d4a3f82b0e5b1138e6b7e4df16b16d709badf9a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a36dbec0ed1944edbc2ee6ca2d4a3f82b0e5b1138e6b7e4df16b16d709badf9a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.read"]},
"group#c495f9ebe2693256e2fa037d43681b5ff049eb5bbe3f8b830bad86b7877d02fa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c495f9ebe2693256e2fa037d43681b5ff049eb5bbe3f8b830bad86b7877d02fa","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/limits.write"]},
"group#10853cd4bc7fd58e3aa1fdf498d13070e08f335e7684293ea4d6a00b6e8062a2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"10853cd4bc7fd58e3aa1fdf498d13070e08f335e7684293ea4d6a00b6e8062a2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/path"]},
"group#343a5b5291bad441db4cd6532db43cc1c4d481d0a0193c707afd645d7a0ce9df":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"343a5b5291bad441db4cd6532db43cc1c4d481d0a0193c707afd645d7a0ce9df","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/pool"]},
"group#09b51f15984eb73c2cc880086f42fa2773172b55f2968ace600c6e712bafb8b9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"09b51f15984eb73c2cc880086f42fa2773172b55f2968ace600c6e712bafb8b9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/propagation"]},
"group#a8ddea0ead1153c0f8322812933b5c68782ccab4b449c0d9e60d6539bc6d2362":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a8ddea0ead1153c0f8322812933b5c68782ccab4b449c0d9e60d6539bc6d2362","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/raw.mount.options"]},
"group#ff974b485e69891f7ba001eb38c4d896b610298ab070bc78da8c88bb311d7651":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ff974b485e69891f7ba001eb38c4d896b610298ab070bc78da8c88bb311d7651","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/readonly"]},
"group#15b705bd0113f38e7050ecb62d2d1ec2ecc7b6ad100e1410b83f89b07dd7a539":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15b705bd0113f38e7050ecb62d2d1ec2ecc7b6ad100e1410b83f89b07dd7a539","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/recursive"]},
"group#2406e21678048cf0fc55a0c9fe998ebce1f254141733c6e4e045b64330209277":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2406e21678048cf0fc55a0c9fe998ebce1f254141733c6e4e045b64330209277","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/required"]},
"group#59c63aa85aeceba67fd161f40e1c0768f4531b8491b86031c5a7fca69f414eda":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59c63aa85aeceba67fd161f40e1c0768f4531b8491b86031c5a7fca69f414eda","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/shift"]},
"group#a59b3c03f5f726304c28c9c440499d90e710e1c59ef470d68224a99ba1a4754a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a59b3c03f5f726304c28c9c440499d90e710e1c59ef470d68224a99ba1a4754a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/size"]},
"group#1acedea7026b8b76340728bf1fb0b21fe41b0565670b6dca93f376fd111d3228":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1acedea7026b8b76340728bf1fb0b21fe41b0565670b6dca93f376fd111d3228","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/size.state"]},
"group#4538954bf6d54a210666e24152cf8d31cdd9761f53772459105a81b1dfb82471":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4538954bf6d54a210666e24152cf8d31cdd9761f53772459105a81b1dfb82471","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/source"]},
"group#5b9b6d4f03b84f18911d8aeb10612439ecfa47c1e9c0ebec01b6e214c7e00253":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b9b6d4f03b84f18911d8aeb10612439ecfa47c1e9c0ebec01b6e214c7e00253","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/type"]},
"group#e3394476d69a79ffa9b196d7860e0889cfef3a573147d5a0132a050098fb3e68":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e3394476d69a79ffa9b196d7860e0889cfef3a573147d5a0132a050098fb3e68","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/1/object/wwn"]},
"group#be6454d1df54f19ee5a2e6795a5bf135fbdd15cd72bb36450128b9628a7b1c58":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"be6454d1df54f19ee5a2e6795a5bf135fbdd15cd72bb36450128b9628a7b1c58","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10"]},
"group#c79469cfb49cb8a4faf20b504bef53178634edfe2b73af06a949ed308e4318e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c79469cfb49cb8a4faf20b504bef53178634edfe2b73af06a949ed308e4318e9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/firmware"]},
"group#6134c1f7aaec5fff75f1d1e2c9ae94caa376dacf6adf1f42de7c239b2ce6e281":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6134c1f7aaec5fff75f1d1e2c9ae94caa376dacf6adf1f42de7c239b2ce6e281","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/10/object/type"]},
"group#064ec0365c456036dd51b534995b54648715b23aed9d3148815fe425005b780b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"064ec0365c456036dd51b534995b54648715b23aed9d3148815fe425005b780b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/11"]},
"group#5bf7372c5985ab01215d2da67d47cbb37fea84f401d97267ce6656572dd9713c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bf7372c5985ab01215d2da67d47cbb37fea84f401d97267ce6656572dd9713c","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/11/object/type"]},
"group#b45171df69cbc23310d0fd99b8d5cc9abb4706c4e25d42aa8c786ee0ef9c7618":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b45171df69cbc23310d0fd99b8d5cc9abb4706c4e25d42aa8c786ee0ef9c7618","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2"]},
"group#24d628ef03a844cb95c0f887c2590368b28e4cfb0c3d8dcde9cd0e317eb3d2f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24d628ef03a844cb95c0f887c2590368b28e4cfb0c3d8dcde9cd0e317eb3d2f8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/gid"]},
"group#446a2047ab0ac82454ba8dfdd8631def3823fae571091d77f471086e8a2941ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"446a2047ab0ac82454ba8dfdd8631def3823fae571091d77f471086e8a2941ab","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/major"]},
"group#e90426e2a70d85a9937181a6f21163750564e46d67d5310cd68dfee86e614d71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e90426e2a70d85a9937181a6f21163750564e46d67d5310cd68dfee86e614d71","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/minor"]},
"group#830fa9b58991bb4804531c2dc56409aa6c88e4e29892504dd6aa7da525ce83ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"830fa9b58991bb4804531c2dc56409aa6c88e4e29892504dd6aa7da525ce83ed","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/mode"]},
"group#00292f5e0028c9d9579a655c082fa93139a1ba2266134dd5f19336318268d0f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00292f5e0028c9d9579a655c082fa93139a1ba2266134dd5f19336318268d0f4","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/path"]},
"group#0cc48852e662401fda83f66e54c93a49ac1aca3cee7713b13f3fa29213bc882e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0cc48852e662401fda83f66e54c93a49ac1aca3cee7713b13f3fa29213bc882e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/required"]},
"group#149e78a7877b448eb8a9765a3fece175bc9b5bd3a560dc48d52ff39617d68475":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"149e78a7877b448eb8a9765a3fece175bc9b5bd3a560dc48d52ff39617d68475","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/source"]},
"group#f168261b7d63cc8f9e9acd89942784a336dc28bd6c68d3043d7b90b56e8ee67d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f168261b7d63cc8f9e9acd89942784a336dc28bd6c68d3043d7b90b56e8ee67d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/type"]},
"group#44b2e0c059fc38ae9da67d63c91d303fef02a75261f793023a00ab3d7e6fe717":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"44b2e0c059fc38ae9da67d63c91d303fef02a75261f793023a00ab3d7e6fe717","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/2/object/uid"]},
"group#95e8a13187b4044278b49c7328b3a5c2fde715cf85beba60dbd377f09f9f9eff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95e8a13187b4044278b49c7328b3a5c2fde715cf85beba60dbd377f09f9f9eff","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3"]},
"group#179a0da14dd10ab8f52af8145428e3fa59cff1a83bb3cb82c259a5a5c83f99a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"179a0da14dd10ab8f52af8145428e3fa59cff1a83bb3cb82c259a5a5c83f99a9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/gid"]},
"group#2794a71d457853334e2e498e42cdc347fd433dae4a8e1cf807f755bc32178601":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2794a71d457853334e2e498e42cdc347fd433dae4a8e1cf807f755bc32178601","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/major"]},
"group#3572bc5ee9e44d7c045472b43c2989d93e3b00ea148294b2b2c7aaa5b7c1f4db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3572bc5ee9e44d7c045472b43c2989d93e3b00ea148294b2b2c7aaa5b7c1f4db","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/minor"]},
"group#ea0eca501c7bb7933d0b83e162dde150cc525574346d142596d40f2e23c3fe38":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ea0eca501c7bb7933d0b83e162dde150cc525574346d142596d40f2e23c3fe38","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/mode"]},
"group#9c3be24965354498995ef098ecf93095c715a77a39b0c7828bde55e5cf04ac53":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c3be24965354498995ef098ecf93095c715a77a39b0c7828bde55e5cf04ac53","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/path"]},
"group#0bfd28b71b85741e432b4b00c4155cad53bca807c8d33e0d74a774769f49a265":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0bfd28b71b85741e432b4b00c4155cad53bca807c8d33e0d74a774769f49a265","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/required"]},
"group#f07c479288530e26b46a220a2909ed7a382f898ae2f9fe4e6f5c44252d114fe8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f07c479288530e26b46a220a2909ed7a382f898ae2f9fe4e6f5c44252d114fe8","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/source"]},
"group#8099ee1d6b4a9b16a35449babd292cb14a4379ea7434596a012d6309ebf73c56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8099ee1d6b4a9b16a35449babd292cb14a4379ea7434596a012d6309ebf73c56","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/type"]},
"group#9a4a4ba25c20bff71c7fb41d1400d0fdcd1c4ec6a9a05f380e1b11482e20d7b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9a4a4ba25c20bff71c7fb41d1400d0fdcd1c4ec6a9a05f380e1b11482e20d7b6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/3/object/uid"]},
"group#a0c3b3ea7828541a273f3a116ba35d51e2381351338c3a5558b91845383424a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0c3b3ea7828541a273f3a116ba35d51e2381351338c3a5558b91845383424a3","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4"]},
"group#e3577954ccec924ffdb6b81ea69250914b5a42c7806dad956b0bc6823db3a0f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e3577954ccec924ffdb6b81ea69250914b5a42c7806dad956b0bc6823db3a0f7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/busnum"]},
"group#8fb3e949126b2f7cb2392b55a89b6ce61c3aa8ea63b6c9602b5f7d85c92ef0ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8fb3e949126b2f7cb2392b55a89b6ce61c3aa8ea63b6c9602b5f7d85c92ef0ca","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/devnum"]},
"group#91640391b035a75f206110d2e19b0e40c4d1094c1e2567ba497610f2101613c1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"91640391b035a75f206110d2e19b0e40c4d1094c1e2567ba497610f2101613c1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/gid"]},
"group#d66cfb894733d0ef31e525111bb8dbddbe4035532db7ce5e4bd52698bb202b0f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d66cfb894733d0ef31e525111bb8dbddbe4035532db7ce5e4bd52698bb202b0f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/mode"]},
"group#2c1111839aa7a977541f7fd359c31d9146d3fd84ad625da42366fda12f20512e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c1111839aa7a977541f7fd359c31d9146d3fd84ad625da42366fda12f20512e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/productid"]},
"group#b63ebac7735d59213af686daf8ea775e3c891b2e7d13f02157a17ca4aabd9923":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b63ebac7735d59213af686daf8ea775e3c891b2e7d13f02157a17ca4aabd9923","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/required"]},
"group#70a6cbc1b136d583b959b6f7a9f947637275060923793bd7ae3fe4a45b25d454":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"70a6cbc1b136d583b959b6f7a9f947637275060923793bd7ae3fe4a45b25d454","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/serial"]},
"group#2e0930346e65cc346ec8372c1644691550dbc8e89ceaed3703ea55f17ae05788":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e0930346e65cc346ec8372c1644691550dbc8e89ceaed3703ea55f17ae05788","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/type"]},
"group#5493fce121a9def0851c1d63e85ab8f52c8b8eb7b5eb2637e24a35d8255c3957":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5493fce121a9def0851c1d63e85ab8f52c8b8eb7b5eb2637e24a35d8255c3957","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/uid"]},
"group#fe7eebc12c2aa2ded8e96bc038fc4e9dd0957df86730b9fdc4da21bdfad06fe7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fe7eebc12c2aa2ded8e96bc038fc4e9dd0957df86730b9fdc4da21bdfad06fe7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/4/object/vendorid"]},
"group#f282da31ed9a68a41425866f23605a55d2903e3e8ae6597635d3ccac87781ad7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f282da31ed9a68a41425866f23605a55d2903e3e8ae6597635d3ccac87781ad7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5"]},
"group#56ad96c78ae3469dd3c711fd8d4993ae0e0c368ad4a133f34801ba3e1d73b007":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56ad96c78ae3469dd3c711fd8d4993ae0e0c368ad4a133f34801ba3e1d73b007","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/gid"]},
"group#bbc2e10d58160a91bb069d3ef21df3384ce9e62fcd0e231c9a0f038e6b477481":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bbc2e10d58160a91bb069d3ef21df3384ce9e62fcd0e231c9a0f038e6b477481","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/id"]},
"group#6d2c904364912426514cd4999efe57e749728ab96b4b3452e794bc65d4dede57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6d2c904364912426514cd4999efe57e749728ab96b4b3452e794bc65d4dede57","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mdev"]},
"group#d2f1c276aa9d1da3902300ea191860e017d404acd6c1fa5cf09eabef00e2c95c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2f1c276aa9d1da3902300ea191860e017d404acd6c1fa5cf09eabef00e2c95c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.ci"]},
"group#dd9cf871922c3e9ed33484d87a14bab655bb45548a85dd70c72eb342ab7bdff5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd9cf871922c3e9ed33484d87a14bab655bb45548a85dd70c72eb342ab7bdff5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.gi"]},
"group#5447b8a1b161fd2aebf8bfbc2610cf8ba9f5e73babf364681e4f3da2d1ec1623":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5447b8a1b161fd2aebf8bfbc2610cf8ba9f5e73babf364681e4f3da2d1ec1623","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mig.uuid"]},
"group#f17cd52e720c511e2981892ec5b280e11b20ffa996b468c9bfdeb2dd456a6e6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f17cd52e720c511e2981892ec5b280e11b20ffa996b468c9bfdeb2dd456a6e6e","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/mode"]},
"group#ca5b127c39176c38e894491e863875d041517b4db1b46f271fb21669c9141324":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca5b127c39176c38e894491e863875d041517b4db1b46f271fb21669c9141324","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/pci"]},
"group#bf14e6430d36aec02a0ce7612891ce651a35fbc269d6958beb8bc8cf6750b8e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf14e6430d36aec02a0ce7612891ce651a35fbc269d6958beb8bc8cf6750b8e1","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/productid"]},
"group#b45b721e23982afcc88a4a0e4aefc4f0752ab7ad9afdaa2eb859dea7752d8405":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b45b721e23982afcc88a4a0e4aefc4f0752ab7ad9afdaa2eb859dea7752d8405","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/type"]},
"group#9849e77c2681cacc2b80837b9409ca794ab704b5a6964281a62290c157a92508":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9849e77c2681cacc2b80837b9409ca794ab704b5a6964281a62290c157a92508","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/uid"]},
"group#a4ae891744d138e6403a87f3b5ab9ce1d7b5db1732609f9b1d3b5bc7299bedc2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4ae891744d138e6403a87f3b5ab9ce1d7b5db1732609f9b1d3b5bc7299bedc2","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/5/object/vendorid"]},
"group#a043617c195216c18527f3eef44268ac95d99dea909baad451dd50c28ae6d1dd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a043617c195216c18527f3eef44268ac95d99dea909baad451dd50c28ae6d1dd","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6"]},
"group#cd09ea3f0cf05d091181132a62ee7cd921d72e470e0aac6807349dedf57453a0":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_631","chunk_sha256":"2db60a89088f9ea75387bb5adf2bbad1135d5f40f1f6d045f2bd5c554a449591","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"cd09ea3f0cf05d091181132a62ee7cd921d72e470e0aac6807349dedf57453a0","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/hwaddr"]},
"group#7d3ddab118f0764c47d907a2aa13f5ee7d2370219b5ed655700cfd181ee1dcc6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d3ddab118f0764c47d907a2aa13f5ee7d2370219b5ed655700cfd181ee1dcc6","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/mtu"]},
"group#0c80b58498132cc1848f36315783c50eac3511a8d82b13da8dc3a769efd7f702":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c80b58498132cc1848f36315783c50eac3511a8d82b13da8dc3a769efd7f702","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/name"]},
"group#7c1e33cce62d3410f4cd241cae04c020149e33c39b13c4bf1288ba69eb748148":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c1e33cce62d3410f4cd241cae04c020149e33c39b13c4bf1288ba69eb748148","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/parent"]},
"group#985539639a0464e809e433568debf83afdca0f240f0051e27c46c48f982d603a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"985539639a0464e809e433568debf83afdca0f240f0051e27c46c48f982d603a","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/6/object/type"]},
"group#1167dd362be8d7204aa0e0a7ecd16eb30674ff5a8a53b2c22661942b70617502":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1167dd362be8d7204aa0e0a7ecd16eb30674ff5a8a53b2c22661942b70617502","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7"]},
"group#b1b53ea724a11fb4753fad12d5948e28eb18c148620818fba2f7e6c2d966e9c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1b53ea724a11fb4753fad12d5948e28eb18c148620818fba2f7e6c2d966e9c4","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/gid"]},
"group#cd0d5c2bc3541a4517c2d3c26f1282bd37069a02911645495ec157321750b048":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cd0d5c2bc3541a4517c2d3c26f1282bd37069a02911645495ec157321750b048","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/mode"]},
"group#a7b3d827872c765ca2399023693e35af45449091d1a629502811ffd76f74a97d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a7b3d827872c765ca2399023693e35af45449091d1a629502811ffd76f74a97d","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/nat"]},
"group#af8aa91a45b11816f7f6e27d25b6a742bb62bd631d4a6f7c45facdd7adcb94a7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"af8aa91a45b11816f7f6e27d25b6a742bb62bd631d4a6f7c45facdd7adcb94a7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/proxy_protocol"]},
"group#a66a2db3946689eaf36c4a24bda04352b4f6342022458c916d0717085c85eb2b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a66a2db3946689eaf36c4a24bda04352b4f6342022458c916d0717085c85eb2b","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/security.gid"]},
"group#6a0126e3f2b15722c827fef4dc88de2cbb996e6b3371541a3586994efdcbb973":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a0126e3f2b15722c827fef4dc88de2cbb996e6b3371541a3586994efdcbb973","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/security.uid"]},
"group#7e4aac966a35f011e6890c389bc321bfd68e98011734c9cff0d06bf3d0b19fca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e4aac966a35f011e6890c389bc321bfd68e98011734c9cff0d06bf3d0b19fca","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/type"]},
"group#7bb8d96661dc5702a2ed77215e60ff901dd7ddcfddc7d4a1ec1e3173aed26f2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7bb8d96661dc5702a2ed77215e60ff901dd7ddcfddc7d4a1ec1e3173aed26f2f","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/7/object/uid"]},
"group#f19970c5a3df002a3e57e441ba7d86d2e7d85cc7a73a0168a855300e9fac3517":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f19970c5a3df002a3e57e441ba7d86d2e7d85cc7a73a0168a855300e9fac3517","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8"]},
"group#f535f37eba289d8885cf9dcc662741771ff08970d3d47559f6efc6503c5dc41c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f535f37eba289d8885cf9dcc662741771ff08970d3d47559f6efc6503c5dc41c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/gid"]},
"group#a78ee17969083576df6f9ed47b370d56f54f334c1b950c69c6a9e26344653cfe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a78ee17969083576df6f9ed47b370d56f54f334c1b950c69c6a9e26344653cfe","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/mode"]},
"group#90dca319369c0ddc5b9046d088f12a73789054dfac7faf0cda82ff727c12abf9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90dca319369c0ddc5b9046d088f12a73789054dfac7faf0cda82ff727c12abf9","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/pci"]},
"group#3c8dedd07a3ccfecfa71b48c4e4bc5fd31212cb7305b07d7ff45b83ef501c61c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c8dedd07a3ccfecfa71b48c4e4bc5fd31212cb7305b07d7ff45b83ef501c61c","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/productid"]},
"group#3e17e1a874c173ba56a104eb19cf0a71cde1212ce20cf8ca90b677c3398b5776":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e17e1a874c173ba56a104eb19cf0a71cde1212ce20cf8ca90b677c3398b5776","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/required"]},
"group#4930368a57fc565ed1ad1b5d617d3e038f9763465811cebcd164dc1674e8af91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4930368a57fc565ed1ad1b5d617d3e038f9763465811cebcd164dc1674e8af91","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/type"]},
"group#72f33829eab420b79bc71241d1cd9dc3ee95bd4d69e7784417baacaa9abdcd30":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72f33829eab420b79bc71241d1cd9dc3ee95bd4d69e7784417baacaa9abdcd30","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/uid"]},
"group#d8c963702c90b2c4b09b2c4acf5e01d951bd833ef9af90556bda6cdc6877a484":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d8c963702c90b2c4b09b2c4acf5e01d951bd833ef9af90556bda6cdc6877a484","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/8/object/vendorid"]},
"group#4bb3f32204ec8f622ff0552069fe5881cce9e5f1b5253a1098133f6f36fcaa66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4bb3f32204ec8f622ff0552069fe5881cce9e5f1b5253a1098133f6f36fcaa66","unstructured":"unresolved","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9"]},
"group#913074eaba6c77cbdaf1ac71c8519ba48e03a7e2466875eaba57fd607eed0661":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"913074eaba6c77cbdaf1ac71c8519ba48e03a7e2466875eaba57fd607eed0661","unstructured":"no","targets":["state#/fields/instances/field_type/array/object/expanded_devices/field_type/array/object/device/field_type/one_of/9/object/type"]},
"group#a1c3149864ae5150fad96ce128a9f53ddb18370d9576304f8713b2d120a284f5":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a1c3149864ae5150fad96ce128a9f53ddb18370d9576304f8713b2d120a284f5","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/name"]},
"group#65dfc05faadeba4aad127beee69ea62317c0051a9288de481becbadb3dcf06e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65dfc05faadeba4aad127beee69ea62317c0051a9288de481becbadb3dcf06e7","unstructured":"yes","targets":["state#/fields/instances/field_type/array/object/profiles/field_type/array"]},
"group#75bb9c785ec712d4ce23f400d41e85bf228fe52ed9d2814ea9b00082a8d834fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"75bb9c785ec712d4ce23f400d41e85bf228fe52ed9d2814ea9b00082a8d834fd","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args"]},
"group#b9c4b3a45ec97f31d73ed9b750e767d121f2917acac0c1a5581e5eba1f759602":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9c4b3a45ec97f31d73ed9b750e767d121f2917acac0c1a5581e5eba1f759602","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device","method_input:create_instance#/methods/create_instance/args/$defs/Device","method_input:update_device#/methods/update_device/args/$defs/Device"]},
"group#09a8d03e891ef5a27b38b0b9539cab31e01385d286b7218935e770da78707851":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11089","chunk_sha256":"16e33e344daf97305af285e1ba787d8d15c90c95013a4b6d82e55e7e7a4a292f","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"09a8d03e891ef5a27b38b0b9539cab31e01385d286b7218935e770da78707851","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/0","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/0","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/0"]},
"group#edb5432f5c2b931f7562661ccbb762ffe5408346dd941c4b15a9e0d089617b03":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"edb5432f5c2b931f7562661ccbb762ffe5408346dd941c4b15a9e0d089617b03","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/0/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/0/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/0/properties/type"]},
"group#f5c8efd849233b933ed819368b07afdb17b717abf17306f0a241ab22e7415337":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5c8efd849233b933ed819368b07afdb17b717abf17306f0a241ab22e7415337","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/1","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/1","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/1"]},
"group#5918c0194d6b037c15a1e21bc56df616048472d5b535fb6d817ea3c285967d59":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5918c0194d6b037c15a1e21bc56df616048472d5b535fb6d817ea3c285967d59","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/1/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/1/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/1/properties/type"]},
"group#27236f1e10b15b95cac8b71a15b86c2aba59f3633a149a532f2c83c88ea09ef7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27236f1e10b15b95cac8b71a15b86c2aba59f3633a149a532f2c83c88ea09ef7","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/10","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/10","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/10"]},
"group#a8754dbfaa375e1e5ff34f0e26ac8a3abb9e5ed9f39d671b54cd7a3f78ae23aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8754dbfaa375e1e5ff34f0e26ac8a3abb9e5ed9f39d671b54cd7a3f78ae23aa","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/10/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/10/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/10/properties/type"]},
"group#a5139017bc55e73a1da4aae9bf572c2eab276ce7bec3d6d8be162b8e9eaee4b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a5139017bc55e73a1da4aae9bf572c2eab276ce7bec3d6d8be162b8e9eaee4b9","unstructured":"no","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/11","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/11","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/11"]},
"group#31c2bf673a9968ecc9204d587be5a1c1e5e1246b9972513049b53f3d04c37974":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31c2bf673a9968ecc9204d587be5a1c1e5e1246b9972513049b53f3d04c37974","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/11/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/11/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/11/properties/type"]},
"group#8bc6b3f4c003a7b592745a14b78648fa7d516eb4b585e5245a9c3c5e62821a54":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8bc6b3f4c003a7b592745a14b78648fa7d516eb4b585e5245a9c3c5e62821a54","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/2","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/2","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/2"]},
"group#bec01f89b18e856e2b482c33a1a8ad39aa7b4507131dedd74bb6ebdaf8702d2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bec01f89b18e856e2b482c33a1a8ad39aa7b4507131dedd74bb6ebdaf8702d2d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/2/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/2/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/2/properties/type"]},
"group#cf60c3eb6dec1218fc4868cd9ae04fd56d71ee27d23227c8912ff77df1afa71d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf60c3eb6dec1218fc4868cd9ae04fd56d71ee27d23227c8912ff77df1afa71d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/3","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/3","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/3"]},
"group#ad98c092de8060cd29bf72ced38d8a199232d3207097bcd1f374d61e99880a05":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad98c092de8060cd29bf72ced38d8a199232d3207097bcd1f374d61e99880a05","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/3/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/3/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/3/properties/type"]},
"group#4f508ab09801be9805471e69443921150c86c542519d3921343693bf7757df02":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1421","chunk_sha256":"05f847afe51467dc367eb480776da7b094dd284ec79738137e52df25bf08203a","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4f508ab09801be9805471e69443921150c86c542519d3921343693bf7757df02","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/4","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/4","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/4"]},
"group#cabaca28a592b32bfe2b9eff7948cca0526755e12ed0f2a3abc6578b27dcff26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cabaca28a592b32bfe2b9eff7948cca0526755e12ed0f2a3abc6578b27dcff26","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/4/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/4/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/4/properties/type"]},
"group#0710497d8668221fafcb0d8adcede6ec5437dff83e45e5d78970e040d32cdfda":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0710497d8668221fafcb0d8adcede6ec5437dff83e45e5d78970e040d32cdfda","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/5","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/5","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/5"]},
"group#e15fc3248f112bad16c62e8745c705c5005596d907128f9b6ae904e9eb19f168":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e15fc3248f112bad16c62e8745c705c5005596d907128f9b6ae904e9eb19f168","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/5/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/5/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/5/properties/type"]},
"group#82f41dfa3416ea958ea5d04e6ecad47ca839e62e13df020a731d2fd44623965c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82f41dfa3416ea958ea5d04e6ecad47ca839e62e13df020a731d2fd44623965c","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/6","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/6","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/6"]},
"group#136a61744ba019b7ccd86087689e60bc6f7d0a7dd9bb81a5f6d32bd591d063ba":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"136a61744ba019b7ccd86087689e60bc6f7d0a7dd9bb81a5f6d32bd591d063ba","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/6/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/6/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/6/properties/type"]},
"group#716fffa2ff6b74bb1474d7149352c93b48d4c796be428bde2ec3eafb36ddf94a":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1419","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"716fffa2ff6b74bb1474d7149352c93b48d4c796be428bde2ec3eafb36ddf94a","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/7","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/7","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/7"]},
"group#13777f9956b52f0a9e6e4d3e90a58720a306259866e319f903b4f797c440a892":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13777f9956b52f0a9e6e4d3e90a58720a306259866e319f903b4f797c440a892","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/7/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/7/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/7/properties/type"]},
"group#92fef075d9815b29c95e0c6b2455d5c96223364ddf5aa25f52a63539e1be293c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92fef075d9815b29c95e0c6b2455d5c96223364ddf5aa25f52a63539e1be293c","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/8","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/8","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/8"]},
"group#592965d725c29b1bd27196638883e3078302ae17d9bace0e69d4833ed331e57e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"592965d725c29b1bd27196638883e3078302ae17d9bace0e69d4833ed331e57e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/8/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/8/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/8/properties/type"]},
"group#b9d22e0f9c83cc0bba7ea00b90836e7189784dde1f57c79f5b058241f694981f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9d22e0f9c83cc0bba7ea00b90836e7189784dde1f57c79f5b058241f694981f","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/9","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/9","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/9"]},
"group#18057d98eb3f7521b9930822b06ca91bac75374d8810b0b5f39dd7397419fe3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18057d98eb3f7521b9930822b06ca91bac75374d8810b0b5f39dd7397419fe3d","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/Device/oneOf/9/properties/type","method_input:create_instance#/methods/create_instance/args/$defs/Device/oneOf/9/properties/type","method_input:update_device#/methods/update_device/args/$defs/Device/oneOf/9/properties/type"]},
"group#fc1f21a7c69fdb576cfaf7990e8a233c9126ce651c5cdbeb316ec50490308feb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fc1f21a7c69fdb576cfaf7990e8a233c9126ce651c5cdbeb316ec50490308feb","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/DiskDevice","method_input:create_instance#/methods/create_instance/args/$defs/DiskDevice","method_input:update_device#/methods/update_device/args/$defs/DiskDevice"]},
"group#225b74ef735e5ab854babcd9049a7abb7648430e8870df37192529fd4070017f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"225b74ef735e5ab854babcd9049a7abb7648430e8870df37192529fd4070017f","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/GpuDevice","method_input:create_instance#/methods/create_instance/args/$defs/GpuDevice","method_input:update_device#/methods/update_device/args/$defs/GpuDevice"]},
"group#5ca399c68c465f226005e66b28c7938bb78f437de3290f97f41f7a5b0c922b99":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ca399c68c465f226005e66b28c7938bb78f437de3290f97f41f7a5b0c922b99","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/InfinibandDevice","method_input:create_instance#/methods/create_instance/args/$defs/InfinibandDevice","method_input:update_device#/methods/update_device/args/$defs/InfinibandDevice"]},
"group#872c1b90a6c079362ebe179f5751da573a0c127210dcc192def444571ba91778":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"872c1b90a6c079362ebe179f5751da573a0c127210dcc192def444571ba91778","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/NicDevice","method_input:create_instance#/methods/create_instance/args/$defs/NicDevice","method_input:update_device#/methods/update_device/args/$defs/NicDevice"]},
"group#df34d53b64769d3fa8de7e87019339c312be76de194ee769f85ee50fc8b6360e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"df34d53b64769d3fa8de7e87019339c312be76de194ee769f85ee50fc8b6360e","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/PciDevice","method_input:create_instance#/methods/create_instance/args/$defs/PciDevice","method_input:update_device#/methods/update_device/args/$defs/PciDevice"]},
"group#36335740588652cacfa71cc42fff33aa4f09981277709d8f21bb0a23b7ad8552":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"36335740588652cacfa71cc42fff33aa4f09981277709d8f21bb0a23b7ad8552","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/ProxyDevice","method_input:create_instance#/methods/create_instance/args/$defs/ProxyDevice","method_input:update_device#/methods/update_device/args/$defs/ProxyDevice"]},
"group#713488b822a03eb6d158922d0e39a3bc0c0ffeda01e5574a52b3f1994e69870a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"713488b822a03eb6d158922d0e39a3bc0c0ffeda01e5574a52b3f1994e69870a","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/TpmDevice","method_input:create_instance#/methods/create_instance/args/$defs/TpmDevice","method_input:update_device#/methods/update_device/args/$defs/TpmDevice"]},
"group#8d6c36da46141821f3b57aacaf03cae3ced0f949f3fdaf6ce9912c00ecd27f4c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d6c36da46141821f3b57aacaf03cae3ced0f949f3fdaf6ce9912c00ecd27f4c","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixDevice","method_input:create_instance#/methods/create_instance/args/$defs/UnixDevice","method_input:update_device#/methods/update_device/args/$defs/UnixDevice"]},
"group#7b2dfe151ee01e408745392a19eddddf1490d686063a5d79f1c46c0ffd0f6a9a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b2dfe151ee01e408745392a19eddddf1490d686063a5d79f1c46c0ffd0f6a9a","unstructured":"unresolved","targets":["method_input:add_device#/methods/add_device/args/$defs/UnixHotplugDevice","method_input:create_instance#/methods/create_instance/args/$defs/UnixHotplugDevice","method_input:update_device#/methods/update_device/args/$defs/UnixHotplugDevice"]},
"group#69af67e22ab4908464fe2df7abe76af38e633f7d596ecc6809e71a44e51e02a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69af67e22ab4908464fe2df7abe76af38e633f7d596ecc6809e71a44e51e02a5","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/$defs/UsbDevice","method_input:create_instance#/methods/create_instance/args/$defs/UsbDevice","method_input:update_device#/methods/update_device/args/$defs/UsbDevice"]},
"group#5bb7fc9745056ce7e17339d8d490b6632635cf69ae17e58e0c0bb242ca69e159":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bb7fc9745056ce7e17339d8d490b6632635cf69ae17e58e0c0bb242ca69e159","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/device"]},
"group#fbcd227e25011d5b20761a52fc265455385fbe166fb46c2e599fda2c46d10754":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbcd227e25011d5b20761a52fc265455385fbe166fb46c2e599fda2c46d10754","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/device_name"]},
"group#a0c979a69ff736cc869960ced2dc18b8a9ce23ba34719e8827f91b2d5c44b3bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0c979a69ff736cc869960ced2dc18b8a9ce23ba34719e8827f91b2d5c44b3bb","unstructured":"yes","targets":["method_input:add_device#/methods/add_device/args/properties/instance_name"]},
"group#1ba00b952330f63aafb55f3e4d1e2b393f32d5e183f505b3e6a76b0211243810":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ba00b952330f63aafb55f3e4d1e2b393f32d5e183f505b3e6a76b0211243810","unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns"]},
"group#ae66441d84df35752040f871aec852676ffe095fe208a4ac874c13c68fe4dde8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ae66441d84df35752040f871aec852676ffe095fe208a4ac874c13c68fe4dde8","unstructured":"no","targets":["method_result:add_device#/methods/add_device/returns/properties/changed"]},
"group#997796bdf8c67b62117f5587d8aabd0155df51d28c203964d7f2613bbfc69dab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"997796bdf8c67b62117f5587d8aabd0155df51d28c203964d7f2613bbfc69dab","unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/device_name"]},
"group#4362de82e7c32747f18d34112a76ba3934c563330eaf2c0056f39f3822bd35e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4362de82e7c32747f18d34112a76ba3934c563330eaf2c0056f39f3822bd35e7","unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/instance_name"]},
"group#d59febd3702d7de6319bb8a433a3ecbf09242bd457efe8a1905cde2248bb22d8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d59febd3702d7de6319bb8a433a3ecbf09242bd457efe8a1905cde2248bb22d8","unstructured":"yes","targets":["method_result:add_device#/methods/add_device/returns/properties/response"]},
"group#2bed52404a12f0bc08a6687503fb8edcedcf66373a86d6ec6fc98cb3f5b7420a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2bed52404a12f0bc08a6687503fb8edcedcf66373a86d6ec6fc98cb3f5b7420a","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args"]},
"group#c7bc3e2d92099a18f65a837a09b050ee509f2b7788f8151450901b91581e5275":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7bc3e2d92099a18f65a837a09b050ee509f2b7788f8151450901b91581e5275","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/$defs/NamedDevice"]},
"group#c1bfe268e4aba5605b05704e97883b5442f2105f08f7ff4707268628ae53498b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1bfe268e4aba5605b05704e97883b5442f2105f08f7ff4707268628ae53498b","unstructured":"no","targets":["method_input:create_instance#/methods/create_instance/args/additionalProperties"]},
"group#302be40ce1b14bba721465f862db077b69515b18aff92a512140f196ef625d4d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c65e0a452fd7407e03ac48fc_structured-v3_75","chunk_sha256":"02ac7782d3b2849f66198dbb512120af2858b89094289bc7d7fd8b5b6cf457ea","source_sha256":"1741492ee076bc7eee19f5091908673014e049839449e1429de0fb279a2279b3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/catalog.cleaned.json","version_id":"ver_c65e0a452fd7407e03ac48fc"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"302be40ce1b14bba721465f862db077b69515b18aff92a512140f196ef625d4d","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/config/additionalProperties"]},
"group#cf26d3be5b8057321f1eedaff51d6620e6b8542ba9d54a3fa6e1beebc38534c8":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1823","chunk_sha256":"e3c33a0b431d678bf62ebcb020e48e9b3eea85862f3b9c6459e74d3b33251682","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"cf26d3be5b8057321f1eedaff51d6620e6b8542ba9d54a3fa6e1beebc38534c8","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/devices/items"]},
"group#3dd7718969eeab2982977527e7bed20539bb7d90919be5063d52cdde73894d20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dd7718969eeab2982977527e7bed20539bb7d90919be5063d52cdde73894d20","unstructured":"yes","targets":["method_input:create_instance#/methods/create_instance/args/properties/profiles/items"]},
"group#880bb60e637cd6de6fbd83b6a464fae4154739a5f7c42fde6b57b851f0d5852e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"880bb60e637cd6de6fbd83b6a464fae4154739a5f7c42fde6b57b851f0d5852e","unstructured":"unresolved","targets":["method_result:create_instance#/methods/create_instance/returns"]},
"group#888c3251656c22237a93b40fde1c2b5999450854f98e69a9d54c25dc8e0325ba":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2512","chunk_sha256":"c68874696e980ae11fa340966f1ccc5f68cb74df5ace19eb27c6e26bd0665a12","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"888c3251656c22237a93b40fde1c2b5999450854f98e69a9d54c25dc8e0325ba","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/changes"]},
"group#5087b0864a57f822dc28b938bd5a9028ecb8ddbe582252465520037f5d3ad6c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5087b0864a57f822dc28b938bd5a9028ecb8ddbe582252465520037f5d3ad6c4","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/changes/items"]},
"group#d80abe86ff84ae498db506f147d595bf975b109c7c8a347b0a668adef08c2f76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d80abe86ff84ae498db506f147d595bf975b109c7c8a347b0a668adef08c2f76","unstructured":"no","targets":["method_result:create_instance#/methods/create_instance/returns/properties/created"]},
"group#937f578c738d18681c5930d15cb736a98c0aa0749b92f23f89f6030d52930c42":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"937f578c738d18681c5930d15cb736a98c0aa0749b92f23f89f6030d52930c42","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/name"]},
"group#0b62d13b38d9b98a36545af67d7ba3d1083043a2e2048810612b561596a4d799":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"0b62d13b38d9b98a36545af67d7ba3d1083043a2e2048810612b561596a4d799","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/native_uuid"]},
"group#8a161e24190d50b02fcd9b5e30d5326e2bfe932e678dc3220ad457cb8b663d2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8a161e24190d50b02fcd9b5e30d5326e2bfe932e678dc3220ad457cb8b663d2f","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/operation_id"]},
"group#bfb799c7853adee4aa544f1dc7de4b2f6c27c14a5db400b58a9f1af2cc23c213":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bfb799c7853adee4aa544f1dc7de4b2f6c27c14a5db400b58a9f1af2cc23c213","unstructured":"yes","targets":["method_result:create_instance#/methods/create_instance/returns/properties/phase"]},
"group#8d5a7f91608e4fb4f06219ac2d2e56a467fae62253a4db048f7836b3a7a59acf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d5a7f91608e4fb4f06219ac2d2e56a467fae62253a4db048f7836b3a7a59acf","unstructured":"no","targets":["method_result:create_instance#/methods/create_instance/returns/properties/replayed"]},
"group#a3bb64b7aebf1664a6881938107f7551a773323410859352843ee785036ed161":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3bb64b7aebf1664a6881938107f7551a773323410859352843ee785036ed161","unstructured":"yes","targets":["method_input:delete_instance#/methods/delete_instance/args"]},
"group#8f32443a96a1783be120a13e717abf3508aaa5fffb76f5254f07b09c4f1e83ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f32443a96a1783be120a13e717abf3508aaa5fffb76f5254f07b09c4f1e83ac","unstructured":"yes","targets":["method_input:delete_instance#/methods/delete_instance/args/properties/name"]},
"group#c47eb520f4ae308bcf7a9abb397104a24f1585dc9fc853fca8546cb975faa8b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c47eb520f4ae308bcf7a9abb397104a24f1585dc9fc853fca8546cb975faa8b0","unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns"]},
"group#45aa4502b0de1b261fa97378388e8f8d691ac343e7f3c2fd513cf941acadb677":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"45aa4502b0de1b261fa97378388e8f8d691ac343e7f3c2fd513cf941acadb677","unstructured":"no","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/deleted"]},
"group#505082b29520553dad74b3c30e9f1578dfc58b21c3818f881b2d0520336bee74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"505082b29520553dad74b3c30e9f1578dfc58b21c3818f881b2d0520336bee74","unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/name"]},
"group#460396e5dfa98e03a49cfd7e065164ed30e044af15f1cdfe4de2b0fd50dd3851":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"460396e5dfa98e03a49cfd7e065164ed30e044af15f1cdfe4de2b0fd50dd3851","unstructured":"yes","targets":["method_result:delete_instance#/methods/delete_instance/returns/properties/response"]},
"group#9ac07ab24b938cecda534339846d60c3f3ee36499c6a0c58b0db755b17fe1ec0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9ac07ab24b938cecda534339846d60c3f3ee36499c6a0c58b0db755b17fe1ec0","unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args"]},
"group#01426d2afadd3e262096b1d5d105cf07b6d73820f22d5786160d56816a837a44":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"01426d2afadd3e262096b1d5d105cf07b6d73820f22d5786160d56816a837a44","unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/command"]},
"group#2d797459b040f9b0c5aaf5b0e866cffb1bc21d4e4d188d43da620a86a9b6910a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d797459b040f9b0c5aaf5b0e866cffb1bc21d4e4d188d43da620a86a9b6910a","unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/command/items"]},
"group#590c33e20b681bdbd2a0580f3d30961ce6a9da87a8545910951223fae5d6de1e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"590c33e20b681bdbd2a0580f3d30961ce6a9da87a8545910951223fae5d6de1e","unstructured":"yes","targets":["method_input:exec_instance#/methods/exec_instance/args/properties/name"]},
"group#01e38f19684d0446744a91065283dec6e7b3c46b0b48488744b165a040932b56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"01e38f19684d0446744a91065283dec6e7b3c46b0b48488744b165a040932b56","unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns"]},
"group#bb435ac6101e9c608a9bb6069f490be69e50c39f3fe1d298658caf9ed4684a9c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"bb435ac6101e9c608a9bb6069f490be69e50c39f3fe1d298658caf9ed4684a9c","unstructured":"no","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/completed"]},
"group#15891534a3182ec1041ad317e8e1611e6341a2dae099c9364d4a1e53fbf5fe24":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"15891534a3182ec1041ad317e8e1611e6341a2dae099c9364d4a1e53fbf5fe24","unstructured":"no","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/exit_code"]},
"group#91357ac0b23d9ddc3b4e06624b063dfe7d7ca8926cceee832ecf50af37a41261":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91357ac0b23d9ddc3b4e06624b063dfe7d7ca8926cceee832ecf50af37a41261","unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/name"]},
"group#ac2a031c490990a79b652555ee9b1299893c9e5ded8dd7526ad57a7076ad8576":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac2a031c490990a79b652555ee9b1299893c9e5ded8dd7526ad57a7076ad8576","unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/response"]},
"group#01b1fc85e0708ae9011985f1732d310725e1f3cbc514a43affdaf665c06241c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"01b1fc85e0708ae9011985f1732d310725e1f3cbc514a43affdaf665c06241c0","unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/stderr"]},
"group#e2c01555d94dd10a5ac808b35480aae134246379bc6a5a8723ee9e6d8d158059":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2c01555d94dd10a5ac808b35480aae134246379bc6a5a8723ee9e6d8d158059","unstructured":"yes","targets":["method_result:exec_instance#/methods/exec_instance/returns/properties/stdout"]},
"group#1a36ba41419df5faa051cc0aaae7e42f88414764cadf5939bd373d8fa58cb87c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1a36ba41419df5faa051cc0aaae7e42f88414764cadf5939bd373d8fa58cb87c","unstructured":"yes","targets":["method_input:freeze_instance#/methods/freeze_instance/args"]},
"group#963458703f652925a638c818223e4b48cd591cbfbebbe8b6896fdb91d0f98905":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"963458703f652925a638c818223e4b48cd591cbfbebbe8b6896fdb91d0f98905","unstructured":"yes","targets":["method_input:freeze_instance#/methods/freeze_instance/args/properties/name"]},
"group#3771f5569b16b9126257c3a0501c422077205173655883394bbfc0d2f65d7f93":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3771f5569b16b9126257c3a0501c422077205173655883394bbfc0d2f65d7f93","unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns"]},
"group#aa974e31dbf69ddbae42c3ea197f6e11f3c1ba5b2565946b472c63a3e4225965":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"aa974e31dbf69ddbae42c3ea197f6e11f3c1ba5b2565946b472c63a3e4225965","unstructured":"no","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/changed"]},
"group#130e6a41494211fe97e4e97589f5d67512eb44c3ee81e837270d680fcb170104":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"130e6a41494211fe97e4e97589f5d67512eb44c3ee81e837270d680fcb170104","unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/name"]},
"group#59907cce7522b4b89b4240d794f79a51b10b7d7f3dcc9a67c01c5cc78c27f6b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59907cce7522b4b89b4240d794f79a51b10b7d7f3dcc9a67c01c5cc78c27f6b5","unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/response"]},
"group#2ee88b574bf15b6d66ee17be0befcffa3ef3241602ec12e94ed1b79fd93511f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2ee88b574bf15b6d66ee17be0befcffa3ef3241602ec12e94ed1b79fd93511f8","unstructured":"yes","targets":["method_result:freeze_instance#/methods/freeze_instance/returns/properties/state"]},
"group#9d9e3ff77113e5d7c72f0e69a1b4ee70d8bc81ff86c53840b3959dd094e1eceb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9d9e3ff77113e5d7c72f0e69a1b4ee70d8bc81ff86c53840b3959dd094e1eceb","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args"]},
"group#84df37a207bfa76597121d7e65b389c02f6d3ce0710c4d22bd5be3dadf89e7f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"84df37a207bfa76597121d7e65b389c02f6d3ce0710c4d22bd5be3dadf89e7f4","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/config/additionalProperties"]},
"group#93ca0f934f7559591bee079da5a85b898720fe7b62336ccf468e3802d4881953":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93ca0f934f7559591bee079da5a85b898720fe7b62336ccf468e3802d4881953","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices/additionalProperties"]},
"group#eb7a986a4d81d86f9f89d714746a7a995cfa7b7009b19df0f7e1dc7d4d58311e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb7a986a4d81d86f9f89d714746a7a995cfa7b7009b19df0f7e1dc7d4d58311e","unstructured":"yes","targets":["method_input:modify_instance#/methods/modify_instance/args/properties/devices/additionalProperties/additionalProperties"]},
"group#64af473642ee116fca91980c219f789ea842d54bca1e0a3647d668312cca4d57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"64af473642ee116fca91980c219f789ea842d54bca1e0a3647d668312cca4d57","unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns"]},
"group#f280972fea90e6335136b9856716886779263a3e06946ecb1167c8d37aff9b1d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f280972fea90e6335136b9856716886779263a3e06946ecb1167c8d37aff9b1d","unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/changes"]},
"group#82980bbcd89c2c937890692c9eea6d2fb0435284a8c5eba925d3eeb7a039f069":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82980bbcd89c2c937890692c9eea6d2fb0435284a8c5eba925d3eeb7a039f069","unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/changes/items"]},
"group#b2172bbf18f900115581e58955113db3e56ab5486b011bfaf0ac5fed5c17ce63":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b2172bbf18f900115581e58955113db3e56ab5486b011bfaf0ac5fed5c17ce63","unstructured":"yes","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/name"]},
"group#809fccf7e4d69a05e5288f51832c6e47e5247ad802bcff02fb1999ebae608b08":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"809fccf7e4d69a05e5288f51832c6e47e5247ad802bcff02fb1999ebae608b08","unstructured":"no","targets":["method_result:modify_instance#/methods/modify_instance/returns/properties/updated"]},
"group#e6a8a9a37da0aa159a243a1e52bf432bd7901d6e854548d8389edf14937cf200":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6a8a9a37da0aa159a243a1e52bf432bd7901d6e854548d8389edf14937cf200","unstructured":"unresolved","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args"]},
"group#096c56d819ba41c1ded288adb65a28ac1421ffad8e22c9c73d38e85502d8fa20":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"096c56d819ba41c1ded288adb65a28ac1421ffad8e22c9c73d38e85502d8fa20","unstructured":"no","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args/additionalProperties"]},
"group#98115d68d2ebc7ba3b0667c0bfd3827553b6100b4f48c0dd0464a4139a912331":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98115d68d2ebc7ba3b0667c0bfd3827553b6100b4f48c0dd0464a4139a912331","unstructured":"yes","targets":["method_input:reconcile_creation#/methods/reconcile_creation/args/properties/operation_id"]},
"group#26e4de3cafcb6e4c452911313d12f25162cd7da0127a3dcef78d16b28b821c1d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"26e4de3cafcb6e4c452911313d12f25162cd7da0127a3dcef78d16b28b821c1d","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns"]},
"group#d91edc9b98187b294281eddd44aa6483cb90fb9353a30935f2d73175c4e41b49":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d91edc9b98187b294281eddd44aa6483cb90fb9353a30935f2d73175c4e41b49","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/changes"]},
"group#ee23b881d401377e2a0a810819781bd8e2d0945779cbdba4ceae316c8f98768b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee23b881d401377e2a0a810819781bd8e2d0945779cbdba4ceae316c8f98768b","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/changes/items"]},
"group#c24f48ef5aa38fa7dcaeb26ddc66842d95bb3cbd6205ffc6d3abedc5d8b1ea2a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c24f48ef5aa38fa7dcaeb26ddc66842d95bb3cbd6205ffc6d3abedc5d8b1ea2a","unstructured":"no","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/created"]},
"group#bc4324e02227a744c804dfcedb7d91a59c9825409d573250f62de785e3129e81":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc4324e02227a744c804dfcedb7d91a59c9825409d573250f62de785e3129e81","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/name"]},
"group#860ad9e02444bfea50ec98fdb870679a0efe3f1886058ddc1faeaab0d6d49600":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"860ad9e02444bfea50ec98fdb870679a0efe3f1886058ddc1faeaab0d6d49600","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/native_uuid"]},
"group#5e3bd53c8e8b8e5c3b8c289630bf12e36659a018e3d409c8c1eee1e7b68d0a6f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e3bd53c8e8b8e5c3b8c289630bf12e36659a018e3d409c8c1eee1e7b68d0a6f","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/operation_id"]},
"group#21159fbadd17885ce8e6845824196ad3c64e0f92d2af4be0729dd0855b8788b2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21159fbadd17885ce8e6845824196ad3c64e0f92d2af4be0729dd0855b8788b2","unstructured":"yes","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/phase"]},
"group#f4bb448a469e50fef848e6d4581404fdf1ae5c2ce00d81c2523caa962ae20a86":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f4bb448a469e50fef848e6d4581404fdf1ae5c2ce00d81c2523caa962ae20a86","unstructured":"no","targets":["method_result:reconcile_creation#/methods/reconcile_creation/returns/properties/replayed"]},
"group#d855c07c140fbb07e4b22e5e9db6cf420343d2b3b602adad2e5f58c253ca0541":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d855c07c140fbb07e4b22e5e9db6cf420343d2b3b602adad2e5f58c253ca0541","unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args"]},
"group#3358e03338af4d9e3788347ec6321b226068dbe053caf8932e5866b7ed217214":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3358e03338af4d9e3788347ec6321b226068dbe053caf8932e5866b7ed217214","unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args/properties/device_name"]},
"group#7c939e20628a37d414d30df75dbd8256d0902203565073b94b9a6d4addbf7c78":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c939e20628a37d414d30df75dbd8256d0902203565073b94b9a6d4addbf7c78","unstructured":"yes","targets":["method_input:remove_device#/methods/remove_device/args/properties/instance_name"]},
"group#160248f05973ef70b92089a75a4afeab25c88c580f5cce66cd1344b0760bb6b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"160248f05973ef70b92089a75a4afeab25c88c580f5cce66cd1344b0760bb6b7","unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns"]},
"group#e574b4ddf9c827e589f982e22f329e9c176c99a4d8d30f004fdd89f7bc91efd9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e574b4ddf9c827e589f982e22f329e9c176c99a4d8d30f004fdd89f7bc91efd9","unstructured":"no","targets":["method_result:remove_device#/methods/remove_device/returns/properties/changed"]},
"group#f34959d0beded500ad9f2b67af7487693e87b52f0b20746cb62248238f41fb72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f34959d0beded500ad9f2b67af7487693e87b52f0b20746cb62248238f41fb72","unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/device_name"]},
"group#2d1b914d74868ed61e4029d8f07baa44ae5519694edbda977b43db0a3a260f3e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d1b914d74868ed61e4029d8f07baa44ae5519694edbda977b43db0a3a260f3e","unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/instance_name"]},
"group#beba913fa93ed008f05b2934b9b36b01a545e6a78c108df564657bf870fd09f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"beba913fa93ed008f05b2934b9b36b01a545e6a78c108df564657bf870fd09f6","unstructured":"yes","targets":["method_result:remove_device#/methods/remove_device/returns/properties/response"]},
"group#bbd468add3f13618a912dc4543548dfb1f4e39ece65c43430e4deade53cd31ef":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bbd468add3f13618a912dc4543548dfb1f4e39ece65c43430e4deade53cd31ef","unstructured":"yes","targets":["method_input:restart_instance#/methods/restart_instance/args"]},
"group#69a14808329c6b4c0b46d06606b4658295073c14c1644da7e2ab082cb8de993f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"69a14808329c6b4c0b46d06606b4658295073c14c1644da7e2ab082cb8de993f","unstructured":"no","targets":["method_input:restart_instance#/methods/restart_instance/args/properties/force"]},
"group#483156c86475a01c1fe2700fba082cae26a4fe86b463f16c7995f1e9d6354c4f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"483156c86475a01c1fe2700fba082cae26a4fe86b463f16c7995f1e9d6354c4f","unstructured":"yes","targets":["method_input:restart_instance#/methods/restart_instance/args/properties/name"]},
"group#1b4940056178e0160e725f8ef3806a3e2456c9b83a98aa1459daa7214f82b35f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b4940056178e0160e725f8ef3806a3e2456c9b83a98aa1459daa7214f82b35f","unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns"]},
"group#d77d86966af07904c83f1dd3ba4e50304d141e18afe205ac2ce3c7eb25bc7512":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d77d86966af07904c83f1dd3ba4e50304d141e18afe205ac2ce3c7eb25bc7512","unstructured":"no","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/changed"]},
"group#083b7953a8b375b701244cf391968e031f4a729eae73a23f8d4e2ae991e3132f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"083b7953a8b375b701244cf391968e031f4a729eae73a23f8d4e2ae991e3132f","unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/name"]},
"group#ed5bf020f8ce9f66a48bcc61f02761d75f6061f87a50da3f8315a660d18e04ef":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed5bf020f8ce9f66a48bcc61f02761d75f6061f87a50da3f8315a660d18e04ef","unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/response"]},
"group#aa7e10fea23de8d889bd9385680603b5b8fcddb2b4443d180ab25e28fa16838b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"aa7e10fea23de8d889bd9385680603b5b8fcddb2b4443d180ab25e28fa16838b","unstructured":"yes","targets":["method_result:restart_instance#/methods/restart_instance/returns/properties/state"]},
"group#394e5551bc0ba6fe3c26a0e3b1759474ddd267dcac19d728bd639d47c1779209":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"394e5551bc0ba6fe3c26a0e3b1759474ddd267dcac19d728bd639d47c1779209","unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args"]},
"group#6b91c9c54f24f4b65b4d3c440688e0e5186a5f83fa546263488e792cb91a2448":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b91c9c54f24f4b65b4d3c440688e0e5186a5f83fa546263488e792cb91a2448","unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args/properties/name"]},
"group#633e2bfde1b8682613c464ae6eae6141968b0346e1215f6eab94746ef2bb4b8b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"633e2bfde1b8682613c464ae6eae6141968b0346e1215f6eab94746ef2bb4b8b","unstructured":"yes","targets":["method_input:snapshot_instance#/methods/snapshot_instance/args/properties/snapshot_name"]},
"group#24abb6f6e301b2b3ed50021277d618ddff5ff6c0f6fce7073ff1e80f13ffdb59":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"24abb6f6e301b2b3ed50021277d618ddff5ff6c0f6fce7073ff1e80f13ffdb59","unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns"]},
"group#b1a1905ddc01342cafd47f26f8f8610a9e60583a919418a022605bc8541be5c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b1a1905ddc01342cafd47f26f8f8610a9e60583a919418a022605bc8541be5c6","unstructured":"no","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/created"]},
"group#35f70361f970009be56f35c142a472d4abfb6d506672a801477d4a966e9dc9e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35f70361f970009be56f35c142a472d4abfb6d506672a801477d4a966e9dc9e6","unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/name"]},
"group#36c9026914f28481e2e7f3fd003475229dd9b19dddafe48b084620d059d18154":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36c9026914f28481e2e7f3fd003475229dd9b19dddafe48b084620d059d18154","unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/response"]},
"group#ee44eb42d4c0d30cc17c694c5868d0f4c9c1230814d11c5c858e126de0045370":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee44eb42d4c0d30cc17c694c5868d0f4c9c1230814d11c5c858e126de0045370","unstructured":"yes","targets":["method_result:snapshot_instance#/methods/snapshot_instance/returns/properties/snapshot_name"]},
"group#93a32b9ed2b1cb2f144be226cf4cc661f931ae71ae99bbdb0af9c18c12e0df39":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"93a32b9ed2b1cb2f144be226cf4cc661f931ae71ae99bbdb0af9c18c12e0df39","unstructured":"yes","targets":["method_input:start_instance#/methods/start_instance/args"]},
"group#cf2acb317338a83c3d7bbcc6867912b51734a2f29f40bcfe0c9c017cdbe8d34c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf2acb317338a83c3d7bbcc6867912b51734a2f29f40bcfe0c9c017cdbe8d34c","unstructured":"yes","targets":["method_input:start_instance#/methods/start_instance/args/properties/name"]},
"group#a9408f28ae9b62b30169f8bac83a892de6f40360f1fa5e672fdcabf805d921c3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a9408f28ae9b62b30169f8bac83a892de6f40360f1fa5e672fdcabf805d921c3","unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns"]},
"group#3b52e4f9411c884916f139b91fc6c68976c205854a0816eb62c64b3b7487266a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3b52e4f9411c884916f139b91fc6c68976c205854a0816eb62c64b3b7487266a","unstructured":"no","targets":["method_result:start_instance#/methods/start_instance/returns/properties/changed"]},
"group#e9435905e5538335d9239dc8b3c121cbcdb360de9680140d1c3f6842326cd07d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9435905e5538335d9239dc8b3c121cbcdb360de9680140d1c3f6842326cd07d","unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/name"]},
"group#873c5caf5ffbdd99daa1c476e07daede07b3f882737af19d9028885235701dd1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"873c5caf5ffbdd99daa1c476e07daede07b3f882737af19d9028885235701dd1","unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/response"]},
"group#7b07dfe452905a860f2e2127f7c87f868ffc1cfc16f2452bfc6c06b73bcb9942":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7b07dfe452905a860f2e2127f7c87f868ffc1cfc16f2452bfc6c06b73bcb9942","unstructured":"yes","targets":["method_result:start_instance#/methods/start_instance/returns/properties/state"]},
"group#2ace5be14d4fd41176ab28941cb38080681b71681013ecd4cae81b7895be8f2f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ace5be14d4fd41176ab28941cb38080681b71681013ecd4cae81b7895be8f2f","unstructured":"yes","targets":["method_input:stop_instance#/methods/stop_instance/args"]},
"group#ef1128fcb6dc9e9629c11573cdc6e724631758ddafbe560a9155966b79cfe7f5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ef1128fcb6dc9e9629c11573cdc6e724631758ddafbe560a9155966b79cfe7f5","unstructured":"no","targets":["method_input:stop_instance#/methods/stop_instance/args/properties/force"]},
"group#7de79b15c8ae621241ae355f0d79dd8f7d87784df168b6a365391a47118ceff5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7de79b15c8ae621241ae355f0d79dd8f7d87784df168b6a365391a47118ceff5","unstructured":"yes","targets":["method_input:stop_instance#/methods/stop_instance/args/properties/name"]},
"group#704031773f66efcc249a4944dc86ba9ccecd23ece7595a7d53d5e14b58d6b3c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"704031773f66efcc249a4944dc86ba9ccecd23ece7595a7d53d5e14b58d6b3c4","unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns"]},
"group#c505953128de0c55bc21268276a0a14069cd73ab29a00da40ac013a9922b2ef4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c505953128de0c55bc21268276a0a14069cd73ab29a00da40ac013a9922b2ef4","unstructured":"no","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/changed"]},
"group#cd6a0701877240a9f0e944d4c0b39085bf62870a499f86f4d2cdff3672237573":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cd6a0701877240a9f0e944d4c0b39085bf62870a499f86f4d2cdff3672237573","unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/name"]},
"group#656ebc6be1dea2852e44b66fd479db18846dfbff33c979724a43b4c6c95badd1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"656ebc6be1dea2852e44b66fd479db18846dfbff33c979724a43b4c6c95badd1","unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/response"]},
"group#4b05af3ecacec45add938cd4578456d4b4a18fe3930c45327cb2819b3c6f2da8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4b05af3ecacec45add938cd4578456d4b4a18fe3930c45327cb2819b3c6f2da8","unstructured":"yes","targets":["method_result:stop_instance#/methods/stop_instance/returns/properties/state"]},
"group#9bdc6c56e7e9b815b7e397eaf15a0bd9b6a0e0fd4f75987bd877cd8f3f5a9969":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9bdc6c56e7e9b815b7e397eaf15a0bd9b6a0e0fd4f75987bd877cd8f3f5a9969","unstructured":"yes","targets":["method_input:unfreeze_instance#/methods/unfreeze_instance/args"]},
"group#bf5cb17a84e5ad0d8397f915a65418288da18056d171f9a34bc92891b0a1212f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf5cb17a84e5ad0d8397f915a65418288da18056d171f9a34bc92891b0a1212f","unstructured":"yes","targets":["method_input:unfreeze_instance#/methods/unfreeze_instance/args/properties/name"]},
"group#c1fd05e290e889fdc41b7ec45799c56a0ca0b6e5c209da90136e101f8b7f1cfb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1fd05e290e889fdc41b7ec45799c56a0ca0b6e5c209da90136e101f8b7f1cfb","unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns"]},
"group#d08e9d887261c67ea52872c38aad107c1a7ae0c42d6099da59c95a5357e13433":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_da35d48538d90cd7c9e7716b_structured-v3_799","chunk_sha256":"a84fe29cfd528f03c25e755697df9ff59afaddea68e0ef367f4e6c27195acf0b","source_sha256":"0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json","version_id":"ver_da35d48538d90cd7c9e7716b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"d08e9d887261c67ea52872c38aad107c1a7ae0c42d6099da59c95a5357e13433","unstructured":"no","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/changed"]},
"group#d2c6def40036bba1aa8ca1051d399089adc7baebd1821d1c74bd3a22e25e4997":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2c6def40036bba1aa8ca1051d399089adc7baebd1821d1c74bd3a22e25e4997","unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/name"]},
"group#94ba9850f8a17eeab8d7c158ca5a22d98a04b44ef25a1b741e5efaac57ba8d5f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94ba9850f8a17eeab8d7c158ca5a22d98a04b44ef25a1b741e5efaac57ba8d5f","unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/response"]},
"group#a7c624ddbdfef90faca1340007bfad551fddf6ad89d1e735b1110283dabeefc9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a7c624ddbdfef90faca1340007bfad551fddf6ad89d1e735b1110283dabeefc9","unstructured":"yes","targets":["method_result:unfreeze_instance#/methods/unfreeze_instance/returns/properties/state"]},
"group#767d80d2f940d5a9fddb4f5c38b0fc5c09dae4406b7f024d5a5bbfc590540640":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"767d80d2f940d5a9fddb4f5c38b0fc5c09dae4406b7f024d5a5bbfc590540640","unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args"]},
"group#d90702db741de3894d487f32b8ba940031b1d825d5d96e6bd8efa5cbb7fffb28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d90702db741de3894d487f32b8ba940031b1d825d5d96e6bd8efa5cbb7fffb28","unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/device"]},
"group#0a2a4d88ab347180b1442f986bdf96f8d2533d5fe83b7b2a24859bb06f63734d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a2a4d88ab347180b1442f986bdf96f8d2533d5fe83b7b2a24859bb06f63734d","unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/device_name"]},
"group#835f760c3e2ef65e0aa608c78f89389a5cd50a927193c0620b4f57dcc7071280":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"835f760c3e2ef65e0aa608c78f89389a5cd50a927193c0620b4f57dcc7071280","unstructured":"yes","targets":["method_input:update_device#/methods/update_device/args/properties/instance_name"]},
"group#200aed0e1c3ed8dcdccde826636c1fe225bb9c5e427b6b5a8bdf697dd44bd27e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"200aed0e1c3ed8dcdccde826636c1fe225bb9c5e427b6b5a8bdf697dd44bd27e","unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns"]},
"group#2ef42f8b41f279129dfcd2f9191df3a49a64e5479ea9a0579edc15891a4bf44a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2ef42f8b41f279129dfcd2f9191df3a49a64e5479ea9a0579edc15891a4bf44a","unstructured":"no","targets":["method_result:update_device#/methods/update_device/returns/properties/changed"]},
"group#d55ff56a8911da15f199cec3c9fdd4d6a161dbac1f0605222170be1967809bbf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d55ff56a8911da15f199cec3c9fdd4d6a161dbac1f0605222170be1967809bbf","unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/device_name"]},
"group#0009e68c07ad583fe388f3a09df32f70d3654b422677c4e98f01c2d278a6b361":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0009e68c07ad583fe388f3a09df32f70d3654b422677c4e98f01c2d278a6b361","unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/instance_name"]},
"group#b7f4915a8c7745c376e0c3761541953f340f6268153b944d2b4aed9fda9e71b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7f4915a8c7745c376e0c3761541953f340f6268153b944d2b4aed9fda9e71b2","unstructured":"yes","targets":["method_result:update_device#/methods/update_device/returns/properties/response"]}
}"####,
    }
}
// End source-owned Jev field context.
