//! Exact method grant checks for already verified SID1 identities.
//! The caller must check compiled handler compatibility and revalidate before
//! dispatch; this gate does not execute the method or validate arguments.

use crate::identity_receiver::VerifiedSid1;
use op_state_store::{MethodDecl, PluginSchema};
use std::path::{Path, PathBuf};

/// Final admission for one native effect (network owners: OpenFlow, decoy,
/// proxy, Xray). The runtime builds it for the call; the owner runs it after
/// reading and comparing live state and immediately before its single write.
pub type FinalAdmission = std::sync::Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>>
        + Send
        + Sync,
>;

/// The materializer's published grant projection and its readiness marker.
pub(crate) fn grant_projection_paths() -> (PathBuf, PathBuf) {
    let projection: PathBuf = std::env::var_os("OP_GRANTS_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/dev/shm/opdbus/capability-grants.json".into());
    let ready = std::env::var_os("OP_GRANTS_READY")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            // Unit fixtures publish one protected projection and no runit
            // marker; readiness cases set OP_GRANTS_READY or call
            // `read_grant_projection_at` with an explicit marker.
            if cfg!(test) {
                projection.clone()
            } else {
                "/run/opdbus/runit-ready/opdbus-grants".into()
            }
        });
    (projection, ready)
}

fn open_protected(path: &Path, what: &str) -> anyhow::Result<(std::fs::File, std::fs::Metadata)> {
    use std::os::unix::{
        fs::PermissionsExt as _,
        fs::{MetadataExt as _, OpenOptionsExt as _},
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| anyhow::anyhow!("{what} unavailable: {error}"))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file() && metadata.uid() == 0 && metadata.permissions().mode() & 0o022 == 0,
        "{what} is not a protected root-owned file"
    );
    Ok((file, metadata))
}

/// One ready generation of the published grant document: the exact bytes and
/// their digest, read while the materializer's readiness held on both sides.
/// Missing readiness denies; previously published bytes never stand in.
pub(crate) struct GrantSnapshot {
    pub(crate) document: serde_json::Value,
    pub(crate) generation: [u8; 32],
}

pub(crate) fn read_grant_projection_at(
    path: &Path,
    ready: &Path,
) -> anyhow::Result<GrantSnapshot> {
    use std::io::Read as _;
    open_protected(ready, "grant projection readiness")?;
    let (file, metadata) = open_protected(path, "grant projection")?;
    const MAX_BYTES: u64 = 8 * 1024 * 1024;
    anyhow::ensure!(
        metadata.len() <= MAX_BYTES,
        "grant projection exceeds its byte bound"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "grant projection grew beyond its byte bound"
    );
    // The materializer withdraws readiness before it replaces or empties the
    // projection, so a withdrawal during this read discards these bytes.
    open_protected(ready, "grant projection readiness")?;
    crate::grant_document::validate_grant_document(&bytes).map_err(anyhow::Error::msg)?;
    Ok(GrantSnapshot {
        document: serde_json::from_slice(&bytes)?,
        generation: *blake3::hash(&bytes).as_bytes(),
    })
}

/// Identifies one published grant projection without reading it. A replacement
/// has another inode, and any write in place moves its change time.
#[derive(Clone, Copy, PartialEq, Eq)]
struct GrantStamp {
    device: u64,
    inode: u64,
    bytes: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn grant_stamp_at(path: &Path, ready: &Path) -> anyhow::Result<GrantStamp> {
    use std::os::unix::fs::MetadataExt as _;
    let (_, metadata) = open_protected(path, "grant projection")?;
    // Readiness is withdrawn before the projection is replaced or emptied.
    open_protected(ready, "grant projection readiness")?;
    Ok(GrantStamp {
        device: metadata.dev(),
        inode: metadata.ino(),
        bytes: metadata.len(),
        modified: (metadata.mtime(), metadata.mtime_nsec()),
        changed: (metadata.ctime(), metadata.ctime_nsec()),
    })
}

/// One principal's capabilities as resolved for its `tls.login` route. They
/// answer only while the projection they came from is still the published one.
pub(crate) struct LoginGrants {
    principal_id: String,
    stamp: GrantStamp,
    capabilities: std::collections::HashSet<String>,
}

impl LoginGrants {
    pub(crate) fn read(principal_id: &str) -> anyhow::Result<Self> {
        let (path, ready) = grant_projection_paths();
        let stamp = grant_stamp_at(&path, &ready)?;
        let snapshot = read_grant_projection_at(&path, &ready)?;
        anyhow::ensure!(
            grant_stamp_at(&path, &ready)? == stamp,
            "grants changed while they were read"
        );
        Ok(Self {
            principal_id: principal_id.to_owned(),
            stamp,
            capabilities: crate::grant_document::effective_grants_for_principal(
                &snapshot.document,
                principal_id,
            )
            .capabilities,
        })
    }

    pub(crate) fn is_current_for(&self, principal_id: &str) -> bool {
        let (path, ready) = grant_projection_paths();
        self.principal_id == principal_id
            && grant_stamp_at(&path, &ready).is_ok_and(|stamp| stamp == self.stamp)
    }

    pub(crate) fn contains(&self, capability: &str) -> bool {
        self.capabilities.contains(capability)
    }
}

pub(crate) fn read_grant_snapshot() -> anyhow::Result<GrantSnapshot> {
    let (path, ready) = grant_projection_paths();
    read_grant_projection_at(&path, &ready)
}

/// The published grants, parsed once for each published version. Every use
/// looks whether that version still is the published one.
pub(crate) fn current_grant_snapshot() -> anyhow::Result<std::sync::Arc<GrantSnapshot>> {
    static HELD: std::sync::Mutex<Option<(GrantStamp, std::sync::Arc<GrantSnapshot>)>> =
        std::sync::Mutex::new(None);
    let (path, ready) = grant_projection_paths();
    let stamp = grant_stamp_at(&path, &ready)?;
    let mut held = HELD
        .lock()
        .map_err(|_| anyhow::anyhow!("grant snapshot owner poisoned"))?;
    if let Some((held_stamp, snapshot)) = held.as_ref()
        && *held_stamp == stamp
    {
        return Ok(snapshot.clone());
    }
    let snapshot = std::sync::Arc::new(read_grant_projection_at(&path, &ready)?);
    if grant_stamp_at(&path, &ready)? == stamp {
        *held = Some((stamp, snapshot.clone()));
    }
    Ok(snapshot)
}

/// Read the materializer's protected authority document, never a caller path.
/// The held descriptor prevents a pathname swap after the ownership check.
pub(crate) fn read_grant_document() -> anyhow::Result<serde_json::Value> {
    read_grant_snapshot().map(|snapshot| snapshot.document)
}

/// Require the sealed method's exact capability and the principal's exact grant.
/// The grant document must come from the protected grant projection, never a caller.
pub(crate) fn require_method_grant(
    identity: &VerifiedSid1,
    catalog_dir: &Path,
    plugin_id: &str,
    canonical_method: &str,
    requested_capability: Option<&str>,
    grants: &serde_json::Value,
) -> anyhow::Result<(MethodDecl, String)> {
    let pinned = crate::catalog::Catalog::sealed_plugin(catalog_dir, plugin_id)?;
    let schema: PluginSchema = serde_json::from_value(
        pinned
            .schema
            .ok_or_else(|| anyhow::anyhow!("sealed plugin schema is unavailable"))?,
    )?;
    let declaration = schema
        .methods
        .get(canonical_method)
        .ok_or_else(|| anyhow::anyhow!("sealed method is unavailable"))?;
    let required = declaration
        .required_capability
        .as_deref()
        .map(str::trim)
        .filter(|capability| !capability.is_empty())
        .ok_or_else(|| anyhow::anyhow!("sealed method capability is unavailable"))?;
    let claims = identity.claims();
    anyhow::ensure!(
        !claims.principal_id.is_empty() && !claims.session_id.is_empty(),
        "verified identity is incomplete"
    );
    anyhow::ensure!(
        claims.expires_at == 0 || claims.expires_at > chrono::Utc::now().timestamp(),
        "verified identity has expired"
    );
    anyhow::ensure!(
        requested_capability == Some(required),
        "requested capability does not match the sealed method"
    );
    let held = crate::grant_document::capabilities_for_principal(grants, &claims.principal_id);
    anyhow::ensure!(
        op_plugins::state_plugins::media_player::grants_admit(required, |capability| held.contains(capability)),
        "principal lacks the required capability"
    );
    Ok((declaration.clone(), pinned.schema_hash))
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn check_sid1_method_in(
    catalog_dir: &Path,
    state_dir: &str,
    grants_path: &Path,
    wire: &[u8],
    plugin_id: &str,
    canonical_method: &str,
    requested_capability: Option<&str>,
    now: i64,
    record: Option<op_cozo_store::HumanPrincipalRecord>,
) -> anyhow::Result<(VerifiedSid1, MethodDecl, String)> {
    let bound = crate::identity_receiver::verify_in(catalog_dir, state_dir, wire, "grpc", now)?;
    let identity = crate::identity_receiver::verify_registered_for_test(bound, record)?;
    let grants: serde_json::Value = serde_json::from_slice(&std::fs::read(grants_path)?)?;
    let (method, hash) = require_method_grant(
        &identity,
        catalog_dir,
        plugin_id,
        canonical_method,
        requested_capability,
        &grants,
    )?;
    Ok((identity, method, hash))
}

/// How long one identity's repeated refusal of one method stays quiet.
const REFUSAL_QUIET: std::time::Duration = std::time::Duration::from_secs(60);
/// Distinct refusals remembered before the finished quiet periods are dropped.
const REFUSALS_REMEMBERED: usize = 4096;

/// Log a refused call. Refusals before execution reach the caller only as
/// "permission denied" (a mount reports `EACCES`), so without this line a
/// missing grant looks like a fault in the feature that needed it.
pub(crate) fn record_refusal(principal: &str, target: &str, method: &str, capability: &str, reason: &str) {
    use std::{collections::HashMap, sync::{LazyLock, Mutex}, time::Instant};
    type Refusal = (String, String, String);
    static QUIET: LazyLock<Mutex<HashMap<Refusal, Instant>>> = LazyLock::new(Default::default);
    let now = Instant::now();
    {
        let mut quiet = QUIET.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (principal.to_owned(), target.to_owned(), method.to_owned());
        if quiet.get(&key).is_some_and(|last| now.duration_since(*last) < REFUSAL_QUIET) {
            return;
        }
        if quiet.len() >= REFUSALS_REMEMBERED {
            quiet.retain(|_, last| now.duration_since(*last) < REFUSAL_QUIET);
        }
        if quiet.len() < REFUSALS_REMEMBERED {
            quiet.insert(key, now);
        }
    }
    tracing::warn!(principal_id = %principal, plugin = %target, method = %method,
        required_capability = %capability, reason = %reason, "call refused before execution");
}

/// Verify SID1 and check the protected grant projection against the pinned method.
/// The caller must compare the returned method against its compiled handler,
/// validate arguments, and revalidate authorization at the backend effect boundary.
pub async fn check_sid1_method_grant(
    wire: &[u8],
    plugin_id: &str,
    canonical_method: &str,
    requested_capability: Option<&str>,
) -> anyhow::Result<(VerifiedSid1, MethodDecl, String)> {
    let identity = crate::identity_receiver::verify_sid1(wire, "grpc").await?;
    let catalog_dir = std::env::var_os("OP_BLOB_CATALOG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(op_blob::catalog::DEFAULT_SHM_DIR));
    let plugin_id = plugin_id.to_owned();
    let canonical_method = canonical_method.to_owned();
    let requested_capability = requested_capability.map(str::to_owned);
    tokio::task::spawn_blocking(move || {
        let grants = read_grant_document()?;
        let (method, hash) = require_method_grant(
            &identity,
            &catalog_dir,
            &plugin_id,
            &canonical_method,
            requested_capability.as_deref(),
            &grants,
        )
        .inspect_err(|error| {
            record_refusal(
                &identity.claims().principal_id,
                &plugin_id,
                &canonical_method,
                requested_capability.as_deref().unwrap_or_default(),
                &error.to_string(),
            )
        })?;
        Ok((identity, method, hash))
    })
    .await?
}

#[cfg(test)]
mod grant_projection_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn publish(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn missing_or_withdrawn_readiness_denies_previously_published_bytes() {
        let root = tempfile::tempdir().unwrap();
        let projection = root.path().join("grants.json");
        let ready = root.path().join("ready");
        publish(&projection, br#"{"person":{"capabilities":["cap.a@v1"]}}"#);
        // No readiness marker: valid, protected bytes still authorize nothing.
        assert!(read_grant_projection_at(&projection, &ready).is_err());
        publish(&ready, b"ready\n");
        let first = read_grant_projection_at(&projection, &ready).unwrap();
        assert_eq!(first.document["person"]["capabilities"][0], "cap.a@v1");
        // The materializer withdraws readiness on any failed publication.
        std::fs::remove_file(&ready).unwrap();
        assert!(read_grant_projection_at(&projection, &ready).is_err());
        // A new generation is a different decision input.
        publish(&ready, b"ready\n");
        publish(&projection, br#"{"person":{"capabilities":["cap.b@v1"]}}"#);
        let second = read_grant_projection_at(&projection, &ready).unwrap();
        assert_ne!(first.generation, second.generation);
    }

    #[test]
    fn an_unprotected_marker_or_invalid_projection_denies() {
        let root = tempfile::tempdir().unwrap();
        let projection = root.path().join("grants.json");
        let ready = root.path().join("ready");
        publish(&projection, br#"{"person":{"capabilities":["cap.a@v1"]}}"#);
        publish(&ready, b"ready\n");
        std::fs::set_permissions(&ready, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_grant_projection_at(&projection, &ready).is_err());
        std::fs::set_permissions(&ready, std::fs::Permissions::from_mode(0o644)).unwrap();
        publish(
            &projection,
            br#"{"$ROOT":{"capabilities":[],"resource_grants":[]},"person":{"capabilities":[]}}"#,
        );
        assert!(read_grant_projection_at(&projection, &ready).is_err());
    }
}
