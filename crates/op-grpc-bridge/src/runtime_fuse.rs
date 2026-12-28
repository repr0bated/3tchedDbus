//! Bridge-hosted FUSE mounts: the `_3tched-fs` library instantiated inside
//! the bridge. The login descriptor calls PluginV1 on the plugins bus.
//!
//! The container is the identity. A mount's caller is derived from the
//! committed identity sled whose native Incus container is running under the
//! recorded UUID, exactly as the plugins bus `BindCurrentContainer` derives
//! it. No credential is read from a file, accepted from a caller, or copied
//! into a guest; the authored SID1 is resolved bridge-side from the sled
//! registry and pinned in the executor. Every call revalidates the native
//! container binding through `CallerAuthority`, and every call is executed —
//! and therefore tracked by the shared execution tracker — through
//! `Runtime::call`. Grants are enforced there, never in this module.
//!
//! Each identity gets two separate mounts, as everywhere else: `3tchedFS`
//! (`Surface::Our`) and `threetched` (`Surface::Binary`), never merged.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result, ensure};
use op_plugins::state_plugins::identity_sled::ContainerIdentitySled;
use op_plugins::state_plugins::incus::{IncusInstance, IncusPlugin, IncusRootRepairBackend};
use serde_json::Value;

use _3tched_fs::dispatch::CallError;
use _3tched_fs::fuse_fs::{BoundDuplexStream, BoundLocalCall, DuplexOpen, LocalExecutor, TypedFuse};
use _3tched_fs::model::{DuplexStreamDecl, MethodDecl};
use _3tched_fs::namespace::{ProjectionTarget, Surface};
use _3tched_fs::source::SourceCatalog;
use _3tched_fs::store::ObjectStore;

use crate::identity_receiver::VerifiedSid1;
use crate::runtime::{
    CallerAuthority, CheckpointTarget, Runtime, RuntimeError, RuntimeResult, VerifiedCaller,
};

// lib.rs loads this file through `#[path]`, so an unannotated child module
// would resolve to src/desktop.rs, not src/runtime_fuse/desktop.rs.
#[path = "runtime_fuse/desktop.rs"]
mod desktop;
#[path = "runtime_fuse/self_start.rs"]
mod self_start;
#[cfg(test)]
#[path = "runtime_fuse/browser_tests.rs"]
mod browser_tests;
pub(crate) use desktop::DesktopBinding;

const MAX_PREPARED_CALLS: usize = 1024;
const MAX_PREPARED_DUPLEX: usize = 128;
pub(crate) const BROWSER_CARRIER_PLUGIN: &str = "browser_carrier";
pub(crate) const BROWSER_CARRIER_STREAM: &str = "browser_tls";
const REGISTERED: u8 = 0;
const BOUND: u8 = 1;
const EXECUTING: u8 = 2;
const ABORTED: u8 = 3;

struct CallState(AtomicU8);
impl CallState {
    fn abort_before_dispatch(&self) -> bool {
        let mut phase = self.0.load(Ordering::Acquire);
        loop {
            if phase == EXECUTING {
                return false;
            }
            if phase == ABORTED {
                return true;
            }
            match self
                .0
                .compare_exchange(phase, ABORTED, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(current) => phase = current,
            }
        }
    }
}

#[derive(Clone)]
struct MountRecord {
    key: uuid::Uuid,
    instance: uuid::Uuid,
    path: PathBuf,
    surface: Surface,
    binding: ContainerBinding,
    detached: tokio::sync::watch::Sender<bool>,
    /// Set for a pair mounted before its container started.
    startup: std::sync::Weak<self_start::Startup>,
}
struct PreparedCall {
    mount: uuid::Uuid,
    caller: VerifiedCaller,
    target: CheckpointTarget,
    state: Arc<CallState>,
    completed: PreparedCompletion,
}
enum PreparedCompletion {
    Private(tokio::sync::oneshot::Sender<Result<RuntimeResult, RuntimeError>>),
    Desktop(_3tched_fs::fuse_fs::DesktopExchange, tokio::runtime::Handle),
}
impl PreparedCompletion {
    fn send(self, result: Result<RuntimeResult, RuntimeError>) -> bool {
        match self {
            Self::Private(sender) => sender.send(result).is_ok(),
            Self::Desktop(exchange, _) => {
                use op_plugins::state_plugins::browser_desktop::{
                    DesktopAccess, OpenDesktopOutput, OpenDisposition,
                };
                use serde::Deserialize as _;
                if let Ok(result) = result
                    && let Ok(output) = OpenDesktopOutput::deserialize(&result.receipt.result)
                    && exchange.complete(
                        &result.receipt,
                        output.disposition == OpenDisposition::StartAccepted,
                        output.access == DesktopAccess::ControlPermitted,
                    )
                {
                    return true;
                }
                exchange.close();
                false
            }
        }
    }
}
struct PreparedDuplex {
    id: uuid::Uuid,
    caller: VerifiedCaller,
    binding: ContainerBinding,
    fingerprint: crate::browser_route_generation::ExactBindingFingerprint,
    lease: crate::browser_route_generation::Lease,
    schema_hash: String,
    socket: std::net::TcpStream,
    // A control read announces this socket without consuming any TLS bytes.
    announced: bool,
    watcher: PendingLeaseWatcher,
}

impl PreparedDuplex {
    fn live(&self) -> bool {
        self.lease.is_active() && match self.socket.peek(&mut [0u8; 1]) {
            Ok(n) => n != 0,
            Err(error) => matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ),
        }
    }
}
struct PendingLeaseWatcher(tokio::task::AbortHandle);
impl PendingLeaseWatcher {
    fn cancel(&self) {
        self.0.abort();
    }
}
impl Drop for PendingLeaseWatcher {
    fn drop(&mut self) {
        self.cancel();
    }
}
/// The first open subscribes to this container's pushes. A later open can
/// only claim a socket that was announced on that same control descriptor.
/// Both FUSE transports serialize these transitions with admission and revoke.
#[derive(Default)]
struct BrowserQueue {
    pending: VecDeque<PreparedDuplex>,
    carriers: HashMap<String, Arc<CarrierControl>>,
}

enum BrowserOpen {
    Notices(CarrierEndpoint),
    Connection(PreparedDuplex),
}

impl BrowserQueue {
    fn detach(&mut self, mount: uuid::Uuid) {
        self.carriers.retain(|_, control| {
            if control.mount == Some(mount) {
                control.close();
                return false;
            }
            true
        });
    }

    fn claim(&mut self, binding: &ContainerBinding) -> Result<PreparedDuplex, CallError> {
        // Preserve admission order. Peek only for EOF, never to classify the
        // browser. A pending ClientHello must reach the container intact.
        while let Some(index) = self.pending.iter().position(|socket| {
            socket.announced && &socket.binding == binding
        }) {
            let Some(prepared) = self.pending.remove(index) else { break };
            if prepared.live() {
                return Ok(prepared);
            }
        }
        Err(CallError::Refused("no announced browser connection is ready".into()))
    }
}

pub(crate) struct FuseCalls {
    pub(crate) tls_login: crate::runtime_plugin_bus::MountedLogin,
    mounts: Mutex<Vec<MountRecord>>,
    pending: Mutex<HashMap<uuid::Uuid, PreparedCall>>,
    browsers: Mutex<BrowserQueue>,
    routes: crate::browser_route_generation::Registry,
}
impl FuseCalls {
    pub(crate) fn new() -> Self {
        Self {
            tls_login: Default::default(),
            mounts: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            browsers: Mutex::new(BrowserQueue::default()),
            routes: crate::browser_route_generation::Registry::new(),
        }
    }

    fn open_browser(
        self: &Arc<Self>,
        binding: &ContainerBinding,
        mount: Option<uuid::Uuid>,
        open: DuplexOpen,
    ) -> Result<BrowserOpen, CallError> {
        let mut queue = self.browsers.lock().map_err(|_| {
            CallError::Executor("browser queue poisoned".into())
        })?;
        if let Some(key) = mount
            && self.binding_for_mount(key).as_ref() != Some(binding)
        {
            return Err(CallError::Refused("mounted browser carrier disappeared".into()));
        }
        let current = queue.carriers.get(&binding.session_id);
        let id = match open {
            DuplexOpen::Claim(id) => {
                let Some(control) = current else {
                    return Err(CallError::Refused("browser subscription closed".into()));
                };
                if control.id != id || control.mount != mount || &control.binding != binding
                    || !control.live()
                {
                    return Err(CallError::Refused("browser carrier binding changed".into()));
                }
                let control = control.clone();
                let claim = queue.claim(binding).map(BrowserOpen::Connection);
                drop(queue);
                control.wake();
                return claim;
            }
            DuplexOpen::Subscribe(_) if current.is_some() => {
                return Err(CallError::Refused("browser carrier already subscribed".into()));
            }
            DuplexOpen::Subscribe(id) => id,
        };
        // A consumer may attach after admission, or disappear after reading
        // a notice. Re-announce only sockets still pending for this binding.
        for prepared in &mut queue.pending {
            if &prepared.binding == binding {
                prepared.announced = false;
            }
        }
        let carrier = Arc::new(CarrierControl::new(id, binding.clone(), mount));
        queue.carriers.insert(binding.session_id.clone(), carrier.clone());
        Ok(BrowserOpen::Notices(CarrierEndpoint { calls: self.clone(), carrier }))
    }

    fn register(&self, record: MountRecord) -> Result<()> {
        let mut mounts = self
            .mounts
            .lock()
            .map_err(|_| anyhow::anyhow!("mounted owner poisoned"))?;
        ensure!(
            mounts.len() < 128
                && !mounts.iter().any(|old| old.path == record.path
                    || old.key == record.key
                    || (old.binding == record.binding && old.surface == record.surface)),
            "duplicate mounted native binding"
        );
        mounts.try_reserve(1)?;
        mounts.push(record);
        Ok(())
    }
    fn unregister(&self, key: uuid::Uuid) {
        if let Ok(mut mounts) = self.mounts.lock() {
            mounts.retain(|mount| {
                if mount.key == key {
                    mount.detached.send_replace(true);
                    false
                } else {
                    true
                }
            });
        }
        if let Ok(mut queue) = self.browsers.lock() {
            queue.detach(key);
        }
    }
    fn select(&self, binding: &ContainerBinding) -> Result<MountRecord> {
        let mounts = self
            .mounts
            .lock()
            .map_err(|_| anyhow::anyhow!("mounted owner poisoned"))?;
        let mut pair = mounts.iter().filter(|mount| &mount.binding == binding);
        let first = pair
            .next()
            .context("verified container has no registered mounted pair")?;
        let second = pair
            .next()
            .context("verified container mounted pair is incomplete")?;
        ensure!(
            pair.next().is_none()
                && first.surface != second.surface
                && first.instance != second.instance
                && first.path != second.path,
            "ambiguous native mounted pair"
        );
        [first, second]
            .into_iter()
            .find(|mount| mount.surface == Surface::Our)
            .cloned()
            .context("verified container has no Our operation namespace")
    }

    fn contains_mount(&self, key: uuid::Uuid) -> bool {
        self.mounts
            .lock()
            .is_ok_and(|mounts| mounts.iter().any(|mount| mount.key == key))
    }

    fn binding_for_mount(&self, key: uuid::Uuid) -> Option<ContainerBinding> {
        self.mounts.lock().ok().and_then(|mounts| {
            mounts
                .iter()
                .find(|mount| mount.key == key)
                .map(|mount| mount.binding.clone())
        })
    }

    /// The primary mount of every identity except the configured chatbot,
    /// which mounts its own view and has its own rebinding below.
    fn container_mounts(&self) -> Vec<MountRecord> {
        let chatbot = crate::identity_binding::control_plane_chatbot_session_id();
        self.mounts
            .lock()
            .map(|mounts| {
                mounts
                    .iter()
                    .filter(|mount| {
                        mount.surface == Surface::Our
                            && chatbot.as_deref() != Some(mount.binding.session_id.as_str())
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn mounts_for_session(&self, session_id: &str) -> Vec<MountRecord> {
        self.mounts
            .lock()
            .map(|mounts| {
                mounts
                    .iter()
                    .filter(|mount| mount.binding.session_id == session_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn unregister_session(&self, session_id: &str) -> Vec<MountRecord> {
        let Ok(mut mounts) = self.mounts.lock() else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        mounts.retain(|mount| {
            if mount.binding.session_id == session_id {
                mount.detached.send_replace(true);
                removed.push(mount.clone());
                false
            } else {
                true
            }
        });
        drop(mounts);
        if let Ok(mut queue) = self.browsers.lock() {
            for mount in &removed {
                queue.detach(mount.key);
            }
        }
        removed
    }
}

struct Registration {
    calls: Arc<FuseCalls>,
    token: uuid::Uuid,
}
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.calls.pending.lock() {
            pending.remove(&self.token);
        }
    }
}
pub(crate) struct FuseInvocationFailure {
    pub error: RuntimeError,
    pub before_dispatch: bool,
}
fn invocation_failure(operation: uuid::Uuid, state: &CallState) -> FuseInvocationFailure {
    let before_dispatch = state.abort_before_dispatch();
    let error = if before_dispatch {
        RuntimeError::denied("mounted operation did not enter its private callback")
    } else {
        RuntimeError::unknown(anyhow::anyhow!(
            "mounted descriptor outcome unresolved; preserve original operation, never retry"
        ))
    };
    FuseInvocationFailure {
        error: error.at_operation(operation),
        before_dispatch,
    }
}

/// One identity's pair of bridge-hosted mounts, from bridge configuration.
/// `container` names the native Incus instance; identity is derived from it,
/// never supplied by a caller.
#[derive(Debug, Clone)]
pub(crate) struct FuseMountSpec {
    pub container: String,
    pub mount_3tched: PathBuf,
    pub mount_threetched: PathBuf,
    /// `None`: the container's own root, read from its live uid map, so the
    /// view can be bound into that container (`container_bound`) and its root
    /// owns the writable nodes there. An explicit uid is kept as given.
    pub call_owner_uid: Option<u32>,
    pub store_root: PathBuf,
}

/// Parse `OP_FUSE_LOCAL_MOUNTS`: `;`-separated entries of
/// `container:3tched_mountpoint:threetched_mountpoint:call_owner_uid[:store_root]`.
/// `off`/`none`/`disabled` (case-insensitive) disables bridge-hosted mounts
/// entirely, including auto-enumerated ones. Unset/empty means no explicit
/// specs; auto-enumeration from committed sleds still applies.
pub(crate) fn specs_from_env() -> Result<Vec<FuseMountSpec>> {
    let Some(raw) = std::env::var_os("OP_FUSE_LOCAL_MOUNTS") else {
        return Ok(Vec::new());
    };
    let raw = raw.to_string_lossy();
    if matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "off" | "none" | "disabled"
    ) {
        return Ok(Vec::new());
    }
    let mut specs = Vec::new();
    for entry in raw.split(';').filter(|entry| !entry.trim().is_empty()) {
        let fields: Vec<&str> = entry.trim().split(':').collect();
        ensure!(
            fields.len() == 4 || fields.len() == 5,
            "OP_FUSE_LOCAL_MOUNTS entry must be container:3tched_mount:threetched_mount:uid[:store_root]"
        );
        specs.push(FuseMountSpec {
            container: fields[0].to_owned(),
            mount_3tched: PathBuf::from(fields[1]),
            mount_threetched: PathBuf::from(fields[2]),
            call_owner_uid: Some(fields[3].parse().context("OP_FUSE_LOCAL_MOUNTS uid")?),
            store_root: fields
                .get(4)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/dev/shm/3tchedfs-bridge")),
        });
    }
    Ok(specs)
}

fn local_mounts_disabled() -> bool {
    std::env::var("OP_FUSE_LOCAL_MOUNTS").is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "off" | "none" | "disabled"
        )
    })
}

/// Auto-enumerate one spec per committed identity: active+anchored sled with a
/// native instance. Running state is not assumed here; `resolve_container` /
/// `container_binding` re-verify the native container is Running before any
/// mount is served. Mountpoints are by convention under
/// `/run/mounts/by-container/<native-name>/`, never the standalone-owned
/// `/run/mounts/3tchedFS` or `/run/mounts/threetchedFS`.
fn auto_specs(catalog_dir: &Path, state_dir: &str, served: &[String]) -> Result<Vec<FuseMountSpec>> {
    let sessions = crate::identity_receiver::committed_sessions_in(catalog_dir, state_dir)?;
    let mut names: Vec<String> = Vec::new();
    for sled in sessions
        .iter()
        .filter(|sled| (sled.active && sled.is_anchored()) || self_start::eligible(sled))
    {
        if let Some(instance) = &sled.instance {
            if !names.contains(&instance.name) {
                names.push(instance.name.clone());
            }
        }
    }
    names.sort();
    let mut specs = Vec::new();
    // The bridge runs with umask 077, so create_dir_all would make /run/mounts
    // 0700 when it wins the boot race; the standalone 3tched-fs/threetched-fs
    // helper requires root:root 0755 there and refuses to mount otherwise.
    if let Err(error) = ensure_shared_mounts_root(Path::new("/run/mounts")) {
        tracing::warn!(%error, "FUSE auto-mount: cannot prepare /run/mounts");
    }
    for name in names {
        let root = PathBuf::from("/run/mounts/by-container").join(&name);
        let mount_3tched = root.join("3tchedFS");
        let mount_threetched = root.join("threetched");
        // A previous bridge process's FUSE session dies with it. Its mountpoint
        // then answers ENOTCONN, which create_dir_all reports as "File exists"
        // on every pass, so the container never mounts again.
        // Opening a served root sends a request back to our own dispatcher,
        // which may itself be waiting for this runtime to authorize a read.
        if !served.contains(&name) {
            detach_dead_mount(&mount_3tched);
            detach_dead_mount(&mount_threetched);
            if let Err(error) = std::fs::create_dir_all(&mount_3tched)
                .and_then(|_| std::fs::create_dir_all(&mount_threetched))
            {
                tracing::warn!(%error, container = %name, "FUSE auto-mount: cannot create mountpoints; skipping identity");
                continue;
            }
        }
        specs.push(FuseMountSpec {
            container: name,
            mount_3tched,
            mount_threetched,
            call_owner_uid: None,
            store_root: PathBuf::from("/dev/shm/3tchedfs-bridge"),
        });
    }
    Ok(specs)
}

/// Host uid of the container's root, from its init's live uid map.
pub(crate) fn native_root_uid(init_pid: u32) -> Result<u32> {
    let map = std::fs::read_to_string(format!("/proc/{init_pid}/uid_map"))?;
    let mut roots = map.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        (fields.next() == Some("0")).then(|| fields.next()?.parse::<u32>().ok()).flatten()
    });
    let root = roots.next().context("identity container has no root mapping")?;
    ensure!(roots.next().is_none(), "identity container root mapping is ambiguous");
    Ok(root)
}

/// Lazily detach `path` when it is a FUSE endpoint whose daemon is gone
/// (ENOTCONN). A live mount, a plain directory, or a missing path is left alone.
fn detach_dead_mount(path: &Path) {
    let Err(error) = std::fs::read_dir(path) else {
        return;
    };
    if error.raw_os_error() != Some(libc::ENOTCONN) {
        return;
    }
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return;
    };
    // SAFETY: c_path is a valid NUL-terminated path for the duration of the call.
    if unsafe { libc::umount2(c_path.as_ptr(), libc::MNT_DETACH) } == 0 {
        tracing::warn!(path = %path.display(), "FUSE auto-mount: detached a dead mountpoint");
    } else {
        tracing::warn!(path = %path.display(), error = %std::io::Error::last_os_error(),
            "FUSE auto-mount: cannot detach a dead mountpoint");
    }
}

/// Create the shared mount root as 0755 (never via the process umask) and
/// repair a 0700 root left by an earlier bridge start. Symlinks are refused.
fn ensure_shared_mounts_root(root: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o755).create(root) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = std::fs::symlink_metadata(root)?;
    if !metadata.is_dir() {
        return Err(std::io::Error::other("mount root is not a directory"));
    }
    if metadata.permissions().mode() & 0o7777 != 0o755 {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Keep namespace handles open, like the caller ProcessIdentity binding, so
/// namespace inode recycling cannot turn a stale process into authority.
#[derive(Debug, Clone)]
struct NamespaceIdentity {
    device: u64,
    inode: u64,
    _handle: Arc<std::fs::File>,
}
impl PartialEq for NamespaceIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.device == other.device && self.inode == other.inode
    }
}
impl Eq for NamespaceIdentity {}
impl NamespaceIdentity {
    fn read(pid: u32, kind: &str) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        ensure!(pid > 0, "native process unavailable");
        let handle = std::fs::File::open(format!("/proc/{pid}/ns/{kind}"))?;
        let metadata = handle.metadata()?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            _handle: Arc::new(handle),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContainerBinding {
    session_id: String,
    session_genesis: String,
    native_name: String,
    native_uuid: String,
    init_pid: u32,
    init_start_ticks: u64,
    init_user_namespace: NamespaceIdentity,
    init_pid_namespace: NamespaceIdentity,
    host_user_namespace: NamespaceIdentity,
    host_pid_namespace: NamespaceIdentity,
}

impl ContainerBinding {
    /// The pinned init is still this exact process in these namespaces, so
    /// the container has not stopped or restarted. A dead init has no
    /// namespaces, and a recycled PID has other start ticks.
    fn init_is_live(&self) -> Result<()> {
        ensure!(
            read_start_ticks(self.init_pid)? == self.init_start_ticks
                && NamespaceIdentity::read(self.init_pid, "user")? == self.init_user_namespace
                && NamespaceIdentity::read(self.init_pid, "pid")? == self.init_pid_namespace
                && read_start_ticks(self.init_pid)? == self.init_start_ticks,
            "identity container restarted"
        );
        Ok(())
    }

    /// The committed sled still binds this container under this anchor.
    fn matches_sled(&self, sled: &ContainerIdentitySled) -> Result<()> {
        ensure!(
            sled.session_id == self.session_id
                && sled_still_binds(
                    sled,
                    &self.session_genesis,
                    &self.native_name,
                    &self.native_uuid,
                )?,
            "identity container binding changed"
        );
        Ok(())
    }

    fn desktop_init(&self) -> Result<op_cozo_store::DesktopInit> {
        ensure!(self.init_pid > 1 && self.init_start_ticks != 0, "no mounted desktop init");
        Ok(op_cozo_store::DesktopInit {
            boot_id: crate::desktop_authority::boot_id()?, pid: self.init_pid, start_ticks: self.init_start_ticks,
        })
    }
}

fn binding_fingerprint(
    binding: &ContainerBinding,
) -> crate::browser_route_generation::ExactBindingFingerprint {
    let mut digest = blake3::Hasher::new_derive_key("opdbus exact browser container binding v1");
    for value in [
        binding.session_id.as_str(),
        binding.session_genesis.as_str(),
        binding.native_name.as_str(),
        binding.native_uuid.as_str(),
    ] {
        digest.update(&(value.len() as u64).to_be_bytes());
        digest.update(value.as_bytes());
    }
    for value in [
        u64::from(binding.init_pid),
        binding.init_start_ticks,
        binding.init_user_namespace.device,
        binding.init_user_namespace.inode,
        binding.init_pid_namespace.device,
        binding.init_pid_namespace.inode,
        binding.host_user_namespace.device,
        binding.host_user_namespace.inode,
        binding.host_pid_namespace.device,
        binding.host_pid_namespace.inode,
    ] {
        digest.update(&value.to_be_bytes());
    }
    crate::browser_route_generation::ExactBindingFingerprint::from_bytes(*digest.finalize().as_bytes())
}

pub(crate) fn read_start_ticks(pid: u32) -> Result<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // Names may contain spaces and ')'; the suffix begins at field 3.
    stat.rsplit_once(')')
        .and_then(|(_, suffix)| suffix.split_whitespace().nth(19))
        .and_then(|field| field.parse().ok())
        .context("invalid container init process identity")
}

/// Whether an active, unexpired committed sled still binds this container under
/// this anchor. Both caller paths, FUSE and bus, ask it on every check.
pub(crate) fn sled_still_binds(
    sled: &ContainerIdentitySled,
    genesis: &str,
    native_name: &str,
    native_uuid: &str,
) -> Result<bool> {
    let instance = sled.instance.as_ref().context("identity container unavailable")?;
    Ok(sled.active
        && sled.is_anchored()
        && sled
            .expires_at
            .is_none_or(|expiry| expiry == 0 || expiry > chrono::Utc::now().timestamp())
        && sled.genesis.as_deref() == Some(genesis)
        && instance.name == native_name
        && instance_uuid(instance)? == native_uuid
        && crate::identity_binding::identity_instance_matches(sled, instance))
}

fn instance_uuid(instance: &IncusInstance) -> Result<String> {
    let value = instance
        .config
        .as_ref()
        .and_then(|config| config.get("volatile.uuid"))
        .context("native instance UUID unavailable")?;
    ensure!(
        uuid::Uuid::parse_str(value).is_ok_and(|parsed| parsed.to_string() == *value),
        "native instance UUID is invalid"
    );
    Ok(value.clone())
}

/// Both a bus peer and a host-projected mount must pin the same live
/// container. The committed relation determines its native owner; a failed
/// lookup must never fall back to another daemon with a matching name.
pub(crate) async fn pin_container_init<'a, T>(
    identity_store: &Arc<op_cozo_store::CozoGraphShuttle>,
    sled: &'a ContainerIdentitySled,
    pin: impl FnOnce(u32) -> Result<T>,
) -> Result<(&'a str, String, T)> {
    ensure!(sled.active && sled.is_anchored(), "identity is not active");
    ensure!(
        sled.expires_at
            .is_none_or(|expiry| expiry == 0 || expiry > chrono::Utc::now().timestamp()),
        "identity has expired"
    );
    let stored = sled
        .instance
        .as_ref()
        .context("identity container unavailable")?;
    ensure!(
        crate::identity_binding::identity_instance_matches(sled, stored),
        "identity container does not match"
    );
    let native_uuid = instance_uuid(stored)?;
    if sled.org_relation.as_ref().is_some_and(|relation| {
        relation.kind == op_plugins::state_plugins::identity_sled::OrgRelationKind::Subsidiary
    }) {
        let init = crate::runtime_identity_owner::lxd_subsidiary::pin_init(
            identity_store,
            sled,
            pin,
        )
        .await?;
        return Ok((&stored.name, native_uuid, init));
    }
    let native = IncusRootRepairBackend::local();
    let (metadata, _) = native.instance(&stored.name).await?;
    let current = IncusPlugin::instance_from_native_metadata(metadata)?;
    ensure!(
        current.name == stored.name
            && current.instance_type == "container"
            && current.status == "Running"
            && current.project.as_deref() == Some("default")
            && current.location.as_deref() == Some("none")
            && instance_uuid(&current)? == native_uuid
            && crate::identity_binding::identity_instance_matches(sled, &current),
        "native identity container does not match"
    );
    let init_pid = native.instance_init_pid(&stored.name).await?;
    let init = pin(init_pid)?;
    ensure!(
        native.instance_init_pid(&stored.name).await? == init_pid,
        "identity container restarted"
    );
    Ok((&stored.name, native_uuid, init))
}

async fn container_binding(
    identity_store: &Arc<op_cozo_store::CozoGraphShuttle>,
    sled: &ContainerIdentitySled,
) -> Result<ContainerBinding> {
    let (native_name, native_uuid, (init_pid, init_start_ticks, init_user_namespace, init_pid_namespace)) =
        pin_container_init(identity_store, sled, |pid| {
            Ok((
                pid,
                read_start_ticks(pid)?,
                NamespaceIdentity::read(pid, "user")?,
                NamespaceIdentity::read(pid, "pid")?,
            ))
        })
        .await?;
    let host_user_namespace = NamespaceIdentity::read(std::process::id(), "user")?;
    let host_pid_namespace = NamespaceIdentity::read(std::process::id(), "pid")?;
    ensure!(
        init_pid_namespace != host_pid_namespace,
        "host process has no container binding"
    );
    ensure!(
        read_start_ticks(init_pid)? == init_start_ticks
            && NamespaceIdentity::read(init_pid, "user")? == init_user_namespace
            && NamespaceIdentity::read(init_pid, "pid")? == init_pid_namespace,
        "identity container restarted"
    );
    Ok(ContainerBinding {
        session_id: sled.session_id.clone(),
        session_genesis: sled
            .genesis
            .clone()
            .context("identity anchor unavailable")?,
        native_name: native_name.to_owned(),
        native_uuid,
        init_pid,
        init_start_ticks,
        init_user_namespace,
        init_pid_namespace,
        host_user_namespace,
        host_pid_namespace,
    })
}

fn configured_chatbot_sled(sled: &ContainerIdentitySled) -> bool {
    sled.principal_kind.as_deref() == Some("service")
        && crate::identity_binding::control_plane_chatbot_session_id().as_deref()
            == Some(sled.session_id.as_str())
        && crate::identity_binding::configured_chatbot_key().as_deref()
            == Some(sled.wireguard_pubkey.as_str())
}

fn stopped_lifecycle_method(plugin: &str, method: &str) -> bool {
    plugin == "identity_sled" && matches!(method, "rename_container" | "touch_session")
}

/// Bind the configured chatbot from its committed sled while the native
/// container is Stopped. Isolated human guests have a separate self-start authority.
async fn stopped_chatbot_binding(
    sled: &ContainerIdentitySled,
) -> Result<(ContainerBinding, IncusInstance)> {
    ensure!(
        sled.active && sled.is_anchored() && configured_chatbot_sled(sled),
        "stopped lifecycle binding is reserved for the configured chatbot"
    );
    lifecycle_binding(sled, false).await
}

async fn lifecycle_binding(
    sled: &ContainerIdentitySled, starting: bool,
) -> Result<(ContainerBinding, IncusInstance)> {
    ensure!(
        sled.expires_at
            .is_none_or(|expiry| expiry == 0 || expiry > chrono::Utc::now().timestamp()),
        "identity has expired"
    );
    let stored = sled
        .instance
        .as_ref()
        .context("identity container unavailable")?;
    ensure!(
        crate::identity_binding::identity_instance_matches(sled, stored),
        "identity container does not match"
    );
    let native = IncusRootRepairBackend::local();
    let (metadata, _) = native.instance(&stored.name).await?;
    let current = IncusPlugin::instance_from_native_metadata(metadata)?;
    ensure!(
        current.name == stored.name
            && current.instance_type == "container"
            && (current.status == "Stopped" || (starting && current.status == "Running"))
            && current.project.as_deref() == Some("default")
            && current.location.as_deref() == Some("none")
            && instance_uuid(&current)? == instance_uuid(stored)?
            && crate::identity_binding::identity_instance_matches(sled, &current),
        "native lifecycle container does not match"
    );
    let host_user_namespace = NamespaceIdentity::read(std::process::id(), "user")?;
    let host_pid_namespace = NamespaceIdentity::read(std::process::id(), "pid")?;
    Ok((
        ContainerBinding {
            session_id: sled.session_id.clone(),
            session_genesis: sled
                .genesis
                .clone()
                .context("identity anchor unavailable")?,
            native_name: stored.name.clone(),
            native_uuid: instance_uuid(stored)?,
            init_pid: 0,
            init_start_ticks: 0,
            init_user_namespace: NamespaceIdentity::read(std::process::id(), "user")?,
            init_pid_namespace: NamespaceIdentity::read(std::process::id(), "pid")?,
            host_user_namespace,
            host_pid_namespace,
        },
        current,
    ))
}

fn native_root_uid_from_idmap(instance: &IncusInstance) -> Result<u32> {
    let raw = instance
        .config
        .as_ref()
        .and_then(|config| config.get("volatile.idmap.current"))
        .context("stopped chatbot idmap absent")?;
    let entries: Vec<Value> = serde_json::from_str(raw).context("stopped chatbot idmap invalid")?;
    let mut roots = entries.iter().filter_map(|entry| {
        (entry["Isuid"] == true && entry["Nsid"] == 0)
            .then(|| entry["Hostid"].as_u64())
            .flatten()
            .and_then(|uid| u32::try_from(uid).ok())
    });
    let root = roots
        .next()
        .context("stopped chatbot has no root mapping")?;
    ensure!(
        roots.next().is_none(),
        "stopped chatbot root mapping is ambiguous"
    );
    Ok(root)
}

async fn chatbot_is_stopped(session_id: &str, catalog_dir: &Path, state_dir: &str) -> Result<bool> {
    let sled = committed_sled(catalog_dir, state_dir, session_id).await?;
    if !configured_chatbot_sled(&sled) {
        return Ok(false);
    }
    let stored = sled
        .instance
        .as_ref()
        .context("identity container unavailable")?;
    let native = IncusRootRepairBackend::local();
    let (metadata, _) = native.instance(&stored.name).await?;
    let current = IncusPlugin::instance_from_native_metadata(metadata)?;
    ensure!(
        current.name == stored.name
            && current.instance_type == "container"
            && instance_uuid(&current)? == instance_uuid(stored)?
            && crate::identity_binding::identity_instance_matches(&sled, &current),
        "configured chatbot container does not match"
    );
    match current.status.as_str() {
        "Running" => Ok(false),
        "Stopped" => {
            stopped_chatbot_binding(&sled).await?;
            Ok(true)
        }
        status => anyhow::bail!("configured chatbot native status is {status}"),
    }
}

pub(crate) async fn admit_stopped_chatbot_call(
    catalog_dir: &Path,
    caller: &VerifiedCaller,
    plugin: &str,
    method: &str,
) -> Result<()> {
    // A caller that logged in from a running container is not a stopped one.
    if caller.authority.approval_subject().is_some_and(|(pid, _)| pid != 0) {
        return Ok(());
    }
    let state_dir = op_core::projection_shm::shm_state_dir();
    let chatbot_session = crate::identity_binding::control_plane_chatbot_session_id();
    let caller_is_chatbot = chatbot_session.as_deref() == Some(caller.session_id.as_str());
    if caller_is_chatbot {
        ensure!(
            !chatbot_is_stopped(&caller.session_id, catalog_dir, &state_dir).await?
                || stopped_lifecycle_method(plugin, method),
            "stopped chatbot may only call identity_sled.rename_container or identity_sled.touch_session"
        );
    }
    Ok(())
}

async fn committed_sled(
    catalog_dir: &Path,
    state_dir: &str,
    session_id: &str,
) -> Result<ContainerIdentitySled> {
    let catalog_dir = catalog_dir.to_path_buf();
    let state_dir = state_dir.to_owned();
    let session_id = session_id.to_owned();
    tokio::task::spawn_blocking(move || {
        crate::identity_receiver::committed_sessions_in(&catalog_dir, &state_dir)?
            .into_iter()
            .find(|sled| sled.session_id == session_id)
            .context("identity container disappeared")
    })
    .await?
}

async fn authored_identity(
    catalog_dir: &Path,
    state_dir: &str,
    session_id: &str,
) -> Result<VerifiedSid1> {
    let catalog_dir = catalog_dir.to_path_buf();
    let state_dir = state_dir.to_owned();
    let session_id = session_id.to_owned();
    let bound = tokio::task::spawn_blocking(move || {
        crate::identity_receiver::bound_session_for_id_in(
            &catalog_dir,
            &state_dir,
            &session_id,
            chrono::Utc::now().timestamp(),
        )
    })
    .await??;
    crate::identity_receiver::verify_bound_registry(bound).await
}

/// The login of a container the bridge serves itself. The binding and the
/// authored identity are proven once; later calls only notice a changed login
/// record or a container that is no longer running. This is the
/// `BusCallerAuthority` contract without a bus peer.
struct ContainerAuthority {
    identity_store: Arc<op_cozo_store::CozoGraphShuttle>,
    catalog_dir: PathBuf,
    state_dir: String,
    binding: ContainerBinding,
    identity: VerifiedSid1,
    login: crate::identity_receiver::Login,
}

impl ContainerAuthority {
    fn login_stands(&self) -> bool {
        self.binding.init_pid != 0
            && self.login.stands(&self.state_dir, self.identity.claims().expires_at)
            && self.binding.init_is_live().is_ok()
    }
}

#[async_trait::async_trait]
impl CallerAuthority for ContainerAuthority {
    fn approval_subject(&self) -> Option<(u32, u64)> {
        Some((self.binding.init_pid, self.binding.init_start_ticks))
    }

    async fn revalidate(&self) -> Result<()> {
        // While the init process Incus named at login lives, a changed login
        // record is looked up without asking Incus. Anything else gets the
        // full check below, which alone may refuse.
        if self.binding.init_pid != 0 && self.revalidate_stream().await.is_ok() {
            return Ok(());
        }
        let sled =
            committed_sled(&self.catalog_dir, &self.state_dir, &self.binding.session_id).await?;
        match container_binding(&self.identity_store, &sled).await {
            Ok(current) if current == self.binding => {}
            Ok(current)
                if configured_chatbot_sled(&sled)
                    && self.binding.init_pid == 0
                    && current.session_id == self.binding.session_id
                    && current.session_genesis == self.binding.session_genesis
                    && current.native_name == self.binding.native_name
                    && current.native_uuid == self.binding.native_uuid => {}
            Ok(_) => anyhow::bail!("identity container binding changed"),
            Err(_) if configured_chatbot_sled(&sled) => {
                let (stopped, _) = stopped_chatbot_binding(&sled).await?;
                ensure!(
                    stopped.session_id == self.binding.session_id
                        && stopped.session_genesis == self.binding.session_genesis
                        && stopped.native_name == self.binding.native_name
                        && stopped.native_uuid == self.binding.native_uuid,
                    "identity container binding changed"
                );
            }
            Err(error) => return Err(error),
        }
        let identity =
            authored_identity(&self.catalog_dir, &self.state_dir, &self.binding.session_id).await?;
        ensure!(
            identity.claims() == self.identity.claims(),
            "bound identity term changed"
        );
        Ok(())
    }

    /// `binding` was read from Incus when this caller was admitted. While its
    /// init process lives, Incus cannot give another container that process,
    /// so asking again for every record only delays the shared mount thread.
    async fn revalidate_stream(&self) -> Result<()> {
        if self.binding.init_pid == 0 {
            return self.revalidate().await;
        }
        if self.login_stands() {
            return Ok(());
        }
        let stamp = crate::identity_receiver::Login::stamp(&self.state_dir)?;
        let sled =
            committed_sled(&self.catalog_dir, &self.state_dir, &self.binding.session_id).await?;
        self.binding.matches_sled(&sled)?;
        let identity =
            authored_identity(&self.catalog_dir, &self.state_dir, &self.binding.session_id).await?;
        ensure!(
            identity.claims() == self.identity.claims(),
            "bound identity term changed"
        );
        self.binding.init_is_live()?;
        self.login.proven(stamp);
        Ok(())
    }
}

/// The grants this identity's `tls.login` resolved, or a fresh reading when
/// the published grants are no longer the ones that login read.
pub(crate) async fn login_grants(
    runtime: &Runtime,
    caller: &VerifiedCaller,
) -> Result<Arc<crate::admission::LoginGrants>> {
    let routes = &runtime.fuse_calls().routes;
    if let Some(held) = routes.grants(&caller.session_id)?
        && held.is_current_for(&caller.principal_id)
    {
        return Ok(held);
    }
    let principal = caller.principal_id.clone();
    let fresh = Arc::new(
        tokio::task::spawn_blocking(move || crate::admission::LoginGrants::read(&principal))
            .await??,
    );
    routes.pin_grants(&caller.session_id, fresh.clone())?;
    Ok(fresh)
}

/// Resolve a native container name to its pinned verified caller. The name
/// comes from bridge configuration only; exactly one active anchored sled may
/// own that container.
async fn resolve_container(
    runtime: &Runtime,
    state_dir: &str,
    container: &str,
) -> Result<(VerifiedCaller, ContainerBinding)> {
    let sessions = {
        let catalog_dir = runtime.catalog_dir().to_path_buf();
        let state_dir = state_dir.to_owned();
        tokio::task::spawn_blocking(move || {
            crate::identity_receiver::committed_sessions_in(&catalog_dir, &state_dir)
        })
        .await??
    };
    let sled = select_container_sled(&sessions, container)?;
    resolve_sled(runtime, state_dir, sled).await
}

/// The one active, anchored committed sled that owns a configured native
/// container name or UUID. Inactive and unanchored records never own a
/// container, and two owners deny rather than pick one.
fn select_container_sled<'a>(
    sessions: &'a [ContainerIdentitySled],
    container: &str,
) -> Result<&'a ContainerIdentitySled> {
    let mut candidate = None;
    for sled in sessions
        .iter()
        .filter(|sled| sled.active && sled.is_anchored())
    {
        let owns = sled.instance.as_ref().is_some_and(|instance| {
            instance.name == container
                || instance_uuid(instance).is_ok_and(|uuid| uuid == container)
        });
        if owns {
            ensure!(candidate.is_none(), "container has no unique identity");
            candidate = Some(sled);
        }
    }
    candidate.with_context(|| format!("no committed identity owns container {container}"))
}

async fn resolve_sled(
    runtime: &Runtime,
    state_dir: &str,
    sled: &ContainerIdentitySled,
) -> Result<(VerifiedCaller, ContainerBinding)> {
    let binding = container_binding(runtime.identity_store(), sled).await?;
    let identity = authored_identity(runtime.catalog_dir(), state_dir, &binding.session_id).await?;
    ensure!(
        binding.session_genesis == identity.claims().session_genesis,
        "identity anchor changed during binding"
    );
    let authority = Arc::new(ContainerAuthority {
        identity_store: runtime.identity_store().clone(),
        catalog_dir: runtime.catalog_dir().to_path_buf(),
        state_dir: state_dir.to_owned(),
        binding: binding.clone(),
        identity: identity.clone(),
        login: Default::default(),
    });
    authority.revalidate().await?;
    Ok((VerifiedCaller::new(&identity, authority), binding))
}

async fn resolve_stopped_chatbot(
    runtime: &Runtime,
    state_dir: &str,
    container: &str,
) -> Result<(VerifiedCaller, ContainerBinding)> {
    let session = crate::identity_binding::control_plane_chatbot_session_id()
        .context("Malkovich service session is not configured")?;
    let sled = committed_sled(runtime.catalog_dir(), state_dir, &session).await?;
    let instance = sled
        .instance
        .as_ref()
        .context("Malkovich has no bound container")?;
    ensure!(
        configured_chatbot_sled(&sled)
            && crate::identity_binding::configured_chatbot_instance_matches(&sled, instance)
            && (instance.name == container
                || instance_uuid(instance).is_ok_and(|uuid| uuid == container)),
        "stopped lifecycle mount is not the configured chatbot"
    );
    let (binding, _) = stopped_chatbot_binding(&sled).await?;
    let identity = authored_identity(runtime.catalog_dir(), state_dir, &binding.session_id).await?;
    ensure!(
        binding.session_genesis == identity.claims().session_genesis,
        "identity anchor changed during binding"
    );
    let authority = Arc::new(ContainerAuthority {
        identity_store: runtime.identity_store().clone(),
        catalog_dir: runtime.catalog_dir().to_path_buf(),
        state_dir: state_dir.to_owned(),
        binding: binding.clone(),
        identity: identity.clone(),
        login: Default::default(),
    });
    authority.revalidate().await?;
    Ok((VerifiedCaller::new(&identity, authority), binding))
}

async fn resolve_mount_identity(
    runtime: &Runtime,
    state_dir: &str,
    container: &str,
) -> Result<(VerifiedCaller, ContainerBinding)> {
    match resolve_container(runtime, state_dir, container).await {
        Ok(resolved) => Ok(resolved),
        Err(error) => resolve_stopped_chatbot(runtime, state_dir, container)
            .await
            .with_context(|| format!("{error:#}")),
    }
}

/// Resolve the service from its committed identity, not from either its
/// current display label or an installation's original native name.
async fn resolve_chatbot(runtime: &Runtime) -> Result<(VerifiedCaller, ContainerBinding)> {
    let session = crate::identity_binding::control_plane_chatbot_session_id()
        .context("Malkovich service session is not configured")?;
    let state_dir = op_core::projection_shm::shm_state_dir();
    let sled = committed_sled(runtime.catalog_dir(), &state_dir, &session).await?;
    let instance = sled.instance.as_ref().context("Malkovich has no bound container")?;
    ensure!(
        crate::identity_binding::configured_chatbot_instance_matches(&sled, instance),
        "Malkovich binding differs from the configured service identity"
    );
    resolve_sled(runtime, &state_dir, &sled).await
}

pub(crate) async fn resolve_chatbot_caller(runtime: &Runtime) -> Result<VerifiedCaller> {
    resolve_chatbot(runtime).await.map(|(caller, _)| caller)
}

/// The verified caller a container's committed binding resolves to, the same
/// one its mount uses. For bridge-pushed system calls made as that container.
pub(crate) async fn resolve_container_caller(
    runtime: &Runtime,
    state_dir: &str,
    container: &str,
) -> Result<VerifiedCaller> {
    resolve_container(runtime, state_dir, container)
        .await
        .map(|(caller, _)| caller)
}

/// The verified caller for one committed session, the same binding its mount uses.
async fn resolve_session(
    runtime: &Runtime,
    state_dir: &str,
    session_id: &str,
) -> Result<(VerifiedCaller, ContainerBinding, i64)> {
    let sled = committed_sled(runtime.catalog_dir(), state_dir, session_id).await?;
    let (caller, binding) = resolve_sled(runtime, state_dir, &sled).await?;
    let expires_at = sled
        .expires_at
        .filter(|expiry| *expiry > 0)
        .unwrap_or(i64::MAX);
    Ok((caller, binding, expires_at))
}

/// The verified caller for one committed session, the same binding its mount uses.
pub(crate) async fn resolve_session_caller(
    runtime: &Runtime,
    state_dir: &str,
    session_id: &str,
) -> Result<VerifiedCaller> {
    resolve_session(runtime, state_dir, session_id)
        .await
        .map(|(caller, _, _)| caller)
}

/// One login-owned route generation.  The trusted login owner retains this
/// value for the generation's lifetime and supplies already-accepted browser
/// sockets to it; browser bytes never carry or select an identity.
pub(crate) struct AdmittedBrowserRoute {
    calls: Arc<FuseCalls>,
    lease: crate::browser_route_generation::Lease,
    caller: VerifiedCaller,
    binding: ContainerBinding,
    fingerprint: crate::browser_route_generation::ExactBindingFingerprint,
    schema_hash: String,
}

struct RouteUpgradeAuthority {
    inner: Arc<dyn CallerAuthority>,
    calls: Arc<FuseCalls>,
    lease: crate::browser_route_generation::Lease,
    fingerprint: crate::browser_route_generation::ExactBindingFingerprint,
}

#[async_trait::async_trait]
impl CallerAuthority for RouteUpgradeAuthority {
    async fn revalidate(&self) -> anyhow::Result<()> {
        self.inner.revalidate().await?;
        self.calls.routes.validate(
            &self.lease,
            &self.fingerprint,
            chrono::Utc::now().timestamp(),
        )?;
        Ok(())
    }
}

impl AdmittedBrowserRoute {
    pub(crate) fn session_id(&self) -> &str {
        self.lease.session_id()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.lease.generation()
    }

    pub(crate) fn is_active(&self) -> bool {
        self.lease.is_active()
    }

    pub(crate) async fn ended(&self) {
        lease_ended(self.lease.clone()).await;
    }

    /// Bootstrap an explicitly configured Golden root upgrade through this
    /// route's actual container-bound 3tchedFS mount. The route generation is
    /// part of caller authority through the final live-binding admission; once
    /// the durable journal starts an effect, startup recovery owns continuation.
    pub(crate) fn spawn_own_root_upgrade(
        &self,
        runtime: Arc<Runtime>,
        release_receipt_sha256: String,
    ) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let mut caller = self.caller.clone();
        caller.authority = Arc::new(RouteUpgradeAuthority {
            inner: caller.authority.clone(),
            calls: self.calls.clone(),
            lease: self.lease.clone(),
            fingerprint: self.fingerprint,
        });
        tokio::spawn(async move {
            let operation_id = uuid::Uuid::new_v4();
            runtime
                .invoke_container_bound(
                    &caller,
                    "identity_sled",
                    "upgrade_own_native_root",
                    serde_json::json!({
                        "release_receipt_sha256": release_receipt_sha256,
                    }),
                    operation_id,
                )
                .await
                .map_err(anyhow::Error::new)?;
            tracing::info!(
                %operation_id,
                "login-owned native root upgrade completed"
            );
            Ok(())
        })
    }

    /// Admit an untouched connection that the login owner has already tied to
    /// this exact generation.  This method is deliberately not an ingress
    /// classifier: it accepts no session, hostname, peer IP, or chat id.
    pub(crate) async fn admit_stream(
        &self,
        runtime: &Arc<Runtime>,
        stream: tokio::net::TcpStream,
    ) -> Result<()> {
        ensure!(
            Arc::ptr_eq(&self.calls, runtime.fuse_calls()),
            "browser route belongs to another runtime"
        );
        // The capability check revalidates the caller pinned at login.
        // No incoming socket supplies an identity or selects a new route.
        let (pinned, declaration) = runtime
            .pinned_duplex_stream(BROWSER_CARRIER_PLUGIN, BROWSER_CARRIER_STREAM)
            .map_err(|error| anyhow::anyhow!(error))?;
        ensure!(
            pinned.schema_hash == self.schema_hash,
            "sealed browser carrier changed"
        );
        runtime
            .authorize_duplex_stream(&self.caller, BROWSER_CARRIER_PLUGIN, BROWSER_CARRIER_STREAM)
            .await
            .map_err(|error| anyhow::anyhow!(error))?;

        stream.set_nodelay(true)?;
        let socket = stream.into_std()?;
        socket.set_nonblocking(true)?;
        let buffer_bytes = usize::try_from(declaration.buffer_bytes)
            .context("browser carrier buffer exceeds usize")?;
        let socket_ref = socket2::SockRef::from(&socket);
        socket_ref.set_recv_buffer_size(buffer_bytes)?;
        socket_ref.set_send_buffer_size(buffer_bytes)?;
        let mut queue = self.calls.browsers.lock()
            .map_err(|_| anyhow::anyhow!("mounted browser carrier queue poisoned"))?;
        self.calls.routes.validate(
            &self.lease,
            &self.fingerprint,
            chrono::Utc::now().timestamp(),
        )?;
        if queue.pending.len() >= MAX_PREPARED_DUPLEX {
            queue.pending.retain(PreparedDuplex::live);
        }
        ensure!(
            queue.pending.len() < MAX_PREPARED_DUPLEX,
            "mounted browser carrier queue is full"
        );
        queue.pending.try_reserve(1)?;
        let prepared_id = uuid::Uuid::new_v4();
        let calls = Arc::downgrade(&self.calls);
        let lease = self.lease.clone();
        let watcher = PendingLeaseWatcher(
            tokio::spawn(async move {
                lease_ended(lease).await;
                if let Some(calls) = calls.upgrade()
                    && let Ok(mut queue) = calls.browsers.lock()
                {
                    queue.pending.retain(|prepared| prepared.id != prepared_id);
                }
            })
            .abort_handle(),
        );
        queue.pending.push_back(PreparedDuplex {
            id: prepared_id,
            caller: self.caller.clone(),
            binding: self.binding.clone(),
            fingerprint: self.fingerprint,
            lease: self.lease.clone(),
            schema_hash: self.schema_hash.clone(),
            socket,
            announced: false,
            watcher,
        });
        let carrier = queue.carriers.get(self.session_id())
            .filter(|control| control.binding == self.binding)
            .cloned();
        drop(queue);
        if let Some(carrier) = carrier {
            carrier.wake();
        }
        Ok(())
    }
}

impl Drop for AdmittedBrowserRoute {
    fn drop(&mut self) {
        let _ = self
            .calls
            .routes
            .revoke(self.lease.session_id(), self.lease.generation());
        if let Ok(mut queue) = self.calls.browsers.lock() {
            queue.pending.retain(|prepared| {
                prepared.lease.session_id() != self.lease.session_id()
                    || prepared.lease.generation() != self.lease.generation()
            });
        }
    }
}

/// Establish a generation only from the committed, active, anchored identity
/// sled and its exact live container/mount binding.  The returned owner must be
/// retained by the admitted login path; dropping it revokes queued and active
/// streams for that generation.
pub(crate) async fn establish_browser_route(
    runtime: &Arc<Runtime>,
    session_id: &str,
) -> Result<AdmittedBrowserRoute> {
    let state_dir = op_core::projection_shm::shm_state_dir();
    let (caller, binding, expires_at) = resolve_session(runtime, &state_dir, session_id).await?;
    // Exactly one mounted read for the verified login, before acknowledging
    // the owner. Later sockets borrow this route. Login never receives a
    // browser-provided container name, address or credential.
    use op_plugins::state_plugins::tls::{LOGIN, PLUGIN_NAME, TlsHandoff};
    let result = runtime.invoke_container_bound(
        &caller, PLUGIN_NAME, LOGIN, serde_json::json!({}), uuid::Uuid::new_v4(),
    ).await?;
    let handoff: TlsHandoff = serde_json::from_value(result.result)
        .context("invalid TLS login receipt")?;
    let (pinned, _) = runtime
        .pinned_duplex_stream(BROWSER_CARRIER_PLUGIN, BROWSER_CARRIER_STREAM)
        .map_err(|error| anyhow::anyhow!(error))?;
    ensure!(handoff.plugin == BROWSER_CARRIER_PLUGIN && handoff.stream == BROWSER_CARRIER_STREAM
        && handoff.schema_hash == pinned.schema_hash, "TLS handoff changed during login");
    let fingerprint = binding_fingerprint(&binding);
    let lease = runtime
        .fuse_calls()
        .routes
        .replace(session_id, fingerprint, expires_at)?;
    // The login resolves its identity's grants once, for this route alone.
    login_grants(runtime, &caller).await?;
    if let Ok(mut queue) = runtime.fuse_calls().browsers.lock() {
        queue.pending.retain(|prepared| prepared.lease.is_active());
        if lease.is_active()
            && queue.carriers.get(session_id).is_some_and(|control| control.binding != binding)
            && let Some(previous) = queue.carriers.remove(session_id)
        {
            drop(queue);
            previous.close();
        }
    }
    Ok(AdmittedBrowserRoute {
        calls: runtime.fuse_calls().clone(),
        lease,
        caller,
        binding,
        fingerprint,
        schema_hash: pinned.schema_hash,
    })
}

pub(crate) async fn lease_ended(lease: crate::browser_route_generation::Lease) {
    let mut revoked = lease.revocation_receiver();
    loop {
        if !lease.is_active() {
            return;
        }
        let now = chrono::Utc::now().timestamp();
        let wait = if lease.expires_at() == i64::MAX {
            std::time::Duration::from_secs(60 * 60)
        } else {
            let seconds = lease.expires_at().saturating_sub(now).clamp(0, 60 * 60);
            std::time::Duration::from_secs(seconds as u64)
        };
        tokio::select! {
            changed = revoked.changed() => {
                if changed.is_err() || *revoked.borrow_and_update() {
                    return;
                }
            }
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

struct RuntimeDuplex {
    socket: Arc<std::net::TcpStream>,
    tls: std::sync::OnceLock<_3tched_fs::mounted::NegotiatedTls>,
    desktop: Option<Arc<desktop::Carrier>>,
    /// What this connection delivered to confirmations subscriptions.
    ui: Arc<crate::ui_decision::DecisionCarrier>,
    lease: crate::browser_route_generation::Lease,
    aborted: AtomicBool,
    lifetime: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// The kernel's latest scheduled FUSE poll handle, always retained.
    poll_waiter: Arc<Mutex<Option<fuser::PollHandle>>>,
    /// One edge-driven readiness pump for the whole stream lifetime.
    readiness: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

fn notify_poll_waiter(waiter: &Mutex<Option<fuser::PollHandle>>) {
    if let Ok(mut waiter) = waiter.lock()
        && let Some(handle) = waiter.take()
    {
        let _ = handle.notify();
    }
}

impl RuntimeDuplex {
    fn new(
        socket: std::net::TcpStream,
        caller: &VerifiedCaller,
        lease: crate::browser_route_generation::Lease,
        handle: tokio::runtime::Handle,
        desktop: Option<Arc<desktop::Carrier>>,
    ) -> std::io::Result<Self> {
        socket.set_nonblocking(true)?;
        let socket = Arc::new(socket);
        let lifetime_socket = socket.try_clone()?;
        // Only a hosted FUSE file registers a PollHandle. CallerV1 waits
        // directly in wait_ready on WouldBlock, including after a half-close.
        let poll_waiter = Arc::new(Mutex::new(None::<fuser::PollHandle>));
        let readiness = match desktop.clone() {
            Some(carrier) => Some(Self::hosted_readiness(
                &socket, lease.clone(), &handle, carrier, poll_waiter.clone(),
            )?),
            None => None,
        };
        let lifetime_lease = lease.clone();
        let lifetime = handle.spawn(async move {
            lease_ended(lifetime_lease).await;
            let _ = lifetime_socket.shutdown(Shutdown::Both);
        });
        Ok(Self {
            socket,
            tls: std::sync::OnceLock::new(),
            desktop,
            ui: crate::ui_decision::DecisionCarrier::new(caller, lease.clone()),
            lease,
            aborted: AtomicBool::new(false),
            lifetime: Mutex::new(Some(lifetime)),
            poll_waiter,
            readiness: Mutex::new(readiness),
        })
    }

    fn hosted_readiness(
        socket: &std::net::TcpStream,
        lease: crate::browser_route_generation::Lease,
        handle: &tokio::runtime::Handle,
        carrier: Arc<desktop::Carrier>,
        waiter: Arc<Mutex<Option<fuser::PollHandle>>>,
    ) -> std::io::Result<tokio::task::JoinHandle<()>> {
        let edge_socket = {
            let _runtime = handle.enter();
            tokio::io::unix::AsyncFd::new(socket.try_clone()?)?
        };
        Ok(handle.spawn(async move {
            let ended = lease_ended(lease);
            tokio::pin!(ended);
            // Tokio never clears READ_CLOSED or WRITE_CLOSED. Retire a
            // closed write half while continuing to deliver inbound data.
            let mut writing = true;
            loop {
                tokio::select! {
                    guard = edge_socket.readable() => match guard {
                        Ok(mut guard) => {
                            if guard.ready().is_read_closed() || guard.ready().is_error() {
                                break;
                            }
                            notify_poll_waiter(&waiter);
                            guard.clear_ready();
                        }
                        Err(_) => break,
                    },
                    guard = edge_socket.writable(), if writing => match guard {
                        Ok(mut guard) => {
                            if guard.ready().is_error() {
                                break;
                            }
                            writing = !guard.ready().is_write_closed();
                            notify_poll_waiter(&waiter);
                            guard.clear_ready();
                        }
                        Err(_) => break,
                    },
                    _ = &mut ended => break,
                }
            }
            carrier.close();
            notify_poll_waiter(&waiter);
        }))
    }

    fn bind_tls(&self, info: _3tched_fs::mounted::NegotiatedTls) -> Result<(), CallError> {
        self.require_active().map_err(|_| CallError::Refused("TLS stream closed".into()))?;
        if self.tls.get_or_init(|| info) != &info {
            return Err(CallError::Refused("TLS selection changed on the same connection".into()));
        }
        Ok(())
    }

    fn require_active(&self) -> std::io::Result<()> {
        if self.aborted.load(Ordering::Acquire) || !self.lease.is_active() {
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "browser route generation is inactive",
            ))
        } else {
            Ok(())
        }
    }

    fn ready(&self, events: u32) -> std::io::Result<u32> {
        let mut descriptor = libc::pollfd {
            fd: self.socket.as_raw_fd(),
            events: (events & u32::from(u16::MAX)) as i16,
            revents: 0,
        };
        // SAFETY: descriptor points to one initialized pollfd and the socket
        // remains owned by self for the duration of this nonblocking call.
        let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
        if result < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(u32::from(descriptor.revents as u16))
    }

    fn stop(&self) {
        self.ui.end();
        if let Some(carrier) = &self.desktop {
            carrier.close();
        }
        if !self.aborted.swap(true, Ordering::AcqRel) {
            let _ = self.socket.shutdown(Shutdown::Both);
        }
        if let Ok(mut readiness) = self.readiness.lock()
            && let Some(readiness) = readiness.take()
        {
            readiness.abort();
        }
        notify_poll_waiter(&self.poll_waiter);
    }
}

impl BoundDuplexStream for RuntimeDuplex {
    fn read_tls(
        &self,
        info: _3tched_fs::mounted::NegotiatedTls,
        operation: uuid::Uuid,
    ) -> Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send + '_>> {
        Box::pin(async move {
            self.bind_tls(info)?;
            let owner = self.desktop.as_ref()
                .ok_or_else(|| CallError::Refused("hosted TLS carrier required".into()))?;
            let receipt = owner.read_tls(info, operation).await?;
            self.require_active().map_err(|_| CallError::Refused("TLS stream closed".into()))?;
            Ok(receipt)
        })
    }

    fn confirmation_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<_3tched_fs::publication::CarrierRef, CallError>> + Send + '_>> {
        Box::pin(async move {
            self.require_active().map_err(|_| CallError::Refused("browser carrier ended".into()))?;
            let carrier: Arc<dyn std::any::Any + Send + Sync> = self.ui.clone();
            Ok(_3tched_fs::publication::CarrierRef::Local(carrier))
        })
    }

    fn decide_ui_proposal(
        &self,
        arguments: Value,
        operation: uuid::Uuid,
    ) -> Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send + '_>> {
        Box::pin(async move {
            self.require_active().map_err(|_| CallError::Refused("browser carrier ended".into()))?;
            let owner = self.desktop.as_ref()
                .ok_or_else(|| CallError::Refused("hosted browser carrier required".into()))?;
            let receipt = owner.decide(arguments, operation, self.ui.clone()).await?;
            self.require_active().map_err(|_| CallError::Refused("browser carrier ended".into()))?;
            Ok(receipt)
        })
    }

    fn attach_provider(
        &self,
        method: String,
        arguments: Value,
        operation: uuid::Uuid,
    ) -> Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send + '_>> {
        Box::pin(async move {
            self.require_active().map_err(|_| CallError::Refused("browser carrier ended".into()))?;
            let owner = self.desktop.as_ref()
                .ok_or_else(|| CallError::Refused("hosted browser carrier required".into()))?;
            let receipt = owner.attach_provider(&method, arguments, operation, self.ui.clone()).await?;
            self.require_active().map_err(|_| CallError::Refused("browser carrier ended".into()))?;
            Ok(receipt)
        })
    }

    fn prepare_desktop(
        &self,
        instance: uuid::Uuid,
        schema_hash: &str,
        declaration: &MethodDecl,
        exchange: _3tched_fs::fuse_fs::DesktopExchange,
    ) -> Result<Box<dyn BoundLocalCall>, CallError> {
        self.require_active().map_err(|_| CallError::Refused("browser carrier ended".into()))?;
        self.desktop.as_ref()
            .ok_or_else(|| CallError::Unsupported("no mounted browser authority".into()))?
            .bind(instance, schema_hash, declaration, exchange)
    }

    fn authorize(&self) -> std::io::Result<()> {
        self.require_active()
    }

    fn read(&self, output: &mut [u8]) -> std::io::Result<usize> {
        self.require_active()?;
        let mut socket = self.socket.as_ref();
        let read = socket.read(output)?;
        if read == 0 && !output.is_empty()
            && let Some(carrier) = &self.desktop
        {
            carrier.close();
        }
        Ok(read)
    }

    fn write(&self, input: &[u8]) -> std::io::Result<usize> {
        self.require_active()?;
        let mut socket = self.socket.as_ref();
        socket.write(input)
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        self.require_active()?;
        if let Some(carrier) = &self.desktop {
            carrier.close();
        }
        self.socket.shutdown(Shutdown::Write)
    }

    fn abort(&self) {
        self.stop();
    }

    fn poll(&self, events: u32, notify: Option<fuser::PollHandle>) -> std::io::Result<u32> {
        // Retain the handle before sampling readiness so an edge between the
        // sample and the store cannot be lost; the handle is per open file.
        if let Some(notify) = notify {
            *self
                .poll_waiter
                .lock()
                .map_err(|_| std::io::Error::other("browser poll owner poisoned"))? = Some(notify);
        }
        self.require_active()?;
        self.ready(events)
    }
}

impl Drop for RuntimeDuplex {
    fn drop(&mut self) {
        self.stop();
        if let Ok(mut lifetime) = self.lifetime.lock()
            && let Some(lifetime) = lifetime.take()
        {
            lifetime.abort();
        }
    }
}

/// Both the hosted mount and CallerV1.OpenDuplex follow the same contract.
/// Only the second descriptor carries the original, untouched browser stream.
enum BrowserEndpoint {
    Notices(CarrierEndpoint),
    Connection(RuntimeDuplex),
    /// An attached provider's records, never browser bytes.
    Provider(crate::desktop_provider::ProviderStream),
}

/// The one record stream of the caller's attached provider in that role.
async fn open_provider_endpoint(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    stream: &str,
    protocol: op_linux_desktop::wire::Subprotocol,
    schema_hash: &str,
    declaration: &DuplexStreamDecl,
    open: DuplexOpen,
) -> Result<crate::desktop_provider::ProviderStream, CallError> {
    if !matches!(open, DuplexOpen::Subscribe(_)) {
        return Err(CallError::Refused("a provider stream is opened once per attachment".into()));
    }
    authorize_carrier_stream(runtime, caller, stream, schema_hash, declaration).await?;
    crate::desktop_provider::open_stream(runtime, caller, protocol, declaration.buffer_bytes)
        .map_err(|reason| CallError::Refused(reason.into()))
}

async fn authorize_browser(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    schema_hash: &str,
    declaration: &DuplexStreamDecl,
) -> Result<(), CallError> {
    authorize_carrier_stream(runtime, caller, BROWSER_CARRIER_STREAM, schema_hash, declaration).await
}

/// The browser TLS stream and the attached providers' record streams share
/// the carrier's seal and its exact grant.
async fn authorize_carrier_stream(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    stream: &str,
    schema_hash: &str,
    declaration: &DuplexStreamDecl,
) -> Result<(), CallError> {
    let (pinned, actual) = runtime
        .pinned_duplex_stream(BROWSER_CARRIER_PLUGIN, stream)
        .map_err(|_| CallError::Refused("sealed browser carrier unavailable".into()))?;
    if pinned.schema_hash != schema_hash || !same_duplex_declaration(&actual, declaration) {
        return Err(CallError::Refused("sealed browser carrier changed".into()));
    }
    runtime
        .authorize_duplex_stream(caller, BROWSER_CARRIER_PLUGIN, stream)
        .await
        .map_err(|_| CallError::Refused("current browser carrier grant denied".into()))
}

async fn open_browser_endpoint(
    runtime: &Arc<Runtime>,
    caller: &VerifiedCaller,
    binding: &ContainerBinding,
    schema_hash: &str,
    declaration: &DuplexStreamDecl,
    local: Option<&FuseExecutor>,
    open: DuplexOpen,
) -> Result<BrowserEndpoint, CallError> {
    if caller.session_id != binding.session_id || caller.session_genesis != binding.session_genesis {
        return Err(CallError::Refused("browser carrier belongs to another identity".into()));
    }
    authorize_browser(runtime, caller, schema_hash, declaration).await?;
    let calls = runtime.fuse_calls();
    let prepared = match calls.open_browser(binding, local.map(|owner| owner.mount), open)? {
        BrowserOpen::Notices(endpoint) => return Ok(BrowserEndpoint::Notices(endpoint)),
        BrowserOpen::Connection(prepared) => prepared,
    };
    prepared.watcher.cancel();
    if prepared.fingerprint != binding_fingerprint(binding)
        || prepared.schema_hash != schema_hash
        || prepared.caller.claims() != caller.claims()
        || prepared.caller.principal_id != caller.principal_id
        || prepared.caller.session_id != caller.session_id
        || prepared.caller.session_genesis != caller.session_genesis
    {
        return Err(CallError::Refused("browser carrier differs from caller identity or schema".into()));
    }
    authorize_browser(runtime, &prepared.caller, schema_hash, declaration).await?;
    if let Some(owner) = local
        && calls.binding_for_mount(owner.mount).as_ref() != Some(binding)
    {
        return Err(CallError::Refused("mounted browser carrier disappeared".into()));
    }
    calls.routes.validate(&prepared.lease, &prepared.fingerprint, chrono::Utc::now().timestamp())
        .map_err(|_| CallError::Refused("browser route generation is inactive".into()))?;
    let desktop = local.map(|owner| desktop::Carrier::new(owner, &prepared));
    let endpoint = RuntimeDuplex::new(
        prepared.socket,
        &prepared.caller,
        prepared.lease,
        tokio::runtime::Handle::current(),
        desktop,
    ).map_err(|error| CallError::Executor(error.to_string()))?;
    Ok(BrowserEndpoint::Connection(endpoint))
}

/// The socket remains in the bridge. CallerV1 exchanges bounded chunks
/// with the identity's mount and checks its grant on every operation.
pub(crate) struct CallerDuplex {
    runtime: Arc<Runtime>,
    caller: VerifiedCaller,
    route_caller: VerifiedCaller,
    fingerprint: crate::browser_route_generation::ExactBindingFingerprint,
    schema_hash: String,
    declaration: DuplexStreamDecl,
    stream: String,
    endpoint: BrowserEndpoint,
    reader: tokio::sync::Mutex<()>,
    writer: tokio::sync::Mutex<()>,
}

impl CallerDuplex {
    pub(crate) async fn bind_tls(&self, info: _3tched_fs::mounted::NegotiatedTls) -> Result<(), CallError> {
        let BrowserEndpoint::Connection(endpoint) = &self.endpoint else {
            return Err(CallError::Refused("TLS data stream required".into()));
        };
        self.authorize().await?;
        endpoint.bind_tls(info)
    }

    /// This sender's live connection, for a confirmations rendezvous or a
    /// proposal decision. A notices subscription has none.
    pub(crate) async fn decision_carrier(&self) -> Option<Arc<crate::ui_decision::DecisionCarrier>> {
        let BrowserEndpoint::Connection(endpoint) = &self.endpoint else { return None };
        self.authorize().await.ok()?;
        endpoint.require_active().ok()?;
        endpoint.ui.live().then(|| endpoint.ui.clone())
    }

    pub(crate) async fn tls_selection(&self) -> Option<_3tched_fs::mounted::NegotiatedTls> {
        let BrowserEndpoint::Connection(endpoint) = &self.endpoint else { return None };
        self.authorize().await.ok()?;
        endpoint.require_active().ok()?;
        endpoint.tls.get().copied()
    }

    async fn authorize(&self) -> Result<(), CallError> {
        // A projected mount's bus sender can outlive the guest.
        self.route_caller.authority.revalidate().await
            .map_err(|_| CallError::Refused("browser container binding changed".into()))?;
        if let BrowserEndpoint::Connection(endpoint) = &self.endpoint {
            self.runtime.fuse_calls().routes.validate(
                &endpoint.lease, &self.fingerprint, chrono::Utc::now().timestamp(),
            ).map_err(|_| CallError::Refused("browser route generation is inactive".into()))?;
        }
        if let BrowserEndpoint::Provider(endpoint) = &self.endpoint {
            endpoint.authorize()
                .map_err(|_| CallError::Refused("the provider attachment ended".into()))?;
        }
        authorize_carrier_stream(&self.runtime, &self.caller, &self.stream, &self.schema_hash, &self.declaration).await
    }

    async fn wait_ready(endpoint: &RuntimeDuplex, write: bool) -> std::io::Result<()> {
        let socket = tokio::io::unix::AsyncFd::new(endpoint.socket.try_clone()?)?;
        let interest = if write { tokio::io::Interest::WRITABLE } else { tokio::io::Interest::READABLE };
        tokio::select! {
            ready = socket.ready(interest) => ready.map(|_| ()),
            _ = lease_ended(endpoint.lease.clone()) => Err(std::io::ErrorKind::ConnectionAborted.into()),
        }
    }

    pub(crate) async fn read(&self, maximum: usize) -> Result<(Vec<u8>, bool), CallError> {
        let _reader = self.reader.lock().await;
        let declared = usize::try_from(self.declaration.max_chunk_bytes)
            .map_err(|_| CallError::Contract("duplex chunk limit exceeds usize".into()))?;
        if maximum == 0 || maximum > declared {
            return Err(CallError::Contract("duplex read exceeds sealed chunk bound".into()));
        }
        match &self.endpoint {
            BrowserEndpoint::Notices(control) => loop {
                // Register before inspecting the queue so an intervening
                // admission or disconnect cannot lose the wakeup.
                let changed = control.carrier.changed.notified();
                if control.notice(false).map_err(|e| CallError::Transport(e.to_string()))? {
                    self.authorize().await?;
                    if control.notice(true).map_err(|e| CallError::Transport(e.to_string()))? {
                        return Ok((vec![1], false));
                    }
                }
                changed.await;
            },
            BrowserEndpoint::Provider(endpoint) => loop {
                self.authorize().await?;
                // Registered before the read, so a record queued after it wakes us.
                let changed = endpoint.changed();
                let mut bytes = vec![0; maximum];
                match endpoint.read(&mut bytes) {
                    Ok(read) => {
                        bytes.truncate(read);
                        return Ok((bytes, read == 0));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => changed.await,
                    Err(error) => return Err(CallError::Transport(error.to_string())),
                }
            },
            BrowserEndpoint::Connection(endpoint) => loop {
                self.authorize().await?;
                let mut bytes = vec![0; maximum];
                match endpoint.read(&mut bytes) {
                    Ok(read) => {
                        bytes.truncate(read);
                        return Ok((bytes, read == 0));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        Self::wait_ready(endpoint, false).await
                            .map_err(|error| CallError::Transport(error.to_string()))?;
                    }
                    Err(error) => return Err(CallError::Transport(error.to_string())),
                }
            },
        }
    }

    pub(crate) async fn write(&self, bytes: &[u8]) -> Result<usize, CallError> {
        let _writer = self.writer.lock().await;
        if let BrowserEndpoint::Provider(endpoint) = &self.endpoint {
            let declared = usize::try_from(self.declaration.max_chunk_bytes)
                .map_err(|_| CallError::Contract("duplex chunk limit exceeds usize".into()))?;
            if bytes.is_empty() || bytes.len() > declared {
                return Err(CallError::Contract("duplex write exceeds sealed chunk bound".into()));
            }
            self.authorize().await?;
            return endpoint.write(bytes).map_err(|error| CallError::Transport(error.to_string()));
        }
        let BrowserEndpoint::Connection(endpoint) = &self.endpoint else {
            return Err(CallError::Refused("browser notices are read-only".into()));
        };
        let declared = usize::try_from(self.declaration.max_chunk_bytes)
            .map_err(|_| CallError::Contract("duplex chunk limit exceeds usize".into()))?;
        if bytes.is_empty() || bytes.len() > declared {
            return Err(CallError::Contract(
                "duplex write exceeds sealed chunk bound".into(),
            ));
        }
        loop {
            self.authorize().await?;
            match endpoint.write(bytes) {
                Ok(written) => return Ok(written),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    Self::wait_ready(endpoint, true).await
                        .map_err(|error| CallError::Transport(error.to_string()))?;
                }
                Err(error) => return Err(CallError::Transport(error.to_string())),
            }
        }
    }

    pub(crate) async fn shutdown_write(&self) -> Result<(), CallError> {
        let _writer = self.writer.lock().await;
        self.authorize().await?;
        match &self.endpoint {
            BrowserEndpoint::Notices(_) => Ok(()),
            BrowserEndpoint::Connection(endpoint) => endpoint.shutdown_write()
                .map_err(|error| CallError::Transport(error.to_string())),
            BrowserEndpoint::Provider(endpoint) => endpoint.shutdown_write()
                .map_err(|error| CallError::Transport(error.to_string())),
        }
    }

    pub(crate) fn abort(&self) {
        match &self.endpoint {
            BrowserEndpoint::Notices(control) => control.abort(),
            BrowserEndpoint::Connection(endpoint) => endpoint.abort(),
            BrowserEndpoint::Provider(endpoint) => endpoint.abort(),
        }
    }

    pub(crate) async fn wait_ended(&self) {
        match &self.endpoint {
            BrowserEndpoint::Notices(control) => control.carrier.ended().await,
            BrowserEndpoint::Connection(endpoint) => lease_ended(endpoint.lease.clone()).await,
            BrowserEndpoint::Provider(endpoint) => endpoint.ended().await,
        }
    }
}

/// CallerV1 has already bound the sender. Only its committed sled can
/// supply the container, for both a subscription and a connection claim.
pub(crate) async fn accept_caller_duplex(
    runtime: &Arc<Runtime>,
    caller: VerifiedCaller,
    plugin: &str,
    stream: &str,
    schema_hash: &str,
    declaration: &DuplexStreamDecl,
    open: DuplexOpen,
) -> Result<Arc<CallerDuplex>, CallError> {
    let provider = (plugin == BROWSER_CARRIER_PLUGIN)
        .then(|| crate::desktop_provider::stream_protocol(stream))
        .flatten();
    if provider.is_none() && (plugin != BROWSER_CARRIER_PLUGIN || stream != BROWSER_CARRIER_STREAM) {
        return Err(CallError::Refused("mounted duplex stream has no bridge carrier".into()));
    }
    let state_dir = op_core::projection_shm::shm_state_dir();
    let (route_caller, binding, _) = resolve_session(runtime, &state_dir, &caller.session_id)
        .await
        .map_err(|_| CallError::Refused("committed browser identity changed".into()))?;
    if route_caller.claims() != caller.claims()
        || route_caller.principal_id != caller.principal_id
        || route_caller.session_genesis != caller.session_genesis
    {
        return Err(CallError::Refused("caller differs from committed browser identity".into()));
    }
    let endpoint = match provider {
        Some(protocol) => BrowserEndpoint::Provider(
            open_provider_endpoint(runtime, &caller, stream, protocol, schema_hash, declaration, open).await?,
        ),
        None => open_browser_endpoint(runtime, &caller, &binding, schema_hash, declaration, None, open).await?,
    };
    Ok(Arc::new(CallerDuplex {
        stream: stream.to_owned(),
        runtime: runtime.clone(),
        caller,
        route_caller,
        fingerprint: binding_fingerprint(&binding),
        schema_hash: schema_hash.to_owned(),
        declaration: declaration.clone(),
        endpoint,
        reader: tokio::sync::Mutex::new(()),
        writer: tokio::sync::Mutex::new(()),
    }))
}

/// Created only on the direct hosted FUSE descriptor. A prepared call,
/// responder, background caller or matching SID1 alone cannot supply it.
#[derive(Clone)]
pub(crate) struct RetirementMount {
    operation: uuid::Uuid,
    mount: uuid::Uuid,
}

impl RetirementMount {
    pub(crate) async fn verify(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        operation: &str,
        native_uuid: &str,
    ) -> Result<()> {
        ensure!(self.operation.to_string() == operation, "wrong maintenance descriptor");
        let (live, binding) = resolve_chatbot(runtime).await?;
        let mount = runtime.fuse_calls().select(&binding)?;
        ensure!(
            caller.claims() == live.claims()
                && binding.native_uuid == native_uuid && mount.key == self.mount
                && mount.path == Path::new("/run/mounts/by-container")
                    .join(&binding.native_name)
                    .join("3tchedFS")
                && !*mount.detached.borrow(),
            "maintenance requires the current control-plane mount"
        );
        Ok(())
    }
}

/// Only the regular operation descriptor can create this proof. A prepared
/// tool call has a target and a SID1 but is not a settings interaction.
#[derive(Clone)]
pub(crate) struct SettingsMount {
    operation: uuid::Uuid,
    record: MountRecord,
}

impl SettingsMount {
    fn new(runtime: &Runtime, key: uuid::Uuid, operation: uuid::Uuid) -> Result<Self> {
        let calls = runtime.fuse_calls();
        let binding = calls.binding_for_mount(key).context("settings mount absent")?;
        let record = calls.select(&binding)?;
        ensure!(record.key == key && !*record.detached.borrow(), "settings mount changed");
        Ok(Self { operation, record })
    }

    pub(crate) fn admits(&self, caller: &VerifiedCaller, operation: uuid::Uuid) -> bool {
        self.operation == operation && !*self.record.detached.borrow()
            && self.record.binding.session_id == caller.session_id
            && self.record.binding.session_genesis == caller.session_genesis
    }

    pub(crate) fn native(&self) -> (&str, &str) {
        (&self.record.binding.native_name, &self.record.binding.native_uuid)
    }

    pub(crate) fn key(&self) -> uuid::Uuid { self.record.key }
    pub(crate) fn init_pid(&self) -> u32 { self.record.binding.init_pid }
    pub(crate) fn host_init(&self) -> Result<op_cozo_store::DesktopInit> { self.record.binding.desktop_init() }
    pub(crate) fn detached(&self) -> tokio::sync::watch::Receiver<bool> {
        self.record.detached.subscribe()
    }
}

/// One notice descriptor for this container. A notice is never read from
/// the socket. Kernel poll and the D-Bus reader observe the same queue.
struct CarrierControl {
    id: uuid::Uuid,
    binding: ContainerBinding,
    mount: Option<uuid::Uuid>,
    poll_waiter: Mutex<Option<fuser::PollHandle>>,
    changed: tokio::sync::Notify,
    closed: AtomicBool,
}

impl CarrierControl {
    fn new(id: uuid::Uuid, binding: ContainerBinding, mount: Option<uuid::Uuid>) -> Self {
        Self {
            id,
            binding,
            mount,
            poll_waiter: Mutex::new(None),
            changed: tokio::sync::Notify::new(),
            closed: AtomicBool::new(false),
        }
    }

    fn live(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    fn wake(&self) {
        self.changed.notify_waiters();
        notify_poll_waiter(&self.poll_waiter);
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.wake();
    }

    async fn ended(&self) {
        loop {
            let changed = self.changed.notified();
            if !self.live() {
                return;
            }
            changed.await;
        }
    }
}

struct CarrierEndpoint {
    calls: Arc<FuseCalls>,
    carrier: Arc<CarrierControl>,
}

impl CarrierEndpoint {
    fn notice(&self, consume: bool) -> std::io::Result<bool> {
        let mut queue = self.calls.browsers.lock()
            .map_err(|_| std::io::Error::other("browser carrier queue poisoned"))?;
        self.authorize()?;
        if !queue.carriers.get(&self.carrier.binding.session_id)
            .is_some_and(|active| Arc::ptr_eq(active, &self.carrier))
        {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        // Drop dead peers before announcing. No notice can consume TLS
        // data or leave the next live peer waiting behind a stale socket.
        while let Some(index) = queue.pending.iter().position(|socket| {
            socket.binding == self.carrier.binding
        }) {
            // A projected mount reads ahead. Allow one outstanding notice
            // until the associated open claims it or the control closes.
            if queue.pending[index].announced {
                return Ok(false);
            }
            if !queue.pending[index].live() {
                queue.pending.remove(index);
                continue;
            }
            queue.pending[index].announced = consume;
            return Ok(true);
        }
        Ok(false)
    }
}

impl BoundDuplexStream for CarrierEndpoint {
    fn authorize(&self) -> std::io::Result<()> {
        if self.carrier.live()
            && self.carrier.mount.is_none_or(|key| self.calls.contains_mount(key))
        {
            Ok(())
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
        }
    }

    fn read(&self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if !self.notice(true)? {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        output[0] = 1;
        Ok(1)
    }

    fn write(&self, _input: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "browser carrier notices are host-to-guest only",
        ))
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        Ok(())
    }

    fn abort(&self) {
        if let Ok(mut queue) = self.calls.browsers.lock() {
            let session = &self.carrier.binding.session_id;
            if queue.carriers.get(session).is_some_and(|c| Arc::ptr_eq(c, &self.carrier)) {
                queue.carriers.remove(session);
            }
        }
        self.carrier.close();
    }

    fn poll(
        &self,
        events: u32,
        handle: Option<fuser::PollHandle>,
    ) -> std::io::Result<u32> {
        if let Some(handle) = handle {
            *self.carrier.poll_waiter.lock()
                .map_err(|_| std::io::Error::other("browser carrier poll owner poisoned"))? =
                Some(handle);
        }
        if self.authorize().is_err() {
            return Ok(u32::from(libc::POLLHUP as u16));
        }
        Ok(if self.notice(false)? { u32::from(libc::POLLIN as u16) & events } else { 0 })
    }
}

impl Drop for CarrierEndpoint {
    fn drop(&mut self) {
        self.abort();
    }
}

struct FuseExecutor {
    runtime: Arc<Runtime>,
    startup: Option<Arc<self_start::Startup>>,
    caller: VerifiedCaller,
    mount: uuid::Uuid,
    handle: tokio::runtime::Handle,
}

impl FuseExecutor {
    fn start_only(&self) -> bool {
        self.startup.as_ref().is_some_and(|s| s.live.get().is_none())
    }
}

async fn mounted_receipt(
    runtime: &Runtime, caller: VerifiedCaller, mount: uuid::Uuid,
    plugin_id: &str, method_name: &str, arguments: Value, operation: uuid::Uuid,
) -> Result<Value, CallError> {
    let operation_id = operation.to_string();
    let completed = runtime
        .call(caller, plugin_id, method_name, arguments, operation)
        .await
        .map_err(|error| runtime_error(&error, operation))?;
    completed
        .receipt
        .validate_attribution(plugin_id, method_name)
        .map_err(|_| {
            CallError::OutcomeUnknown(format!(
                "operation_id={operation_id}; runtime receipt is invalid"
            ))
        })?;
    if completed.receipt.operation_id != operation_id {
        return Err(CallError::OutcomeUnknown(format!(
            "operation_id={operation_id}; runtime receipt operation mismatch"
        )));
    }
    runtime
        .revalidate_result(&completed, plugin_id, method_name)
        .await
        .map_err(|error| runtime_error(&error, operation))?;
    if crate::runtime_desktop::policy::is_settings(plugin_id, method_name)
        && !runtime.fuse_calls().contains_mount(mount)
    {
        return Err(CallError::OutcomeUnknown("desktop settings mount changed".into()));
    }
    serde_json::to_value(&completed.receipt).map_err(|error| {
        CallError::OutcomeUnknown(format!(
            "operation_id={operation_id}; runtime receipt cannot be encoded: {error}"
        ))
    })
}

impl LocalExecutor for FuseExecutor {
    fn publication<'a>(&'a self, catalog: &'a str, generation: u64) -> _3tched_fs::publication::Pending<'a, Box<dyn _3tched_fs::publication::Source>> {
        Box::pin(async move {
            if self.start_only() { return Err(libc::EACCES); }
            let calls = self.runtime.fuse_calls();
            let workspace = calls.binding_for_mount(self.mount)
                .and_then(|binding| calls.select(&binding).ok())
                .filter(|mount| mount.key == self.mount)
                .map(|mount| (mount.binding.native_uuid, mount.detached.subscribe()));
            let source = crate::runtime_publication::Publication::open_mounted(
                self.runtime.clone(), self.caller.clone(), catalog, generation, workspace,
            ).await?;
            Ok(Box::new(source) as Box<dyn _3tched_fs::publication::Source>)
        })
    }
    /// A running chat turn publishes its live buffer to this mount's caller.
    /// The operation id is the one this mount allocated for the descriptor.
    fn progress(&self, operation_id: uuid::Uuid) -> Option<Vec<u8>> {
        if self.start_only() { return None; }
        crate::chat_stream::snapshot(operation_id)
    }
    /// The mount's caller stopped waiting for its running call (the chat
    /// turn's browser went away). Only a running chat turn can stop early.
    fn cancel(&self, operation_id: uuid::Uuid) -> Result<(), CallError> {
        if self.start_only() { return Err(CallError::Refused("guest is stopped".into())); }
        // A native exchange in flight is interrupted where it waits.
        if crate::desktop_provider::cancel(operation_id) {
            return Ok(());
        }
        if crate::chat_stream::cancel(operation_id) {
            Ok(())
        } else {
            Err(CallError::Unsupported(
                "this operation cannot be cancelled".into(),
            ))
        }
    }
    fn accept_duplex<'a>(
        &'a self,
        plugin: &'a str,
        stream: &'a str,
        schema_hash: &'a str,
        declaration: &'a DuplexStreamDecl,
        open: DuplexOpen,
    ) -> Pin<
        Box<dyn Future<Output = Result<Box<dyn BoundDuplexStream>, CallError>> + Send + 'a>,
    > {
        Box::pin(async move {
            if self.start_only() { return Err(CallError::Refused("guest is stopped".into())); }
            if plugin == BROWSER_CARRIER_PLUGIN
                && let Some(protocol) = crate::desktop_provider::stream_protocol(stream)
            {
                let endpoint = open_provider_endpoint(
                    &self.runtime, &self.caller, stream, protocol, schema_hash, declaration, open,
                ).await?;
                return Ok(Box::new(endpoint) as Box<dyn BoundDuplexStream>);
            }
            if plugin != BROWSER_CARRIER_PLUGIN || stream != BROWSER_CARRIER_STREAM {
                return Err(CallError::Refused("mounted duplex stream has no bridge carrier".into()));
            }
            let binding = self.runtime.fuse_calls().binding_for_mount(self.mount)
                .ok_or_else(|| CallError::Refused("mounted browser carrier disappeared".into()))?;
            let endpoint = open_browser_endpoint(
                &self.runtime, &self.caller, &binding, schema_hash, declaration, Some(self), open,
            ).await?;
            let endpoint: Box<dyn BoundDuplexStream> = match endpoint {
                BrowserEndpoint::Notices(control) => Box::new(control),
                BrowserEndpoint::Connection(connection) => Box::new(connection),
                BrowserEndpoint::Provider(stream) => Box::new(stream),
            };
            Ok(endpoint)
        })
    }
    fn authorize_duplex(
        &self,
        plugin: &str,
        stream: &str,
        declaration: &DuplexStreamDecl,
    ) -> Result<(), CallError> {
        if self.start_only() { return Err(CallError::Refused("guest is stopped".into())); }
        self.handle.block_on(async {
            let (_, actual) = self
                .runtime
                .pinned_duplex_stream(plugin, stream)
                .map_err(|_| {
                    CallError::Refused("sealed mounted stream declaration unavailable".into())
                })?;
            if !same_duplex_declaration(&actual, declaration) {
                return Err(CallError::Refused(
                    "sealed mounted stream declaration changed".into(),
                ));
            }
            self.runtime
                .authorize_duplex_stream(&self.caller, plugin, stream)
                .await
                .map_err(|_| CallError::Refused("current exact mounted grant denied".into()))
        })
    }
    fn authorize_duplex_io(
        &self,
        plugin: &str,
        stream: &str,
        declaration: &DuplexStreamDecl,
    ) -> Result<(), CallError> {
        if self.start_only() { return Err(CallError::Refused("guest is stopped".into())); }
        let actual = self
            .handle
            .block_on(self.runtime.authorize_duplex_io(&self.caller, plugin, stream))
            .map_err(|_| CallError::Refused("current exact mounted grant denied".into()))?;
        if !same_duplex_declaration(&actual, declaration) {
            return Err(CallError::Refused("sealed mounted stream declaration changed".into()));
        }
        Ok(())
    }
    fn authorize(
        &self,
        plugin: &str,
        method: &str,
        declaration: &MethodDecl,
    ) -> Result<(), CallError> {
        if self.start_only() && (plugin, method) != ("identity_sled", "touch_session") {
            return Err(CallError::Refused("guest is stopped".into()));
        }
        self.handle.block_on(async {
            self.caller
                .authority
                .revalidate()
                .await
                .map_err(|_| CallError::Refused("native mounted identity changed".into()))?;
            let (_, actual) = self.runtime.pinned_method(plugin, method).map_err(|_| {
                CallError::Refused("sealed mounted declaration unavailable".into())
            })?;
            if !same_declaration(&actual, declaration) {
                return Err(CallError::Refused(
                    "sealed mounted declaration changed".into(),
                ));
            }
            self.runtime
                .authorize_mounted_method(&self.caller, plugin, method)
                .await
                .map_err(|_| CallError::Refused("current exact mounted grant denied".into()))
        })
    }
    fn bind_call(
        &self,
        token: uuid::Uuid,
        plugin: &str,
        method: &str,
        schema_hash: &str,
        declaration: &MethodDecl,
    ) -> Result<Box<dyn BoundLocalCall>, CallError> {
        if self.start_only() { return Err(CallError::Refused("guest is stopped".into())); }
        let (_, actual) = self
            .runtime
            .pinned_method(plugin, method)
            .map_err(|_| CallError::Refused("sealed binding declaration unavailable".into()))?;
        if !same_declaration(&actual, declaration) {
            return Err(CallError::Refused(
                "sealed binding declaration changed".into(),
            ));
        }
        let mut calls = self
            .runtime
            .fuse_calls()
            .pending
            .lock()
            .map_err(|_| CallError::Executor("private binding owner unavailable".into()))?;
        let call = calls.get(&token).ok_or_else(|| {
            CallError::Refused("private binding absent or already consumed".into())
        })?;
        if call.mount != self.mount
            || call.target.plugin_id != plugin
            || call.target.method != method
            || call.target.schema_hash != schema_hash
            || call.caller.claims() != self.caller.claims()
            || call.caller.principal_id != self.caller.principal_id
            || call.caller.session_id != self.caller.session_id
            || call.caller.session_genesis != self.caller.session_genesis
        {
            return Err(CallError::Refused(
                "private binding differs from actual mounted identity/target".into(),
            ));
        }
        call.state
            .0
            .compare_exchange(REGISTERED, BOUND, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                CallError::Refused("private binding cannot be transferred or replayed".into())
            })?;
        let call = calls
            .remove(&token)
            .ok_or_else(|| CallError::Refused("private binding already consumed".into()))?;
        Ok(Box::new(PreparedExecutor {
            runtime: self.runtime.clone(),
            mount_caller: self.caller.clone(),
            call,
        }))
    }
    fn call<'a>(
        &'a self,
        plugin_id: &'a str,
        method_name: &'a str,
        _method: &'a MethodDecl,
        arguments: Value,
        operation_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send + 'a>> {
        Box::pin(async move {
            if self.start_only() && ((plugin_id, method_name) != ("identity_sled", "touch_session")
                || arguments["session_id"].as_str() != Some(self.caller.session_id.as_str()))
            {
                return Err(CallError::Refused("only the bound guest may start itself".into()));
            }
            let operation = uuid::Uuid::parse_str(operation_id)
                .map_err(|_| CallError::Executor("operation id is not canonical".into()))?;
            let mut caller = self.caller.clone();
            if plugin_id == "identity_sled"
                && method_name == op_plugins::state_plugins::identity_sled::RETIRE_GNOPPIX_CRD
            {
                caller.retirement_mount = Some(RetirementMount { operation, mount: self.mount });
            }
            if crate::runtime_desktop::policy::is_settings(plugin_id, method_name) {
                caller.settings_mount = Some(SettingsMount::new(&self.runtime, self.mount, operation)
                    .map_err(|_| CallError::Refused("direct settings mount required".into()))?);
            }
            if operation.to_string() != operation_id {
                return Err(CallError::Executor("operation id is not canonical".into()));
            }
            mounted_receipt(&self.runtime, caller, self.mount, plugin_id, method_name, arguments, operation).await
        })
    }

    fn arm_settings(&self, fh: u64, pid: u32, reply: fuser::ReplyIoctl) -> bool {
        let Some(binding) = self.runtime.fuse_calls().binding_for_mount(self.mount) else {
            reply.error(libc::EACCES);
            return false;
        };
        crate::desktop_stop::arm(
            self.mount, fh, pid, binding.init_pid, binding.init_start_ticks, reply,
        )
    }

    // A guest exit notification has no host teardown evidence. The default
    // report_exit response keeps its generation charged.
    fn bind_settings(&self, fh: u64, operation: uuid::Uuid) {
        crate::desktop_stop::bind(self.mount, fh, operation)
    }

    fn finish_settings(&self, fh: u64, pid: u32, data: &[u8]) -> bool {
        crate::desktop_stop::finish(self.mount, fh, pid, data)
    }
}

/// Same canonical classification as the plugins bus `runtime_error`: only
/// the class and the operation locator cross to the writer.
fn runtime_error(error: &RuntimeError, operation: uuid::Uuid) -> CallError {
    if error.outcome_unknown() {
        CallError::OutcomeUnknown(format!(
            "operation_id={operation}; canonical execution did not establish disclosure; do not retry automatically"
        ))
    } else if error.is_pending_confirmation() {
        CallError::Refused(format!("{error}; not executed; operation_id={operation}"))
    } else if error.is_denied() {
        // A typed denial carries the owner's own words, which are static text:
        // "wrong mode" must not read like "store down".
        CallError::Refused(format!("{}; operation_id={operation}", error.message()))
    } else if error.failed_before_effect() {
        CallError::Unsupported(format!(
            "method_failed_before_effect; operation_id={operation}"
        ))
    } else if error.is_unsupported() {
        CallError::Unsupported(format!("method not admitted; operation_id={operation}"))
    } else {
        CallError::OutcomeUnknown(format!(
            "operation_id={operation}; canonical runtime failed; do not retry automatically"
        ))
    }
}

struct PreparedExecutor {
    runtime: Arc<Runtime>,
    mount_caller: VerifiedCaller,
    call: PreparedCall,
}
impl BoundLocalCall for PreparedExecutor {
    fn operation_id(&self) -> uuid::Uuid {
        self.call.target.operation_id
    }
    fn call(
        self: Box<Self>,
        plugin: String,
        method: String,
        declaration: MethodDecl,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send>> {
        let bridge = match &self.call.completed {
            PreparedCompletion::Desktop(_, handle) => Some(handle.clone()),
            PreparedCompletion::Private(_) => None,
        };
        let mounted_desktop = bridge.is_some();
        let execute = async move {
            let Self {
                runtime,
                mount_caller,
                call,
            } = *self;
            let operation = call.target.operation_id;
            let checked: Result<(), RuntimeError> = async {
                mount_caller
                    .authority
                    .revalidate()
                    .await
                    .map_err(RuntimeError::from)?;
                call.caller
                    .authority
                    .revalidate()
                    .await
                    .map_err(RuntimeError::from)?;
                let (schema, actual) = runtime.pinned_method(&plugin, &method)?;
                if call.target.plugin_id != plugin
                    || call.target.method != method
                    || schema.schema_hash != call.target.schema_hash
                    || !same_declaration(&actual, &declaration)
                    || crate::core::BridgeCore::method_value_digest(&arguments)?
                        != call.target.arguments_digest
                {
                    return Err(RuntimeError::denied(
                        "prepared FD arguments/schema/target changed",
                    ));
                }
                Ok(())
            }
            .await;
            if let Err(error) = checked {
                call.state.abort_before_dispatch();
                let diagnostic = runtime_error(&error, operation);
                let _ = call.completed.send(Err(error.at_operation(operation)));
                return Err(diagnostic);
            }
            if call
                .state
                .0
                .compare_exchange(BOUND, EXECUTING, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                let error = RuntimeError::denied("prepared descriptor was aborted before dispatch")
                    .at_operation(operation);
                let diagnostic = runtime_error(&error, operation);
                let _ = call.completed.send(Err(error));
                return Err(diagnostic);
            }
            use op_plugins::state_plugins::tls::{LOGIN, PLUGIN_NAME};
            let completed = if (plugin.as_str(), method.as_str()) == (PLUGIN_NAME, LOGIN) {
                runtime.fuse_calls().tls_login
                    .invoke(call.caller, arguments, operation).await
            } else {
                runtime.call(call.caller, &plugin, &method, arguments, operation).await
            };
            match completed {
                Ok(completed) => {
                    if let Err(error) = runtime
                        .revalidate_result(&completed, &plugin, &method)
                        .await
                    {
                        let diagnostic = runtime_error(&error, operation);
                        let _ = call.completed.send(Err(error.at_operation(operation)));
                        return Err(diagnostic);
                    }
                    match serde_json::to_value(&completed.receipt) {
                        Ok(wire) => {
                            if !call.completed.send(Ok(completed)) && mounted_desktop {
                                return Err(CallError::OutcomeUnknown(format!(
                                    "operation_id={operation}; mounted completion was not confirmed"
                                )));
                            }
                            Ok(wire)
                        }
                        Err(_) => {
                            let error = RuntimeError::unknown(anyhow::anyhow!(
                                "original receipt encoding failed"
                            ))
                            .at_operation(operation);
                            let diagnostic = runtime_error(&error, operation);
                            let _ = call.completed.send(Err(error));
                            Err(diagnostic)
                        }
                    }
                }
                Err(error) => {
                    let diagnostic = runtime_error(&error, operation);
                    let _ = call.completed.send(Err(error));
                    Err(diagnostic)
                }
            }
        };
        match bridge {
            None => Box::pin(execute),
            Some(handle) => Box::pin(async move {
                handle.spawn(execute).await.map_err(|_| {
                    CallError::OutcomeUnknown("desktop execution owner ended".into())
                })?
            }),
        }
    }
}

/// Live bridge-hosted mounts. Dropping the guard detaches every mountpoint;
/// in-flight calls keep their outcome-unknown semantics in the daemon.
pub(crate) struct LocalMounts {
    mountpoints: Vec<PathBuf>,
    threads: Vec<std::thread::JoinHandle<()>>,
    calls: Arc<FuseCalls>,
    keys: Vec<uuid::Uuid>,
    /// Mounts added after startup by the reconciler, and the reconciler task.
    /// Dropping the startup guard stops the reconciler first, then detaches
    /// everything it mounted.
    late: Option<(tokio::task::JoinHandle<()>, Arc<Mutex<Vec<LocalMounts>>>)>,
}

impl LocalMounts {
    fn empty(calls: Arc<FuseCalls>) -> Self {
        Self {
            mountpoints: Vec::new(),
            threads: Vec::new(),
            calls,
            keys: Vec::new(),
            late: None,
        }
    }
}

impl Drop for LocalMounts {
    fn drop(&mut self) {
        if let Some((task, late)) = self.late.take() {
            task.abort();
            let late = late
                .lock()
                .map(|mut late| std::mem::take(&mut *late))
                .unwrap_or_default();
            drop(late);
        }
        for key in self.keys.drain(..) {
            self.calls.unregister(key);
        }
        for mountpoint in &self.mountpoints {
            // SAFETY: path is a live FUSE mountpoint owned by this guard.
            unsafe {
                libc::umount2(
                    std::ffi::CString::new(mountpoint.as_os_str().as_encoded_bytes())
                        .unwrap_or_default()
                        .as_ptr(),
                    libc::MNT_DETACH,
                );
            }
        }
        // A mount copied into another mount namespace keeps its connection open
        // after MNT_DETACH, so its serving thread may never end. Never let that
        // hold shutdown for more than a few seconds after calls drained; process
        // exit closes the remaining descriptors.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        for thread in self.threads.drain(..) {
            while !thread.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if thread.is_finished() {
                let _ = thread.join();
            } else {
                tracing::warn!(thread = ?thread.thread().name(),
                    "FUSE mount is still held by another mount namespace; leaving it to process exit");
            }
        }
    }
}

/// Resolve the runtime disk from the committed binding, never a request path.
/// A completed label-only rename retains its original disk source.
pub(crate) async fn runtime_directory(
    runtime: &Runtime,
    session: &str,
) -> Result<(String, String)> {
    let state = op_core::projection_shm::shm_state_dir();
    let catalog = runtime.catalog_dir().to_path_buf();
    let sleds = tokio::task::spawn_blocking(move ||
        crate::identity_receiver::committed_sessions_in(&catalog, &state)).await??;
    let sled = sleds.iter().find(|sled| sled.session_id == session)
        .context("identity container disappeared")?;
    let stored = sled.instance.as_ref().context("missing native runtime owner")?;
    let native = IncusRootRepairBackend::local();
    let (metadata, _) = native.instance(&stored.name).await?;
    let current = IncusPlugin::instance_from_native_metadata(metadata)?;
    ensure!(
        sled.active && sled.is_anchored()
            && current.name == stored.name
            && current.project.as_deref() == Some("default")
            && instance_uuid(&current)? == instance_uuid(stored)?
            && crate::identity_binding::identity_instance_matches(sled, &current),
        "runtime owner changed"
    );
    let disk = current.devices.iter().find(|d| d.name == "opdbus-run")
        .context("runtime device absent")?.device.to_incus_map();
    let key = |k: &str| disk.get(k).map(String::as_str);
    ensure!(
        key("type") == Some("disk") && key("path") == Some("/run/mounts/opdbus")
            && key("shift") == Some("true"),
        "unexpected runtime device"
    );
    let label = key("source").and_then(|path| path.strip_prefix("/run/opdbus/ct/"))
        .context("unexpected runtime root")?;
    if label != current.name {
        let same_disk = |instance: &IncusInstance| {
            instance.devices.iter().any(|d| d.name == "opdbus-run" && d.device.to_incus_map() == disk)
        };
        ensure!(
            label == crate::identity_binding::ORIGINAL_CHATBOT_RUNTIME
                && crate::identity_binding::configured_chatbot_instance_matches(sled, &current)
                && same_disk(stored),
            "runtime source differs from the committed configured-service disk"
        );
        let cozo = runtime.identity_store().clone();
        let sid = session.to_owned();
        let journal = tokio::task::spawn_blocking(move || cozo.read_container_rename(&sid))
            .await??.context("runtime source lacks its rename receipt")?;
        let pinned: IncusInstance = serde_json::from_str(&journal.native_after_json)?;
        ensure!(
            journal.committed_revision != 0
                && journal.request.old_name == label
                && journal.request.new_name == current.name
                && journal.request.native_uuid == instance_uuid(&current)?
                && same_disk(&pinned),
            "runtime source differs from its completed native rename"
        );
        // A native observation in this service identity's private scope also
        // covers legacy workloads that have no identity sled. Never inspect
        // another principal's projection to resolve this mount.
        let scope = crate::core::StateScope::Private {
            principal_id: op_identity::session::derive_principal_id(&sled.wireguard_pubkey),
            session_id: session.to_owned(),
        };
        let snapshot = runtime.core().committed_snapshot(
            &scope, "incus", &op_plugins::canonical::plugin_path("incus"),
        )?.context("service identity lacks a committed native inventory")?;
        ensure!(snapshot.event_id != 0, "native inventory has no durable event");
        let inventory: op_plugins::state_plugins::incus::IncusState =
            serde_json::from_value(snapshot.state)?;
        let mut owners = inventory.instances.iter().filter(|other| other.name == current.name);
        let owner = owners.next().context("renamed runtime owner absent from inventory")?;
        ensure!(owners.next().is_none() && instance_uuid(owner)? == journal.request.native_uuid
            && same_disk(owner), "committed native runtime owner changed");
        let competes = |other: &IncusInstance| {
            other.name == label || other.devices.iter().chain(&other.expanded_devices)
                .any(|d| d.device.to_incus_map().get("source") == disk.get("source"))
        };
        // Check both the native inventory and subsequent committed bindings.
        ensure!(
            !inventory.instances.iter().filter(|other| other.name != current.name).any(competes)
                && !sleds.iter().filter(|other| other.session_id != session)
                    .filter_map(|other| other.instance.as_ref()).any(competes),
            "another committed instance claims the retained runtime"
        );
    }
    Ok((current.name, label.to_owned()))
}

/// Build both mounts for one identity and serve them on dedicated threads.
/// Refuses (mounts nothing for that identity) when the container identity
/// cannot be derived, per requirements R3.4.
async fn start_identity_mounts(runtime: Arc<Runtime>, spec: &FuseMountSpec) -> Result<LocalMounts> {
    let catalog_dir = runtime.catalog_dir().to_path_buf();
    let state_dir = op_core::projection_shm::shm_state_dir();
    let (caller, binding, startup) = match resolve_mount_identity(&runtime, &state_dir, &spec.container).await {
        Ok((caller, binding)) => (caller, binding, None),
        Err(error) => {
            let (caller, binding, startup) = self_start::resolve(&runtime, &state_dir, &spec.container)
                .await.with_context(|| format!("{error:#}"))?;
            (caller, binding, Some(startup))
        }
    };
    let directory = if crate::identity_binding::control_plane_chatbot_session_id().as_deref()
        == Some(binding.session_id.as_str())
    {
        let (name, label) = runtime_directory(&runtime, &binding.session_id).await?;
        ensure!(name == binding.native_name, "runtime binding changed");
        label
    } else {
        binding.native_name.clone()
    };
    let owner = match spec.call_owner_uid {
        Some(uid) => uid,
        None if binding.init_pid != 0 => native_root_uid(binding.init_pid)?,
        None => {
            let native = IncusRootRepairBackend::local();
            let (metadata, _) = native.instance(&binding.native_name).await?;
            native_root_uid_from_idmap(&IncusPlugin::instance_from_native_metadata(metadata)?)?
        }
    };
    ensure!(startup.as_ref().is_none_or(|s| s.uid() == owner), "startup caller UID changed");
    let mut served = LocalMounts::empty(runtime.fuse_calls().clone());
    for (surface, mountpoint) in [
        (Surface::Our, spec.mount_3tched.clone()),
        (Surface::Binary, spec.mount_threetched.clone()),
    ] {
        ensure!(
            mountpoint.is_dir(),
            "mountpoint {} is not a directory",
            mountpoint.display()
        );
        let store_root = spec.store_root.clone();
        let container = spec.container.clone();
        let catalog = catalog_dir.clone();
        let state = PathBuf::from(&state_dir);
        let mount_key = uuid::Uuid::new_v4();
        let exec: Arc<dyn LocalExecutor> = Arc::new(FuseExecutor {
            runtime: runtime.clone(),
            startup: startup.clone(),
            caller: caller.clone(),
            mount: mount_key,
            handle: tokio::runtime::Handle::current(),
        });
        let uid = owner;
        let directory = directory.clone();
        let filesystem = tokio::task::spawn_blocking(move || -> Result<TypedFuse> {
            let store =
                ObjectStore::open(&store_root.join(format!("{}-{}", container, surface.as_str())))?;
            let mut snapshot =
                SourceCatalog::new(catalog.clone(), state.clone()).capture_schema_only()?;
            snapshot.objects.retain(|plugin, _| match surface {
                Surface::Our => !matches!(plugin.as_str(), "threetched" | "linux_desktop" | "media_player"),
                Surface::Binary => plugin == "threetched",
            });
            let view = store.capture_snapshot(snapshot, true)?;
            let mut filesystem = TypedFuse::local(
                store,
                ProjectionTarget::View(view.view_id),
                state,
                exec,
                surface,
            )?
            .with_call_owner_uid(uid)?
            .with_runtime_directory(directory)?
            .with_catalog_dir(catalog)?;
            if surface == Surface::Binary {
                let binary = std::env::var_os("THREETCHED_BIN")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        PathBuf::from("/usr/local/libexec/op-dbus/threetched/threetched")
                    });
                ensure!(
                    binary.is_file(),
                    "threetched surface binary is missing: {}",
                    binary.display()
                );
                let captured = _3tched_fs::threetched_surface::ThreetchedSurface::capture(&binary)?;
                filesystem.graft_threetched(captured)?;
            }
            Ok(filesystem)
        })
        .await??;
        let instance = uuid::Uuid::parse_str(
            filesystem
                .mount_instance_uuid()
                .context("native mount instance absent")?,
        )?;
        let point = mountpoint.clone();
        let thread = std::thread::Builder::new()
            .name(format!("fuse-{}-{}", spec.container, surface.as_str()))
            .spawn(move || {
                let options = vec![
                    fuser::MountOption::FSName(surface.mount_name().to_string()),
                    // fuser 0.16's direct mount(2) (the bridge runs as root)
                    // drops `Subtype` and mounts type `fuse`; the kernel takes
                    // `subtype=` as a mount option, so the mount is
                    // `fuse.3tchedFS`, as zcall and every probe require.
                    fuser::MountOption::CUSTOM("subtype=3tchedFS".to_string()),
                    fuser::MountOption::DefaultPermissions,
                    fuser::MountOption::NoDev,
                    fuser::MountOption::NoSuid,
                    fuser::MountOption::NoExec,
                    fuser::MountOption::NoAtime,
                    fuser::MountOption::RW,
                    fuser::MountOption::AllowOther,
                ];
                if let Err(error) = fuser::mount2(filesystem, &point, &options) {
                    tracing::error!(%error, mount = %point.display(), "bridge-hosted FUSE mount ended");
                }
            })
            .context("spawn bridge-hosted FUSE mount thread")?;
        served.mountpoints.push(mountpoint.clone());
        served.threads.push(thread);
        served.keys.push(mount_key);
        let (detached, detached_rx) = tokio::sync::watch::channel(false);
        runtime.fuse_calls().register(MountRecord {
            key: mount_key,
            instance,
            path: std::fs::canonicalize(mountpoint)?,
            surface,
            binding: binding.clone(),
            detached,
            startup: startup.as_ref().map(Arc::downgrade).unwrap_or_default(),
        })?;
        if surface == Surface::Our {
            watch_desktop_teardown(&runtime, &binding, &caller.principal_id, detached_rx)?;
        }
    }
    Ok(served)
}

// A pidfd transition wakes accounting for the authenticated mount's init.
fn watch_desktop_teardown(runtime: &Runtime, binding: &ContainerBinding, principal: &str,
    mut detached: tokio::sync::watch::Receiver<bool>) -> Result<()> {
    if runtime.desktop().is_none() || binding.init_pid == 0 { return Ok(()) }
    let init = crate::desktop_authority::pin_init(binding.init_pid)?;
    ensure!(read_start_ticks(binding.init_pid)? == binding.init_start_ticks
        && NamespaceIdentity::read(binding.init_pid, "pid")? == binding.init_pid_namespace,
        "container init changed before teardown watch");
    let owner = op_cozo_store::DesktopBinding {
        principal_id: principal.to_owned(), session_id: binding.session_id.clone(),
        session_genesis: binding.session_genesis.clone(), native_uuid: binding.native_uuid.clone(),
    };
    let lifetime = binding.desktop_init()?;
    let runtime = runtime.clone();
    tokio::spawn(async move {
        if let Err(error) = crate::runtime_desktop::reconcile_init(&runtime, owner.clone(), Some(lifetime)).await {
            tracing::debug!(%error, "mounted desktop reconciliation unavailable");
        }
        tokio::select! {
            biased;
            Ok(_) = init.readable() => {
                if let Err(error) = crate::runtime_desktop::reconcile_init(&runtime, owner, None).await {
                    tracing::warn!(%error, "desktop charge retained for kernel reconciliation");
                }
            }
            _ = detached.changed() => {}
        }
    });
    Ok(())
}

/// Mount every spec whose container is not yet served. Fault-isolating per
/// identity: a container that fails to resolve/mount is logged and mounts
/// nothing. `last_error` keeps a retried failure from logging every pass.
async fn mount_pending(
    runtime: &Arc<Runtime>,
    specs: &[FuseMountSpec],
    guard: &mut LocalMounts,
    points: &mut Vec<PathBuf>,
    served: &mut Vec<String>,
    last_error: &mut HashMap<String, String>,
) {
    for spec in specs {
        if served.contains(&spec.container) {
            continue;
        }
        let mut canonical = Vec::with_capacity(2);
        let mut invalid = false;
        for point in [&spec.mount_3tched, &spec.mount_threetched] {
            match std::fs::canonicalize(point) {
                Ok(point) => canonical.push(point),
                Err(error) => {
                    tracing::warn!(%error, container = %spec.container, mount = %point.display(), "bridge-hosted FUSE mountpoint unavailable; skipping identity");
                    invalid = true;
                    break;
                }
            }
        }
        if invalid {
            continue;
        }
        if canonical.iter().any(|point| {
            points
                .iter()
                .any(|old: &PathBuf| point.starts_with(old) || old.starts_with(point))
        }) {
            tracing::warn!(container = %spec.container, "bridge-hosted FUSE mount roots overlap an earlier identity; skipping identity");
            continue;
        }
        match start_identity_mounts(runtime.clone(), spec).await {
            Ok(mut mounted) => {
                points.extend(canonical);
                served.push(spec.container.clone());
                last_error.remove(&spec.container);
                guard.mountpoints.append(&mut mounted.mountpoints);
                guard.threads.append(&mut mounted.threads);
                guard.keys.append(&mut mounted.keys);
                tracing::info!(container = %spec.container, "bridge-hosted FUSE mounts serving");
            }
            Err(error) => {
                let text = format!("{error:#}");
                if last_error.get(&spec.container) != Some(&text) {
                    tracing::warn!(error = %text, container = %spec.container, "bridge-hosted FUSE mounts not started for identity; will retry");
                    last_error.insert(spec.container.clone(), text);
                }
            }
        }
    }
}

async fn current_specs(runtime: &Runtime, served: &[String]) -> Vec<FuseMountSpec> {
    let mut specs = match specs_from_env() {
        Ok(specs) => specs,
        Err(error) => {
            tracing::warn!(%error, "invalid OP_FUSE_LOCAL_MOUNTS; continuing with auto-enumerated mounts only");
            Vec::new()
        }
    };
    let catalog_dir = runtime.catalog_dir().to_path_buf();
    let state_dir = op_core::projection_shm::shm_state_dir();
    let served = served.to_owned();
    let discovered = tokio::task::spawn_blocking(move || auto_specs(&catalog_dir, &state_dir, &served)).await;
    let discovered = match discovered {
        Ok(Ok(discovered)) => discovered,
        Ok(Err(error)) => {
            tracing::warn!(%error, "FUSE auto-mount: committed sled enumeration failed");
            Vec::new()
        }
        Err(error) => {
            tracing::warn!(%error, "FUSE auto-mount: discovery worker failed");
            Vec::new()
        }
    };
    for auto in discovered {
        if !specs.iter().any(|spec| spec.container == auto.container) {
            specs.push(auto);
        }
    }
    if specs.len() > 64 {
        tracing::warn!(
            count = specs.len(),
            "mounted identity pair capacity exceeded; truncating"
        );
        specs.truncate(64);
    }
    specs
}

/// How often committed identities are rechecked for containers that were not
/// running (or not yet provisioned) at the previous pass.
const RECONCILE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

fn detach_owned_mount(path: &Path) {
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return;
    };
    // SAFETY: c_path is a valid NUL-terminated path for the duration of the call.
    unsafe {
        libc::umount2(c_path.as_ptr(), libc::MNT_DETACH);
    }
}

/// Current configured-chatbot binding: Running pin when the container is up,
/// otherwise the stopped lifecycle pin. Other identities are not resolved here.
async fn current_chatbot_binding(runtime: &Runtime) -> Result<Option<ContainerBinding>> {
    let Some(session) = crate::identity_binding::control_plane_chatbot_session_id() else {
        return Ok(None);
    };
    let state_dir = op_core::projection_shm::shm_state_dir();
    let sled = committed_sled(runtime.catalog_dir(), &state_dir, &session).await?;
    if !configured_chatbot_sled(&sled) {
        return Ok(None);
    }
    match container_binding(runtime.identity_store(), &sled).await {
        Ok(binding) => Ok(Some(binding)),
        Err(_) => Ok(Some(stopped_chatbot_binding(&sled).await?.0)),
    }
}

fn chatbot_mount_stale(served: &ContainerBinding, expected: &ContainerBinding) -> bool {
    served.native_name != expected.native_name || (served.init_pid == 0) != (expected.init_pid == 0)
}

/// Unmount the configured chatbot pair only when its served binding no longer
/// matches the current native status or committed name. Other identities stay.
async fn rebind_stale_chatbot_mounts(
    runtime: &Runtime,
    points: &mut Vec<PathBuf>,
    served: &mut Vec<String>,
) -> bool {
    let expected = match current_chatbot_binding(runtime).await {
        Ok(Some(binding)) => binding,
        Ok(None) => return false,
        Err(error) => {
            tracing::warn!(
                %error,
                "FUSE reconciler: configured chatbot binding unavailable; leaving mounts unchanged"
            );
            return false;
        }
    };
    let mounted = runtime.fuse_calls().mounts_for_session(&expected.session_id);
    if mounted.is_empty()
        || mounted
            .iter()
            .all(|mount| !chatbot_mount_stale(&mount.binding, &expected))
    {
        return false;
    }
    let old_names = detach_session_mounts(runtime, &expected.session_id, points, served);
    tracing::info!(
        from = %old_names.join(","),
        to = %expected.native_name,
        stopped = expected.init_pid == 0,
        "bridge-hosted FUSE remounting configured chatbot after status or name change"
    );
    true
}

/// Detach one identity's pair and forget it, so a later pass mounts it again.
/// Returns the container names the pair was served under.
fn detach_session_mounts(
    runtime: &Runtime,
    session_id: &str,
    points: &mut Vec<PathBuf>,
    served: &mut Vec<String>,
) -> Vec<String> {
    let removed = runtime.fuse_calls().unregister_session(session_id);
    let mut old_names = Vec::new();
    let mut old_paths = Vec::new();
    for mount in &removed {
        detach_owned_mount(&mount.path);
        if !old_names.contains(&mount.binding.native_name) {
            old_names.push(mount.binding.native_name.clone());
        }
        if !old_paths.contains(&mount.path) {
            old_paths.push(mount.path.clone());
        }
    }
    served.retain(|name| !old_names.contains(name));
    points.retain(|point| !old_paths.contains(point));
    old_names
}

/// Wait until one mounted container's init exits.
async fn mounted_init_exit(runtime: &Runtime) {
    let mut inits = Vec::new();
    for mount in runtime.fuse_calls().container_mounts() {
        if mount.binding.init_pid != 0
            && let Ok(init) = crate::desktop_authority::pin_init(mount.binding.init_pid)
            && mount.binding.init_is_live().is_ok()
        {
            inits.push(init);
        }
    }
    if inits.is_empty() {
        return std::future::pending().await;
    }
    let _ = futures::future::select_all(inits.iter().map(|init| Box::pin(init.readable()))).await;
}

/// Follow containers that runit starts and stops without `touch_session`.
///
/// A pair whose pinned init has exited is detached at once. The next start
/// then binds the plain directory and receives the new pair by propagation; a
/// container that binds the old pair instead can never see its replacement.
///
/// A pair mounted before its container started is start-only until the
/// lifecycle owner commits Running. When runit did the start, commit what
/// Incus reports from the sled volume, as startup does, and let the pair's own
/// startup authority adopt the live binding. `starting` holds the containers
/// seen running on the previous pass: a `touch_session` in flight commits its
/// own revision first.
async fn follow_container_lifecycle(
    runtime: &Runtime,
    points: &mut Vec<PathBuf>,
    served: &mut Vec<String>,
    starting: &mut Vec<String>,
) -> Result<bool> {
    let mut detached = false;
    let mut seen = Vec::new();
    let mut started = Vec::new();
    for mount in runtime.fuse_calls().container_mounts() {
        let binding = &mount.binding;
        if binding.init_pid != 0 {
            if crate::desktop_authority::init_ended(&binding.desktop_init()?)? {
                let names = detach_session_mounts(runtime, &binding.session_id, points, served);
                tracing::info!(container = %names.join(","), "bridge-hosted FUSE mounts detached: container stopped");
                detached = true;
            }
            continue;
        }
        let Some(startup) = mount.startup.upgrade() else { continue };
        let Ok((metadata, _)) = IncusRootRepairBackend::local().instance(&binding.native_name).await else {
            continue;
        };
        let current = IncusPlugin::instance_from_native_metadata(metadata)?;
        if current.status != "Running" || instance_uuid(&current)? != binding.native_uuid {
            continue;
        }
        if starting.contains(&binding.session_id) {
            started.push((binding.native_name.clone(), startup));
        }
        seen.push(binding.session_id.clone());
    }
    *starting = seen;
    if !started.is_empty() {
        if crate::runtime_identity_owner::adopt_identity_volumes(runtime.identity_store().clone()).await? > 0 {
            crate::runtime_identity::recover_startup(
                runtime.identity_store().clone(),
                runtime.catalog_dir().to_path_buf(),
            )
            .await?;
        }
        for (container, startup) in started {
            startup.revalidate().await?;
            tracing::info!(%container, live = startup.live.get().is_some(), "bridge-hosted FUSE mounts follow the started container");
        }
    }
    Ok(detached)
}

/// Start every bridge-hosted mount pair: explicit `OP_FUSE_LOCAL_MOUNTS`
/// specs plus auto-enumerated specs from committed sleds (explicit specs win
/// per container). Bootstrap calls this after `Runtime::open` has run
/// `adopt_identity_volumes`/`recover_startup`, so the committed projection is
/// already indexed. A reconciler then rechecks every `RECONCILE_INTERVAL`, so
/// a container started or provisioned after the bridge gets its mounts
/// without a bridge restart. The configured chatbot is remounted when its
/// native status or committed name no longer matches the served binding.
/// Every other container is followed by `follow_container_lifecycle`.
pub(crate) async fn start_local_mounts(runtime: Arc<Runtime>) -> Result<LocalMounts> {
    let mut guard = LocalMounts::empty(runtime.fuse_calls().clone());
    if local_mounts_disabled() {
        tracing::info!("bridge-hosted FUSE mounts disabled by OP_FUSE_LOCAL_MOUNTS");
        return Ok(guard);
    }
    let mut points = Vec::<PathBuf>::new();
    let mut served = Vec::<String>::new();
    let mut last_error = HashMap::<String, String>::new();
    let specs = current_specs(&runtime, &served).await;
    mount_pending(
        &runtime,
        &specs,
        &mut guard,
        &mut points,
        &mut served,
        &mut last_error,
    )
    .await;
    let late = Arc::new(Mutex::new(Vec::<LocalMounts>::new()));
    let task_late = late.clone();
    let task_runtime = runtime.clone();
    let task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(RECONCILE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        let mut starting = Vec::<String>::new();
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                () = mounted_init_exit(&task_runtime) => {}
            }
            let mut rebound = match follow_container_lifecycle(
                &task_runtime, &mut points, &mut served, &mut starting,
            )
            .await
            {
                Ok(detached) => detached,
                Err(error) => {
                    tracing::warn!(error = %format!("{error:#}"), "FUSE reconciler: container lifecycle not followed; will retry");
                    false
                }
            };
            let specs = current_specs(&task_runtime, &served).await;
            rebound |=
                rebind_stale_chatbot_mounts(&task_runtime, &mut points, &mut served).await;
            if !rebound && specs.iter().all(|spec| served.contains(&spec.container)) {
                continue;
            }
            let mut added = LocalMounts::empty(task_runtime.fuse_calls().clone());
            mount_pending(
                &task_runtime,
                &specs,
                &mut added,
                &mut points,
                &mut served,
                &mut last_error,
            )
            .await;
            if added.mountpoints.is_empty() {
                continue;
            }
            match task_late.lock() {
                Ok(mut late) => late.push(added),
                Err(_) => {
                    tracing::error!("bridge-hosted FUSE reconciler state poisoned; stopping");
                    return;
                }
            }
        }
    });
    guard.late = Some((task, late));
    Ok(guard)
}

pub(crate) async fn invoke_bound(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    target: CheckpointTarget,
    arguments: Value,
) -> Result<RuntimeResult, FuseInvocationFailure> {
    let operation = target.operation_id;
    let state = Arc::new(CallState(AtomicU8::new(REGISTERED)));
    let state_dir = op_core::projection_shm::shm_state_dir();
    let sled = committed_sled(runtime.catalog_dir(), &state_dir, &caller.session_id)
        .await
        .map_err(|_| invocation_failure(operation, &state))?;
    let plugin = target.plugin_id.clone();
    let method = target.method.clone();
    let binding = match container_binding(runtime.identity_store(), &sled).await {
        Ok(binding) => binding,
        Err(_)
            if configured_chatbot_sled(&sled)
                && stopped_lifecycle_method(&plugin, &method)
                && caller.session_id == sled.session_id =>
        {
            stopped_chatbot_binding(&sled)
                .await
                .map(|(binding, _)| binding)
                .map_err(|_| invocation_failure(operation, &state))?
        }
        Err(_) => return Err(invocation_failure(operation, &state)),
    };
    let identity = authored_identity(runtime.catalog_dir(), &state_dir, &caller.session_id)
        .await
        .map_err(|_| invocation_failure(operation, &state))?;
    if caller.claims() != identity.claims() || caller.session_genesis != binding.session_genesis {
        return Err(invocation_failure(operation, &state));
    }
    let mount = runtime
        .fuse_calls()
        .select(&binding)
        .map_err(|_| invocation_failure(operation, &state))?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let token = uuid::Uuid::new_v4();
    {
        let mut pending = runtime
            .fuse_calls()
            .pending
            .lock()
            .map_err(|_| invocation_failure(operation, &state))?;
        if pending.len() >= MAX_PREPARED_CALLS || pending.try_reserve(1).is_err() {
            return Err(invocation_failure(operation, &state));
        }
        pending.insert(
            token,
            PreparedCall {
                mount: mount.key,
                caller: caller.clone(),
                target: target.clone(),
                state: state.clone(),
                completed: PreparedCompletion::Private(sender),
            },
        );
    }
    let registration = Registration {
        calls: runtime.fuse_calls().clone(),
        token,
    };
    let io = tokio::task::spawn_blocking(move || -> Result<Value> {
        let namespace = _3tched_fs::mounted::MountedNamespace::open_for_identity_mode(
            &mount.path,
            _3tched_fs::mounted::IdentityMode::ContainerBound,
            None,
        )?;
        let path = format!(
            "plugins/{}/operations/{}/call",
            _3tched_fs::namespace::encode_component(&plugin),
            _3tched_fs::namespace::encode_component(&method)
        );
        namespace.invoke_bound(&path, arguments, token, operation, mount.instance)
    })
    .await;
    drop(registration);
    let wire = match io {
        Ok(Ok(wire)) => wire,
        // Never convert private completion into FD success. The atomic abort
        // also prevents a queued bound worker from starting after this failure.
        other => {
            let reason = match other {
                Ok(Err(error)) => format!("{error:#}"),
                Err(error) => error.to_string(),
                Ok(Ok(_)) => unreachable!("handled above"),
            };
            tracing::warn!(%operation, reason, "mounted call failed at its call file");
            return Err(invocation_failure(operation, &state));
        }
    };
    let completed = receiver
        .await
        .map_err(|_| invocation_failure(operation, &state))?
        .map_err(|error| FuseInvocationFailure {
            error,
            before_dispatch: state.abort_before_dispatch(),
        })?;
    let actual = serde_json::to_value(&completed.receipt)
        .map_err(|_| invocation_failure(operation, &state))?;
    if wire.get("result") != Some(&actual)
        || completed.receipt.operation_id != operation.to_string()
        || completed.receipt.plugin_id != target.plugin_id
        || completed.receipt.method != target.method
    {
        return Err(invocation_failure(operation, &state));
    }
    Ok(completed)
}

impl Runtime {
    /// Selection is only by actual committed native name/UUID, never a label,
    /// UID, credential/model session or caller-supplied identity metadata.
    pub(crate) async fn resolve_executor(
        &self,
        requestor: &VerifiedCaller,
        principal: &str,
        container: &str,
    ) -> Result<VerifiedCaller, RuntimeError> {
        requestor
            .authority
            .revalidate()
            .await
            .map_err(RuntimeError::from)?;
        let (mut caller, _) = resolve_container(
            self,
            &op_core::projection_shm::shm_state_dir(),
            container,
        )
        .await
        .map_err(|_| {
            RuntimeError::denied(
                "executor has no unique current committed native container binding",
            )
        })?;
        if caller.principal_id != principal {
            return Err(RuntimeError::denied(
                "approved executor principal differs from native container identity",
            ));
        }
        caller.require_delegated_checkpoint();
        Ok(caller)
    }
}

/// The sealed catalog and the mount carry the same declaration as two
/// structs; compare every field, the side effect through its serialized form.
fn same_declaration(sealed: &op_state_store::MethodDecl, mounted: &MethodDecl) -> bool {
    match (serde_json::to_value(sealed), serde_json::to_value(mounted)) {
        (Ok(sealed), Ok(mounted)) => sealed == mounted,
        _ => false,
    }
}

fn same_duplex_declaration(
    sealed: &op_state_store::DuplexStreamDecl,
    mounted: &DuplexStreamDecl,
) -> bool {
    match (serde_json::to_value(sealed), serde_json::to_value(mounted)) {
        (Ok(sealed), Ok(mounted)) => sealed == mounted,
        _ => false,
    }
}
