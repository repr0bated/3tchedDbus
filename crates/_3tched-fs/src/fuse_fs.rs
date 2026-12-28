use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
#[cfg(test)]
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, UNIX_EPOCH};

use crate::dispatch::{self, CallReceipt, CallError};
use crate::fuse_buffers as buffers;
#[cfg(test)]
use crate::fuse_process as process;
use crate::namespace::{MountIdentity, Namespace, Node, NodeKind, ProjectionTarget};
use crate::store::{ObjectStore, StageConflict};
use crate::threetched_surface::ThreetchedSurface;
use buffers::{Budget, Buffer, Charge, DOCUMENT_LIMIT, HANDLE_LIMIT, INPUT_LIMIT, TOTAL_LIMIT};
use fuser::{
    FileAttr, FileType, Filesystem, KernelConfig, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyIoctl, ReplyOpen, ReplyPoll, ReplyWrite, Request, TimeOrNow,
};
use libc::{EACCES, EAGAIN, EBADF, EBUSY, EINVAL, EIO, EISDIR, ENOENT, EROFS, ESTALE};
use parking_lot::Mutex;
use serde_json::Value;

#[path = "fuse_publication.rs"]
mod publication_files;
#[path = "fuse_duplex.rs"]
mod duplex_files;
#[path = "fuse_desktop.rs"]
mod desktop_files;
pub use desktop_files::{DesktopExchange, DesktopRequest};

const TTL: Duration = Duration::ZERO;
const JOB_LIMIT: usize = 4;
const WAITER_LIMIT: usize = 32;
enum PendingReply {
    Fuse(ReplyEmpty),
    #[cfg(test)]
    Test(std::sync::mpsc::Sender<i32>),
}
impl PendingReply {
    fn ok(self) {
        self.finish(Ok(()));
    }
    fn error(self, errno: i32) {
        self.finish(Err(errno));
    }
    fn finish(self, result: Result<(), i32>) {
        match self {
            Self::Fuse(reply) => match result {
                Ok(()) => reply.ok(),
                Err(errno) => reply.error(errno),
            },
            #[cfg(test)]
            Self::Test(sender) => {
                let _ = sender.send(result.err().unwrap_or(0));
            }
        }
    }
}
type Completion = Option<Result<Buffer, (i32, Buffer)>>;

struct TargetGuard(Arc<AtomicBool>);
impl Drop for TargetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
struct OpenFile {
    /// Descriptor and access are pinned at open, independently of refresh.
    node: Node,
    uid: u32,
    access: i32,
    bytes: Buffer,
    dirty: bool,
    running: bool,
    completed: Completion,
    fallback: Option<Buffer>,
    admission_fallback: Option<Buffer>,
    /// Pin the captured upstream declaration and executable selection at open.
    surface: Option<Arc<ThreetchedSurface>>,
    waiters: Vec<PendingReply>,
    _target_guard: Option<TargetGuard>,
    bound_call: Option<Box<dyn BoundLocalCall>>,
    desktop: Option<DesktopExchange>,
    /// The operation this descriptor submitted, fixed before dispatch so a
    /// read while it runs can name it to the hosting executor.
    operation: Option<uuid::Uuid>,
    /// When a read of progress or of the receipt last passed the current-grant check.
    progress_authorized: Option<std::time::Instant>,
    /// A bus-routed call's live progress, read from the bridge by its worker.
    live: Option<Arc<dispatch::LiveProgress>>,
    _slot: Charge,
}
impl OpenFile {
    fn desktop_open(&self) -> bool {
        matches!(&self.node.kind, NodeKind::CallFile { plugin_id, method }
            if dispatch::desktop_open(plugin_id, method))
    }

    fn check(&self, ino: u64, uid: u32, write: bool) -> Result<(), i32> {
        if self.node.ino != ino {
            return Err(EBADF);
        }
        if self.uid != uid {
            return Err(EACCES);
        }
        if write && self.access == libc::O_RDONLY || !write && self.access == libc::O_WRONLY {
            return Err(EBADF);
        }
        if self.running {
            return Err(EAGAIN);
        }
        if write && self.completed.is_some() {
            return Err(EINVAL);
        }
        if write && self.desktop_open()
            && (self.bound_call.is_none() || !self.desktop.as_ref().is_some_and(DesktopExchange::writable))
        {
            return Err(EACCES);
        }
        Ok(())
    }
    fn readable_bytes(&self) -> &[u8] {
        if matches!(self.node.kind, NodeKind::CallFile { .. }) {
            match &self.completed {
                Some(Ok(bytes)) | Some(Err((_, bytes))) => &bytes.bytes,
                None => &[],
            }
        } else {
            &self.bytes.bytes
        }
    }
    fn limit(&self) -> usize {
        if matches!(self.node.kind, NodeKind::CallFile { .. }) {
            INPUT_LIMIT
        } else {
            DOCUMENT_LIMIT
        }
    }
}
struct OpenDirectory {
    ino: u64,
    uid: u32,
    entries: Vec<(u64, FileType, OsString)>,
    _bytes: Charge,
    _slot: Charge,
}

/// Linux _IOW('3', 0x41, [u8;16]): a descriptor-local opaque host binding,
/// never operation arguments, identity or a reusable authorization token.
pub const BIND_CALL_IOCTL: u32 = (1 << 30) | (16 << 16) | ((b'3' as u32) << 8) | 0x41;
/// Linux _IO('3', 0x42): the caller asks the operation running on this
/// descriptor to stop. Only the opener may ask, only while the call runs, and
/// only a hosted executor that can cancel that operation answers success;
/// every other case is an error and the call runs on unchanged.
pub const CANCEL_CALL_IOCTL: u32 = ((b'3' as u32) << 8) | 0x42;
/// Linux _IO('3', 0x44): close only the descriptor's client-to-service half.
pub const SHUT_WR_STREAM_IOCTL: u32 = ((b'3' as u32) << 8) | 0x44;
/// Linux _IO('3', 0x45): abort both halves of this descriptor's stream.
pub const ABORT_STREAM_IOCTL: u32 = ((b'3' as u32) << 8) | 0x45;

/// A subscription is scoped to one open file description. Its identifier
/// correlates subsequent opens and never establishes caller authority.
#[derive(Clone, Copy)]
pub enum DuplexOpen {
    Subscribe(uuid::Uuid),
    Claim(uuid::Uuid),
}

/// In-process method executor injected by the process hosting this mount.
///
/// The container is the identity: an implementation pins exactly one
/// container-derived verified caller at mount construction (native instance
/// binding + committed sled, resolved by the host process), revalidates that
/// binding on every call, and performs grant authorization itself. It returns
/// the `MethodExecutionReceipt` JSON the socket transports carry, so receipt
/// validation in the mount is identical for every transport. Implementations
/// must be callable from the bounded worker threads, never from a FUSE
/// callback on the serialized mount loop.
pub trait LocalExecutor: Send + Sync {
    fn publication<'a>(&'a self, _catalog: &'a str, _generation: u64) -> crate::publication::Pending<'a, Box<dyn crate::publication::Source>> {
        Box::pin(async { Err(EACCES) })
    }
    /// Consume a host-private token into this exact, still-empty descriptor.
    /// Non-hosted transports have no prepared-call authority.
    fn bind_call(
        &self,
        _token: uuid::Uuid,
        _plugin: &str,
        _method: &str,
        _schema_hash: &str,
        _declaration: &crate::model::MethodDecl,
    ) -> Result<Box<dyn BoundLocalCall>, CallError> {
        Err(CallError::Refused(
            "prepared descriptor binding is unavailable".into(),
        ))
    }
    /// Accept the next already-admitted transport for this exact mounted
    /// identity and sealed stream declaration.  The peer identity is fixed by
    /// the mount; neither the opener nor the byte stream supplies one.  The
    /// implementation must revalidate after any wait and immediately before
    /// returning the endpoint.
    fn accept_duplex<'a>(
        &'a self,
        _plugin: &'a str,
        _stream: &'a str,
        _schema_hash: &'a str,
        _declaration: &'a crate::model::DuplexStreamDecl,
        _open: DuplexOpen,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<Box<dyn BoundDuplexStream>, CallError>> + Send + 'a>,
    > {
        Box::pin(async {
            Err(CallError::Refused(
                "duplex stream acceptance is unavailable".into(),
            ))
        })
    }
    /// Revalidate the exact identity, sealed declaration and capability before
    /// every descriptor operation.  Admission is not cached by the stream.
    fn authorize_duplex(
        &self,
        _plugin: &str,
        _stream: &str,
        declaration: &crate::model::DuplexStreamDecl,
    ) -> Result<(), CallError> {
        Err(CallError::Refused(format!(
            "current authorizer missing; required_capability={}",
            declaration.required_capability
        )))
    }
    /// The same decision for a read, write, poll or stat on a descriptor that
    /// `accept_duplex` admitted. An implementation may skip only a proof that
    /// its still-pinned container process makes redundant.
    fn authorize_duplex_io(
        &self,
        plugin: &str,
        stream: &str,
        declaration: &crate::model::DuplexStreamDecl,
    ) -> Result<(), CallError> {
        self.authorize_duplex(plugin, stream, declaration)
    }
    /// Current exact capability preflight. Implementations share their existing
    /// protected authority owner; no arguments or cached admission token.
    fn authorize(
        &self,
        _plugin: &str,
        _method: &str,
        declaration: &crate::model::MethodDecl,
    ) -> Result<(), CallError> {
        Err(CallError::Refused(format!(
            "current authorizer missing; required_capability={}",
            declaration
                .required_capability
                .as_deref()
                .unwrap_or("<undeclared>")
        )))
    }
    fn call<'a>(
        &'a self,
        plugin_id: &'a str,
        method_name: &'a str,
        method: &'a crate::model::MethodDecl,
        arguments: Value,
        operation_id: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send + 'a>>;
    /// What this operation has produced so far, while it still runs: one JSON
    /// document the method publishes for its own caller (for example the
    /// tokens of a model reply). `None` when it publishes nothing. Called on
    /// the serialized mount loop, so it must only copy a buffer.
    fn progress(&self, _operation_id: uuid::Uuid) -> Option<Vec<u8>> {
        None
    }
    /// Ask a running operation to stop, for the caller that started it on this
    /// descriptor. Called on the serialized mount loop, so it must only signal.
    fn cancel(&self, _operation_id: uuid::Uuid) -> Result<(), CallError> {
        Err(CallError::Unsupported(
            "this operation cannot be cancelled".into(),
        ))
    }
    /// Park one settings ioctl until this mount's host call names its target.
    /// The default answers the ioctl; a hosted mount takes ownership of it.
    fn arm_settings(&self, _fh: u64, _pid: u32, reply: ReplyIoctl) -> bool {
        reply.error(libc::ENOTTY);
        false
    }
    fn bind_settings(&self, _fh: u64, _operation: uuid::Uuid) {}
    fn finish_settings(&self, _fh: u64, _pid: u32, _data: &[u8]) -> bool { false }
    /// A verified door reports that one generation ended while no viewer is attached.
    fn report_exit(&self, _pid: u32, _generation: &[u8]) -> bool { false }
}

/// One accepted raw byte transport.  Implementations are nonblocking: a lack
/// of readiness is `WouldBlock`, and `poll` arranges a one-shot kernel wake.
pub trait BoundDuplexStream: Send + Sync {
    /// Read public TLS selections through the existing mounted operation
    /// using this connection's authority and the call file's operation id.
    fn read_tls(
        &self,
        _info: crate::mounted::NegotiatedTls,
        _operation: uuid::Uuid,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send + '_>> {
        Box::pin(async { Err(CallError::Refused("live TLS stream required".into())) })
    }

    /// Name this connection to a confirmations publication. Only a browser
    /// connection that can later carry the decision answers.
    fn confirmation_carrier(
        &self,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<crate::publication::CarrierRef, CallError>> + Send + '_>> {
        Box::pin(async { Err(CallError::Refused("live browser carrier required".into())) })
    }

    /// Submit one human proposal decision under this connection's authority
    /// and the call file's operation ID.
    fn decide_ui_proposal(
        &self,
        _arguments: Value,
        _operation: uuid::Uuid,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send + '_>> {
        Box::pin(async { Err(CallError::Refused("live browser carrier required".into())) })
    }

    /// One Linux provider attachment step under this connection's authority
    /// and the call file's operation ID.
    fn attach_provider(
        &self,
        _method: String,
        _arguments: Value,
        _operation: uuid::Uuid,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send + '_>> {
        Box::pin(async { Err(CallError::Refused("live provider carrier required".into())) })
    }

    /// Bind an empty desktop operation to this stream. Only a hosted
    /// browser endpoint can supply the corresponding prepared executor.
    fn prepare_desktop(
        &self,
        _instance: uuid::Uuid,
        _schema_hash: &str,
        _declaration: &crate::model::MethodDecl,
        _exchange: DesktopExchange,
    ) -> Result<Box<dyn BoundLocalCall>, CallError> {
        Err(CallError::Unsupported("no mounted desktop binding".into()))
    }
    /// Fail closed when the transport has learned that its bound route or
    /// authority ended. Local executors perform their exact grant check next
    /// to this hook; remote transports revalidate at the bridge on every RPC.
    fn authorize(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn read(&self, output: &mut [u8]) -> std::io::Result<usize>;
    fn write(&self, input: &[u8]) -> std::io::Result<usize>;
    fn shutdown_write(&self) -> std::io::Result<()>;
    fn abort(&self);
    fn poll(
        &self,
        events: u32,
        handle: Option<fuser::PollHandle>,
    ) -> std::io::Result<u32>;
}

/// A prepared operation can be moved to one worker, never cloned or rebound.
pub trait BoundLocalCall: Send {
    fn operation_id(&self) -> uuid::Uuid;
    fn call(
        self: Box<Self>,
        plugin: String,
        method: String,
        declaration: crate::model::MethodDecl,
        arguments: Value,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send>>;
}

#[derive(Clone)]
pub enum CallRoute {
    /// Dispatch over the shared plugins bus at `address`. An empty session
    /// binds the calling container; a named session is host-root only.
    Bus {
        address: String,
        session: String,
    },
    /// Dispatch in-process through the hosting executor; no socket is opened.
    Local(Arc<dyn LocalExecutor>),
}

pub struct TypedFuse {
    store: ObjectStore,
    namespace: Namespace,
    open_files: HashMap<u64, Arc<Mutex<OpenFile>>>,
    publications: publication_files::Files,
    duplex: duplex_files::Files,
    desktop_guards: HashMap<u64, desktop_files::Guard>,
    directories: HashMap<u64, OpenDirectory>,
    next_fh: u64,
    uid: u32,
    gid: u32,
    call_owner_uid: u32,
    /// Only the call owner (and root) may enter the mount: its root directory
    /// is the owner's alone. Set for a container-bound mount delegated to one
    /// local account.
    private_owner: bool,
    route: Option<CallRoute>,
    budget: Arc<Budget>,
    slots: Arc<Budget>,
    jobs: Arc<Budget>,
    target_guards: HashMap<(String, String), std::sync::Weak<AtomicBool>>,
    cancelled: Arc<AtomicBool>,
}
impl TypedFuse {
    pub fn new(store: ObjectStore, target: ProjectionTarget) -> anyhow::Result<Self> {
        let namespace = Namespace::build(&store, target, None)?;
        Self::from_parts(store, namespace, None)
    }
    pub fn with_state_dir(
        store: ObjectStore,
        target: ProjectionTarget,
        state_dir: PathBuf,
    ) -> anyhow::Result<Self> {
        let namespace = Namespace::build(&store, target, Some(&state_dir))?;
        Self::from_parts(store, namespace, None)
    }
    pub fn callable(
        store: ObjectStore,
        target: ProjectionTarget,
        state_dir: PathBuf,
        route: CallRoute,
    ) -> anyhow::Result<Self> {
        let namespace = Namespace::build_callable(&store, target, &state_dir)?;
        Self::from_parts(store, namespace, Some(route))
    }
    pub fn callable_as(
        store: ObjectStore,
        target: ProjectionTarget,
        state_dir: PathBuf,
        route: CallRoute,
        surface: crate::namespace::Surface,
    ) -> anyhow::Result<Self> {
        let namespace = Namespace::build_callable_as(&store, target, &state_dir, surface)?;
        Self::from_parts(store, namespace, Some(route))
    }
    /// Mount bound in-process to one container identity through `executor`.
    /// The hosting process derives and pins that identity (the container is
    /// the identity); this mount holds no credential and opens no socket.
    pub fn local(
        store: ObjectStore,
        target: ProjectionTarget,
        state_dir: PathBuf,
        executor: Arc<dyn LocalExecutor>,
        surface: crate::namespace::Surface,
    ) -> anyhow::Result<Self> {
        let namespace = Namespace::build_callable_as(&store, target, &state_dir, surface)?;
        Self::from_parts(store, namespace, Some(CallRoute::Local(executor)))
    }
    pub fn with_state_dir_as(
        store: ObjectStore,
        target: ProjectionTarget,
        state_dir: PathBuf,
        surface: crate::namespace::Surface,
    ) -> anyhow::Result<Self> {
        let namespace = Namespace::build_as(&store, target, Some(&state_dir), surface)?;
        Self::from_parts(store, namespace, None)
    }
    pub fn new_as(
        store: ObjectStore,
        target: ProjectionTarget,
        surface: crate::namespace::Surface,
    ) -> anyhow::Result<Self> {
        let namespace = Namespace::build_as(&store, target, None, surface)?;
        Self::from_parts(store, namespace, None)
    }
    fn from_parts(
        store: ObjectStore,
        mut namespace: Namespace,
        route: Option<CallRoute>,
    ) -> anyhow::Result<Self> {
        let identity = match &route {
            Some(CallRoute::Bus { session, .. }) if !session.is_empty() => {
                MountIdentity::HostSession {
                    session: session.clone(),
                }
            }
            Some(CallRoute::Bus { .. }) => MountIdentity::GuestKernel,
            Some(CallRoute::Local(_)) => MountIdentity::ContainerBound,
            None => MountIdentity::Unbound,
        };
        namespace.declare_mount_mode(identity, Some(&uuid::Uuid::new_v4().to_string()))?;
        let uid = unsafe { libc::getuid() };
        namespace.declare_local_owner(uid, None);
        Ok(Self {
            store,
            namespace,
            open_files: HashMap::new(),
            publications: publication_files::Files::new(),
            duplex: duplex_files::Files::new(),
            desktop_guards: HashMap::new(),
            directories: HashMap::new(),
            next_fh: 1,
            uid,
            gid: unsafe { libc::getgid() },
            call_owner_uid: uid,
            private_owner: false,
            route,
            budget: Arc::new(Budget::default()),
            slots: Arc::new(Budget::default()),
            jobs: Arc::new(Budget::default()),
            target_guards: HashMap::new(),
            cancelled: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn mount_instance_uuid(&self) -> Option<&str> {
        self.namespace.instance_uuid.as_deref()
    }
    pub fn set_surface(&mut self, surface: crate::namespace::Surface) {
        self.namespace.surface = surface;
    }

    pub fn graft_threetched(&mut self, surface: ThreetchedSurface) -> anyhow::Result<()> {
        self.namespace.graft_threetched(surface)?;
        Ok(())
    }
    /// Rebuild the threetched surface from the capture sealed at reseal (the
    /// pinned `threetched` object's `example.surface`), never by running the
    /// binary. `from_snapshot` refuses a runtime binary that differs from the seal.
    pub fn graft_sealed_threetched(&mut self, binary: &std::path::Path) -> anyhow::Result<()> {
        use anyhow::Context as _;
        let view_id = match &self.namespace.target {
            ProjectionTarget::View(id) => id.clone(),
            ProjectionTarget::Workspace(id) => self.store.read_workspace(id)?.base_view,
        };
        let view = self.store.read_view(&view_id)?;
        let object = self.store.object_for_view(&view, "threetched")?;
        let surface = object
            .schema
            .example
            .as_ref()
            .and_then(|example| example.get("surface"))
            .context("sealed threetched object carries no captured surface")?;
        let snapshot: crate::threetched_surface::SurfaceSnapshot =
            serde_json::from_value(surface.clone())
                .context("sealed threetched surface snapshot is invalid")?;
        self.graft_threetched(ThreetchedSurface::from_snapshot(binary, &snapshot)?)
    }
    pub fn with_catalog_dir(mut self, catalog: PathBuf) -> anyhow::Result<Self> {
        self.namespace.declare_catalog_dir(&catalog)?;
        // Catalog declaration does not require eager SHM discovery.
        Ok(self)
    }
    pub fn with_call_owner_uid(mut self, uid: u32) -> anyhow::Result<Self> {
        anyhow::ensure!(
            self.uid == 0 || uid == self.uid,
            "only a root mount daemon can assign a different local caller UID"
        );
        self.call_owner_uid = uid;
        self.namespace
            .declare_local_owner(uid, (self.uid != uid).then_some(self.uid));
        Ok(self)
    }
    /// Delegates a container-bound mount to one local account. The hosting
    /// process holds the identity and shares its own authority with that
    /// account alone: the account owns the call files, and the root
    /// directory admits only it, so nobody else on the machine can read the
    /// mount or call through it. Any other route keeps the root-only rule of
    /// `with_call_owner_uid`.
    pub fn with_private_owner(mut self, uid: u32) -> anyhow::Result<Self> {
        anyhow::ensure!(
            matches!(self.route, Some(CallRoute::Local(_))),
            "only a container-bound mount can be delegated to one local owner"
        );
        anyhow::ensure!(uid != 0, "a delegated mount's owner cannot be root");
        self.call_owner_uid = uid;
        self.private_owner = true;
        self.namespace
            .declare_local_owner(uid, (self.uid != uid).then_some(self.uid));
        Ok(self)
    }
    /// Publish only a single host runtime directory component on a bound view.
    pub fn with_runtime_directory(mut self, name: String) -> anyhow::Result<Self> {
        anyhow::ensure!(
            matches!(self.namespace.mount_identity, MountIdentity::ContainerBound)
                && !name.is_empty() && name.len() <= 63
                && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
            "invalid bound runtime directory"
        );
        self.namespace.runtime_directory = Some(name);
        Ok(self)
    }

    fn caller_allowed(&self, uid: u32) -> bool {
        uid == self.uid || uid == self.call_owner_uid
    }
    #[cfg(test)]
    fn refresh_namespace(&mut self) -> anyhow::Result<()> {
        self.namespace = self.namespace.refresh(&self.store)?;
        Ok(())
    }
    fn next_handle(&mut self) -> u64 {
        let fh = self.next_fh;
        self.next_fh = self.next_fh.wrapping_add(1).max(1);
        fh
    }
    /// Never fall back to inode lookup: the same call inode supports both
    /// ordinary data descriptions and guards with no data-plane rights.
    fn data_access(
        &self, ino: u64, fh: u64, uid: u32, write: bool,
    ) -> Result<parking_lot::MutexGuard<'_, OpenFile>, i32> {
        let handle = self.open_files.get(&fh).ok_or(EBADF)?.lock();
        match handle.check(ino, uid, write) {
            // The one readable running descriptor exposes live progress.
            Err(EAGAIN) if !write && matches!(handle.node.kind, NodeKind::CallFile { .. }) => {}
            Err(error) => return Err(error),
            Ok(()) => {}
        }
        Ok(handle)
    }

    fn node_bytes(&self, node: &Node) -> Result<Buffer, i32> {
        Buffer::load(&self.budget, || {
            self.namespace.file_bytes(&self.store, node)
        })
    }
    fn attr(&self, node: &Node, size: Option<u64>) -> Result<FileAttr, i32> {
        let (kind, size, perm, nlink) = match &node.kind {
            NodeKind::Directory if self.private_owner && node.ino == crate::namespace::ROOT_INO => {
                (FileType::Directory, 0, 0o500, 2)
            }
            NodeKind::Directory => (FileType::Directory, 0, 0o555, 2),
            NodeKind::File(crate::namespace::FileSource::Publications) => (FileType::RegularFile, 0, 0o400, 1),
            NodeKind::File(_) | NodeKind::LiveFile { .. } => (
                FileType::RegularFile,
                match size {
                    Some(size) => size,
                    None => self.node_bytes(node)?.bytes.len() as u64,
                },
                if node.write_target.is_some() {
                    0o600
                } else {
                    0o444
                },
                1,
            ),
            NodeKind::Symlink(target) => (FileType::Symlink, target.len() as u64, 0o777, 1),
            NodeKind::CallFile { .. } => (FileType::RegularFile, size.unwrap_or(0), 0o600, 1),
            NodeKind::DuplexStream { .. } => {
                (FileType::RegularFile, 0, 0o600, 1)
            }
        };
        Ok(FileAttr {
            ino: node.ino,
            size,
            blocks: size.div_ceil(512),
            atime: UNIX_EPOCH,
            mtime: UNIX_EPOCH,
            ctime: UNIX_EPOCH,
            crtime: UNIX_EPOCH,
            kind,
            perm,
            nlink,
            uid: if node_writable(node)
                || self.is_publication(node.ino)
                || (self.private_owner && node.ino == crate::namespace::ROOT_INO)
            {
                self.call_owner_uid
            } else {
                self.uid
            },
            gid: self.gid,
            rdev: 0,
            flags: 0,
            blksize: 4096,
        })
    }
    fn open_handle(&mut self, ino: u64, flags: i32, uid: u32) -> Result<u64, i32> {
        self.namespace
            .refresh_for_inode(&self.store, ino)
            .map_err(|_| EIO)?;
        let node = self.namespace.node(ino).ok_or(ENOENT)?.clone();
        let access = flags & libc::O_ACCMODE;
        if ![libc::O_RDONLY, libc::O_WRONLY, libc::O_RDWR].contains(&access) {
            return Err(EINVAL);
        }
        let write = access != libc::O_RDONLY;
        if write && !node_writable(&node) {
            return Err(EROFS);
        }
        if node_writable(&node) && !self.caller_allowed(uid) {
            return Err(EACCES);
        }
        if write {
            authorize_node(
                &self.store,
                &self.namespace.target,
                self.route.as_ref(),
                &node,
            )
            .map_err(|_| EACCES)?;
        }
        let slot = self.slots.take(1, HANDLE_LIMIT)?;
        let guard = if write {
            if let Some(target) = &node.write_target {
                // One writer per workspace object; sibling fields share the CAS.
                let key = (target.workspace_id.clone(), target.plugin_id.clone());
                self.target_guards.retain(|_, weak| weak.strong_count() > 0);
                let held = self
                    .target_guards
                    .get(&key)
                    .and_then(std::sync::Weak::upgrade)
                    .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
                held.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .map_err(|_| EBUSY)?;
                self.target_guards.insert(key, Arc::downgrade(&held));
                Some(TargetGuard(held))
            } else {
                None
            }
        } else {
            None
        };
        let mut bytes = match &node.kind {
            NodeKind::File(_) | NodeKind::LiveFile { .. } => self.node_bytes(&node)?,
            NodeKind::CallFile { .. } => Buffer::empty(&self.budget),
            NodeKind::DuplexStream { .. } => return Err(EINVAL),
            NodeKind::Directory => return Err(EISDIR),
            NodeKind::Symlink(_) => return Err(EINVAL),
        };
        if write && flags & libc::O_TRUNC != 0 {
            bytes.resize(0, DOCUMENT_LIMIT)?;
        }
        let dirty =
            write && flags & libc::O_TRUNC != 0 && !matches!(node.kind, NodeKind::CallFile { .. });
        let fallback = if let NodeKind::CallFile { plugin_id, method } = &node.kind {
            Some(Buffer::load_limited(&self.budget, 512, || {
                crate::store::render_document(
                    &serde_json::json!({"plugin":plugin_id,"method":method,"stage":"outcome_unknown","error":"terminal diagnostic unavailable; do not retry automatically"}),
                )
            })?)
        } else {
            None
        };
        let admission_fallback = if let NodeKind::CallFile { plugin_id, method } = &node.kind {
            Some(Buffer::load_limited(&self.budget, 512, || {
                crate::store::render_document(
                    &serde_json::json!({"plugin":plugin_id,"method":method,"stage":"admission","error":"operation was not dispatched; reopen explicitly to make a new attempt"}),
                )
            })?)
        } else {
            None
        };
        let surface = match &node.kind {
            NodeKind::CallFile { plugin_id, .. } if plugin_id == "threetched" => {
                self.namespace.threetched_surface.clone()
            }
            _ => None,
        };
        let fh = self.next_handle();
        self.open_files.insert(
            fh,
            Arc::new(Mutex::new(OpenFile {
                node,
                uid,
                access,
                bytes,
                dirty,
                bound_call: None,
                desktop: None,
                operation: None,
                progress_authorized: None,
                live: None,
                running: false,
                completed: None,
                fallback,
                admission_fallback,
                surface,
                waiters: Vec::new(),
                _target_guard: guard,
                _slot: slot,
            })),
        );
        Ok(fh)
    }
    /// Enqueue the reply, launch at most four bounded jobs, then immediately
    /// return to the FUSE loop. Kernel release uses pinned FH/inode, not its unset UID.
    fn submit(&mut self, ino: u64, fh: u64, uid: u32, reply: PendingReply, release: bool) {
        let Some(state) = self.open_files.get(&fh).cloned() else {
            reply.error(EBADF);
            return;
        };
        let mut handle = state.lock();
        if handle.node.ino != ino || (!release && handle.uid != uid) {
            reply.error(EACCES);
            return;
        }
        if release {
            self.open_files.remove(&fh);
            if let Some(exchange) = &handle.desktop {
                exchange.abandon();
            }
        }
        if let Some(completed) = &handle.completed {
            reply_result(
                reply,
                completed.as_ref().map(|_| ()).map_err(|(errno, _)| *errno),
            );
            return;
        }
        if handle.running {
            if handle.waiters.len() >= WAITER_LIMIT {
                reply.error(EBUSY);
            } else {
                handle.waiters.push(reply);
            }
            return;
        }
        if !handle.dirty {
            reply.ok();
            return;
        }
        if handle.desktop_open() && !handle.desktop.as_ref().is_some_and(DesktopExchange::writable) {
            handle.dirty = false;
            handle.bytes = Buffer::empty(&self.budget);
            reply.error(EACCES);
            return;
        }
        if let Err(error) = authorize_node(
            &self.store,
            &self.namespace.target,
            self.route.as_ref(),
            &handle.node,
        ) {
            handle.dirty = false;
            handle.bytes = Buffer::empty(&self.budget);
            let body = diagnostic(
                &self.budget,
                &handle.node,
                "authorization",
                &error.to_string(),
                None,
            );
            handle.completed = Some(Err((EACCES, body)));
            reply.error(EACCES);
            return;
        }
        let permit = match self.jobs.take(1, JOB_LIMIT) {
            Ok(permit) => permit,
            Err(_) => {
                // A rejected fsync is terminal for this descriptor. Closing it
                // after capacity returns must never dispatch rejected input.
                handle.dirty = false;
                handle.bytes = Buffer::empty(&self.budget);
                let diagnostic = handle
                    .admission_fallback
                    .take()
                    .unwrap_or_else(|| Buffer::empty(&self.budget));
                handle.completed = Some(Err((EBUSY, diagnostic)));
                reply.error(EBUSY);
                return;
            }
        };
        let bytes = std::mem::replace(&mut handle.bytes, Buffer::empty(&self.budget));
        let node = handle.node.clone();
        handle.running = true;
        handle.dirty = false;
        handle.waiters.push(reply);
        let threetched = handle.surface.clone();
        let bound_call = handle.bound_call.take();
        let operation = bound_call
            .as_ref()
            .map(|bound| bound.operation_id())
            .unwrap_or_else(uuid::Uuid::new_v4);
        handle.operation = Some(operation);
        // A bus-routed call keeps its own live view; the descriptor's reader
        // takes it from here while the call runs (`read`).
        let live = matches!(&self.route, Some(CallRoute::Bus { .. }))
            .then(|| Arc::new(dispatch::LiveProgress::default()));
        handle.live = live.clone();
        drop(handle);
        if let NodeKind::CallFile { plugin_id, method } = &node.kind
            && plugin_id == dispatch::DESKTOP_PLUGIN
            && method == "set_mode"
            && let Some(CallRoute::Local(executor)) = &self.route
        {
            executor.bind_settings(fh, operation);
        }
        let store = self.store.clone();
        let target = self.namespace.target.clone();
        let route = self.route.clone();
        let cancelled = self.cancelled.clone();
        let budget = self.budget.clone();
        let failure_state = state.clone();
        let failure_budget = budget.clone();
        let failure_node = node.clone();
        let spawned = std::thread::Builder::new()
            .name("3tchedfs-operation".into())
            .spawn(move || {
                let _permit = permit;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    execute(
                        &store,
                        &target,
                        route.as_ref(),
                        threetched.as_deref(),
                        &node,
                        bytes,
                        &budget,
                        &cancelled,
                        bound_call,
                        Some(operation),
                        live.as_deref(),
                    )
                }))
                .unwrap_or_else(|_| {
                    Execution::Call(Err((
                        EIO,
                        diagnostic(
                            &budget,
                            &node,
                            "outcome_unknown",
                            "worker panicked; do not retry automatically",
                            None,
                        ),
                    )))
                });
                complete(&state, result);
            });
        if spawned.is_err() {
            complete(
                &failure_state,
                Execution::Rejected(
                    EBUSY,
                    diagnostic(
                        &failure_budget,
                        &failure_node,
                        "admission",
                        "worker could not start",
                        None,
                    ),
                ),
            );
        }
    }
}
impl Drop for TypedFuse {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.desktop_guards.clear();
        self.duplex.abort_all();
    }
}
fn node_writable(node: &Node) -> bool {
    node.write_target.is_some()
        || matches!(
            node.kind,
            NodeKind::CallFile { .. } | NodeKind::DuplexStream { .. }
        )
}
fn reply_result(reply: PendingReply, result: Result<(), i32>) {
    match result {
        Ok(()) => reply.ok(),
        Err(error) => reply.error(error),
    }
}

enum Execution {
    Call(Result<Buffer, (i32, Buffer)>),
    Rejected(i32, Buffer),
    Workspace(Result<(Buffer, String), i32>),
}
#[allow(clippy::too_many_arguments)]
fn execute(
    store: &ObjectStore,
    target: &ProjectionTarget,
    route: Option<&CallRoute>,
    _threetched: Option<&ThreetchedSurface>,
    node: &Node,
    bytes: Buffer,
    budget: &Arc<Budget>,
    _cancelled: &AtomicBool,
    bound_call: Option<Box<dyn BoundLocalCall>>,
    operation: Option<uuid::Uuid>,
    live: Option<&dispatch::LiveProgress>,
) -> Execution {
    if let Err(error) = authorize_node(store, target, route, node) {
        return Execution::Call(Err((
            EACCES,
            diagnostic(budget, node, "authorization", &error.to_string(), None),
        )));
    }
    if let NodeKind::CallFile { plugin_id, method } = &node.kind {
        // Binary execution here exists only for isolated lifecycle fixtures.
        // Production always uses the identity-bound sealed backend route below.
        #[cfg(test)]
        if plugin_id == "threetched" && _threetched.is_some() {
            // Keep accepted input charged until execution and serialization
            // finish, including after RELEASE removes the table entry.
            return Execution::Call(
                match run_threetched_call(method, &bytes.bytes, _threetched, budget, _cancelled) {
                    Ok((true, envelope)) => Ok(envelope),
                    Ok((false, envelope)) => Err((EIO, envelope)),
                    Err(error) => {
                        let bytes =
                            diagnostic(budget, node, error.stage(), &error.to_string(), None);
                        if error.stage() == "admission" {
                            return Execution::Rejected(error.errno(), bytes);
                        }
                        Err((error.errno(), bytes))
                    }
                },
            );
        }
        let outcome = run_call(
            store,
            target,
            route,
            plugin_id,
            method,
            &bytes.bytes,
            bound_call,
            operation,
            live,
        );
        drop(bytes);
        return Execution::Call(match outcome {
            Ok(receipt) => Buffer::load(budget, || crate::store::render_document(&receipt))
                .map_err(|errno| {
                    (
                        errno,
                        diagnostic(
                            budget,
                            node,
                            "outcome_unknown",
                            "receipt could not be retained; use declared receipt recovery",
                            receipt.result["operation_id"].as_str(),
                        ),
                    )
                }),
            Err(error) => Err((
                error.errno(),
                diagnostic(
                    budget,
                    node,
                    error.stage(),
                    &error.to_string(),
                    error.operation_id(),
                ),
            )),
        });
    }
    let Some(write) = &node.write_target else {
        return Execution::Workspace(Err(EROFS));
    };
    let result = serde_json::from_slice::<Value>(&bytes.bytes)
        .map_err(|_| EINVAL)
        .and_then(|value| {
            store
                .stage_pointer_checked(
                    &write.workspace_id,
                    &write.plugin_id,
                    &write.pointer,
                    &write.expected_object_hash,
                    value,
                )
                .map_err(|error| {
                    if error.downcast_ref::<StageConflict>().is_some() {
                        ESTALE
                    } else {
                        EINVAL
                    }
                })
        });
    Execution::Workspace(result.map(|hash| (bytes, hash)))
}
fn complete(state: &Arc<Mutex<OpenFile>>, result: Execution) {
    let mut handle = state.lock();
    handle.running = false;
    let status = match result {
        Execution::Rejected(errno, mut bytes) => {
            if bytes.bytes.is_empty() {
                bytes = handle
                    .admission_fallback
                    .take()
                    .unwrap_or_else(|| Buffer::empty(&handle.bytes.charge_budget()));
            }
            handle.completed = Some(Err((errno, bytes)));
            Err(errno)
        }
        Execution::Call(mut result) => {
            if let Err((_, bytes)) = &mut result
                && bytes.bytes.is_empty()
                && let Some(fallback) = handle.fallback.take()
            {
                *bytes = fallback;
            }
            let status = result.as_ref().map(|_| ()).map_err(|(errno, _)| *errno);
            handle.completed = Some(result);
            if status.is_ok() && let Some(exchange) = &handle.desktop {
                exchange.offer_receipt();
            }
            status
        }
        Execution::Workspace(Ok((bytes, hash))) => {
            handle.bytes = bytes;
            if let Some(target) = &mut handle.node.write_target {
                target.expected_object_hash = hash;
            }
            Ok(())
        }
        Execution::Workspace(Err(errno)) => {
            // A failed staging attempt is terminal until reopen, so release
            // cannot silently retry a conflicting or malformed replacement.
            let empty = Buffer::empty(&handle.bytes.charge_budget());
            handle.completed = Some(Err((errno, empty)));
            Err(errno)
        }
    };
    handle.admission_fallback = None;
    let waiters = std::mem::take(&mut handle.waiters);
    drop(handle);
    for reply in waiters {
        reply_result(reply, status);
    }
}
fn diagnostic(
    budget: &Arc<Budget>,
    node: &Node,
    stage: &str,
    error: &str,
    operation_id: Option<&str>,
) -> Buffer {
    let (plugin, method) = match &node.kind {
        NodeKind::CallFile { plugin_id, method } => (plugin_id.as_str(), method.as_str()),
        _ => ("workspace", "stage"),
    };
    // jsonschema may quote the offending input. Keep the error class and
    // operation correlation, never the presented shutdown confirmation.
    let error = if plugin == dispatch::DESKTOP_PLUGIN && method == "set_mode" {
        "desktop settings unavailable"
    } else {
        error
    };
    // Diagnostics remain small even when a remote peer supplies a huge error.
    let end = error
        .char_indices()
        .map(|(offset, _)| offset)
        .take_while(|offset| *offset <= 4096)
        .last()
        .unwrap_or(0);
    let text = if error.len() <= 4096 {
        error
    } else {
        &error[..end]
    };
    Buffer::load_limited(budget, 8192, || crate::store::render_document(&serde_json::json!({
        "plugin": plugin, "method": method, "stage": stage, "error": text, "operation_id": operation_id
    }))).unwrap_or_else(|_| Buffer::empty(budget))
}

#[cfg(test)]
fn run_threetched_call(
    command: &str,
    bytes: &[u8],
    surface: Option<&ThreetchedSurface>,
    budget: &Arc<Budget>,
    cancelled: &AtomicBool,
) -> Result<(bool, Buffer), ThreetchedCallError> {
    let surface = surface.ok_or_else(|| {
        ThreetchedCallError::Contract("threetched surface is not attached".into())
    })?;
    let arguments: Value = serde_json::from_slice(bytes)
        .map_err(|error| ThreetchedCallError::Json(error.to_string()))?;
    if !arguments.is_object() {
        return Err(ThreetchedCallError::Arguments(
            "arguments must be a JSON object".into(),
        ));
    }
    let schema = surface
        .input_schema(command)
        .map_err(|error| ThreetchedCallError::Arguments(error.to_string()))?;
    jsonschema::Validator::new(&schema)
        .map_err(|error| ThreetchedCallError::Arguments(format!("argument schema: {error}")))?
        .validate(&arguments)
        .map_err(|error| ThreetchedCallError::Arguments(error.to_string()))?;
    let argv = surface
        .arguments(command, &arguments)
        .map_err(|error| ThreetchedCallError::Arguments(error.to_string()))?;
    let mut process = Command::new(surface.binary_path());
    process.args(argv);
    let output = process::run(&mut process, budget, cancelled, process::Limits::default())
        .map_err(ThreetchedCallError::Process)?;
    #[derive(serde::Serialize)]
    struct Envelope<'a> {
        stdout: &'a str,
        stderr: &'a str,
        exit: i32,
    }
    // Borrow the charged output buffers during serialization. Invalid UTF-8
    // is terminal; lossy conversion could allocate another uncharged document.
    let envelope = Envelope {
        stdout: std::str::from_utf8(&output.stdout.bytes)
            .map_err(|_| ThreetchedCallError::Outcome("stdout is not UTF-8"))?,
        stderr: std::str::from_utf8(&output.stderr.bytes)
            .map_err(|_| ThreetchedCallError::Outcome("stderr is not UTF-8"))?,
        exit: output.status.code().unwrap_or(-1),
    };
    let bytes = Buffer::serialize(budget, &envelope)
        .map_err(|_| ThreetchedCallError::Outcome("receipt could not be retained"))?;
    Ok((output.status.success(), bytes))
}

#[cfg(test)]
#[derive(Debug, thiserror::Error)]
enum ThreetchedCallError {
    #[error("arguments are not a JSON value: {0}")]
    Json(String),
    #[error("arguments failed validation: {0}")]
    Arguments(String),
    #[error("threetched surface unavailable: {0}")]
    Contract(String),
    #[error("{0}")]
    Process(process::Error),
    #[error("{0}; do not retry automatically")]
    Outcome(&'static str),
}

#[cfg(test)]
impl ThreetchedCallError {
    fn stage(&self) -> &'static str {
        match self {
            Self::Json(_) => "parse",
            Self::Arguments(_) => "validate",
            Self::Contract(_) => "contract",
            Self::Process(error) => error.stage(),
            Self::Outcome(_) => "outcome_unknown",
        }
    }

    fn errno(&self) -> i32 {
        match self {
            Self::Json(_) | Self::Arguments(_) => EINVAL,
            Self::Contract(_) => libc::EPROTO,
            Self::Process(error) => error.errno(),
            Self::Outcome(_) => EIO,
        }
    }
}

fn authorize_node(
    store: &ObjectStore,
    target: &ProjectionTarget,
    route: Option<&CallRoute>,
    node: &Node,
) -> Result<(), CallError> {
    let NodeKind::CallFile { plugin_id, method } = &node.kind else {
        return Ok(());
    };
    let declaration = dispatch::method_decl(store, target, plugin_id, method)
        .map_err(|_| CallError::Refused("pinned method declaration unavailable".into()))?;
    let capability = declaration
        .required_capability
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            CallError::Refused("sealed method has no exact required capability".into())
        })?;
    let route = route.ok_or_else(|| {
        CallError::Refused(format!(
            "authorizer missing; required_capability={capability}"
        ))
    })?;
    dispatch::authorize_mounted(route, plugin_id, method, &declaration).map_err(|_| {
        CallError::Refused(format!(
            "current exact grant refused; required_capability={capability}"
        ))
    })
}

fn run_call(
    store: &ObjectStore,
    target: &ProjectionTarget,
    route: Option<&CallRoute>,
    plugin_id: &str,
    method_name: &str,
    bytes: &[u8],
    bound_call: Option<Box<dyn BoundLocalCall>>,
    operation: Option<uuid::Uuid>,
    live: Option<&dispatch::LiveProgress>,
) -> Result<CallReceipt, CallError> {
    let route = route.ok_or_else(|| CallError::Transport("not a callable mount".into()))?;
    if dispatch::desktop_open(plugin_id, method_name)
        && (!matches!(route, CallRoute::Local(_)) || bound_call.is_none())
    {
        return Err(CallError::Refused("desktop requires its own live browser carrier".into()));
    }
    if plugin_id == dispatch::DESKTOP_PLUGIN && method_name == "set_mode"
        && (!matches!(route, CallRoute::Local(_)) || bound_call.is_some())
    {
        return Err(CallError::Refused("direct mounted desktop settings required".into()));
    }
    let arguments: Value =
        serde_json::from_slice(bytes).map_err(|error| CallError::Json(error.to_string()))?;
    let method = dispatch::method_decl(store, target, plugin_id, method_name)
        .map_err(|error| CallError::Arguments(error.to_string()))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CallError::Transport(format!("runtime: {error}")))?;
    runtime.block_on(async {
        if plugin_id == "tls" && method_name == "get_connection" {
            dispatch::validate_arguments(&method, &arguments)?;
            let bound = bound_call.ok_or_else(|| {
                CallError::Refused("get_connection requires the mounted TLS stream".into())
            })?;
            let operation_id = bound.operation_id().to_string();
            let result = bound.call(plugin_id.into(), method_name.into(), method.clone(), arguments).await?;
            return dispatch::receipt_for_local_result(
                plugin_id, method_name, &method, result, &operation_id,
            );
        }
        match route {
            CallRoute::Local(executor) => {
                dispatch::validate_arguments(&method, &arguments)?;
                let operation_id = bound_call
                    .as_ref()
                    .map(|bound| bound.operation_id())
                    .or(operation)
                    .unwrap_or_else(uuid::Uuid::new_v4)
                    .to_string();
                let result = match bound_call {
                    Some(bound) => {
                        bound
                            .call(
                                plugin_id.to_owned(),
                                method_name.to_owned(),
                                method.clone(),
                                arguments,
                            )
                            .await?
                    }
                    None => {
                        executor
                            .call(plugin_id, method_name, &method, arguments, &operation_id)
                            .await?
                    }
                };
                dispatch::receipt_for_local_result(
                    plugin_id,
                    method_name,
                    &method,
                    result,
                    &operation_id,
                )
            }
            CallRoute::Bus { address, session } => {
                dispatch::call_over_bus_live(
                    address,
                    session,
                    plugin_id,
                    method_name,
                    &method,
                    arguments,
                    operation,
                    live,
                )
                .await
            }
        }
    })
}

impl TypedFuse {
    fn settings_file(&self, ino: u64, fh: u64, uid: u32) -> Result<bool, i32> {
        let Some(state) = self.open_files.get(&fh) else { return Err(EBADF); };
        let handle = state.lock();
        if handle.node.ino != ino { return Err(EBADF); }
        if handle.uid != uid || handle.access != libc::O_RDWR { return Err(EACCES); }
        if self.namespace.surface != crate::namespace::Surface::Our
            || !matches!(&self.namespace.mount_identity, MountIdentity::ContainerBound)
            || !matches!(&handle.node.kind, NodeKind::CallFile { plugin_id, method }
                if plugin_id == dispatch::DESKTOP_PLUGIN && method == "set_mode")
            || handle.completed.is_some()
        {
            return Err(EACCES);
        }
        Ok(handle.running)
    }

    fn settings_ioctl(&mut self, request: &Request<'_>, ino: u64, fh: u64, flags: u32,
        cmd: u32, data: &[u8], out_size: u32, reply: ReplyIoctl)
    {
        if flags != 0 {
            reply.error(EINVAL);
            return;
        }
        let running = match self.settings_file(ino, fh, request.uid()) {
            Ok(running) => running,
            Err(error) => { reply.error(error); return; }
        };
        let Some(CallRoute::Local(executor)) = &self.route else {
            reply.error(EACCES);
            return;
        };
        if cmd == crate::mounted::stop::EXIT {
            if out_size != 0 || data.len() != 16 {
                reply.error(EINVAL);
                return;
            }
            if executor.report_exit(request.pid(), data) {
                reply.ioctl(0, &[]);
            } else {
                reply.error(EAGAIN);
            }
            return;
        }
        if cmd == crate::mounted::stop::FINISH && !running {
            reply.error(EAGAIN);
            return;
        }
        if cmd == crate::mounted::stop::SUBMIT {
            if out_size != crate::mounted::stop::SIZE as u32 || !data.is_empty() {
                reply.error(EINVAL);
                return;
            }
            executor.arm_settings(fh, request.pid(), reply);
            return;
        }
        if out_size != 0 || data.len() != crate::mounted::stop::REPLY {
            reply.error(EINVAL);
            return;
        }
        if executor.finish_settings(fh, request.pid(), data) {
            reply.ioctl(0, &[]);
        } else {
            reply.error(ESTALE);
        }
    }
}

impl Filesystem for TypedFuse {
    fn ioctl(
        &mut self,
        request: &Request<'_>,
        ino: u64,
        fh: u64,
        flags: u32,
        cmd: u32,
        in_data: &[u8],
        out_size: u32,
        reply: ReplyIoctl,
    ) {
        if self.is_duplex(ino) {
            self.duplex_ioctl(
                ino,
                fh,
                request.uid(),
                flags,
                cmd,
                in_data,
                out_size,
                reply,
            );
            return;
        }
        if self.is_publication(ino) {
            if cmd == crate::publication::IOCTL && flags == 0 && out_size == 0 && in_data.len() == crate::publication::CMD_SIZE {
                self.publication_ioctl(ino, fh, request.uid(), in_data, reply);
            } else if matches!(cmd, crate::publication::WAIT | crate::publication::END)
                && flags == 0 && out_size == 0 && in_data.is_empty() {
                self.publication_control(ino, fh, request.uid(), cmd, reply);
            } else {
                reply.error(libc::ENOTTY);
            }
            return;
        }
        if self.desktop_guards.contains_key(&fh) {
            self.guard_ioctl(ino, fh, request.uid(), flags, cmd, in_data, out_size, reply);
            return;
        }
        if matches!(cmd, crate::mounted::desktop::OFFER_GUARD | crate::mounted::desktop::CONFIRM) {
            if flags != 0 {
                reply.error(EINVAL);
                return;
            }
            match self.desktop_call_ioctl(ino, fh, request.uid(), cmd, in_data, out_size) {
                Ok(Some(challenge)) => reply.ioctl(0, challenge.as_bytes()),
                Ok(None) => reply.ioctl(0, &[]),
                Err(error) => reply.error(error),
            }
            return;
        }
        if cmd == crate::mounted::tls::BIND {
            match self.bind_tls(ino, fh, request.uid(), flags, in_data, out_size) {
                Ok(()) => reply.ioctl(0, &[]),
                Err(error) => reply.error(error),
            }
            return;
        }
        if cmd == crate::mounted::proposal::BIND {
            match self.bind_decision(ino, fh, request.uid(), flags, in_data, out_size) {
                Ok(()) => reply.ioctl(0, &[]),
                Err(error) => reply.error(error),
            }
            return;
        }
        if cmd == crate::mounted::provider::BIND {
            match self.bind_provider(ino, fh, request.uid(), flags, in_data, out_size) {
                Ok(()) => reply.ioctl(0, &[]),
                Err(error) => reply.error(error),
            }
            return;
        }
        if cmd == crate::mounted::stop::SUBMIT || cmd == crate::mounted::stop::FINISH {
            self.settings_ioctl(request, ino, fh, flags, cmd, in_data, out_size, reply);
            return;
        }
        if cmd == CANCEL_CALL_IOCTL {
            if flags != 0 || out_size != 0 || !in_data.is_empty() {
                reply.error(EINVAL);
                return;
            }
            let Some(state) = self.open_files.get(&fh) else {
                reply.error(EBADF);
                return;
            };
            let handle = state.lock();
            if handle.node.ino != ino {
                reply.error(EBADF);
                return;
            }
            if handle.uid != request.uid() {
                reply.error(EACCES);
                return;
            }
            let (true, Some(operation), Some(CallRoute::Local(executor))) =
                (handle.running, handle.operation, &self.route)
            else {
                reply.error(EINVAL);
                return;
            };
            match executor.cancel(operation) {
                Ok(()) => reply.ioctl(0, &[]),
                Err(error) => reply.error(error.errno()),
            }
            return;
        }
        if cmd != BIND_CALL_IOCTL || flags != 0 || out_size != 0 || in_data.len() != 16 {
            reply.error(libc::ENOTTY);
            return;
        }
        let Some(state) = self.open_files.get(&fh) else {
            reply.error(EBADF);
            return;
        };
        let mut handle = state.lock();
        if let Err(error) = handle.check(ino, request.uid(), true) {
            reply.error(error);
            return;
        }
        if handle.desktop_open()
            || handle.access != libc::O_RDWR
            || handle.dirty
            || !handle.bytes.bytes.is_empty()
            || handle.bound_call.is_some()
            || handle.completed.is_some()
        {
            reply.error(EINVAL);
            return;
        }
        let NodeKind::CallFile { plugin_id, method } = &handle.node.kind else {
            reply.error(EINVAL);
            return;
        };
        if authorize_node(
            &self.store,
            &self.namespace.target,
            self.route.as_ref(),
            &handle.node,
        )
        .is_err()
        {
            reply.error(EACCES);
            return;
        }
        let Some(CallRoute::Local(executor)) = &self.route else {
            reply.error(EACCES);
            return;
        };
        let Some(schema_hash) = self.namespace.source_schema_hashes.get(plugin_id) else {
            reply.error(ESTALE);
            return;
        };
        let Ok(declaration) =
            dispatch::method_decl(&self.store, &self.namespace.target, plugin_id, method)
        else {
            reply.error(ESTALE);
            return;
        };
        let Ok(token) = uuid::Uuid::from_slice(in_data) else {
            reply.error(EINVAL);
            return;
        };
        match executor.bind_call(token, plugin_id, method, schema_hash, &declaration) {
            Ok(bound) => {
                handle.bound_call = Some(bound);
                reply.ioctl(0, &[]);
            }
            Err(error) => reply.error(error.errno()),
        }
    }
    fn destroy(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.desktop_guards.clear();
        self.duplex.abort_all();
    }
    fn init(&mut self, _request: &Request<'_>, config: &mut KernelConfig) -> Result<(), i32> {
        config
            .add_capabilities(fuser::consts::FUSE_ATOMIC_O_TRUNC)
            .map_err(|_| EIO)?;
        config
            .set_max_write(INPUT_LIMIT as u32)
            .map(|_| ())
            .map_err(|_| EIO)
    }
    fn lookup(&mut self, _request: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        if self
            .namespace
            .refresh_for_inode(&self.store, parent)
            .is_err()
        {
            reply.error(EIO);
            return;
        }
        match self.namespace.lookup(parent, name) {
            Some(node) => match self.attr(node, None) {
                Ok(attr) => reply.entry(&TTL, &attr, 0),
                Err(error) => reply.error(error),
            },
            None => reply.error(ENOENT),
        }
    }
    fn getattr(&mut self, request: &Request<'_>, ino: u64, fh: Option<u64>, reply: ReplyAttr) {
        if self.is_publication(ino) {
            match self.attr(self.namespace.node(ino).unwrap(), Some(0)) {
                Ok(attr) => reply.attr(&TTL, &attr), Err(e) => reply.error(e),
            }
            return;
        }
        if let Some(fh) = fh {
            if self.duplex.contains(ino, fh) {
                self.duplex_getattr(ino, fh, request.uid(), reply);
                return;
            }
            if self.desktop_guards.get(&fh).is_some_and(|guard| guard.ino == ino) {
                match self.namespace.node(ino).ok_or(ESTALE).and_then(|node| self.attr(node, Some(0))) {
                    Ok(attr) => reply.attr(&TTL, &attr),
                    Err(error) => reply.error(error),
                }
                return;
            }
            let Some(state) = self.open_files.get(&fh) else {
                reply.error(EBADF);
                return;
            };
            let handle = state.lock();
            if handle.node.ino != ino || handle.uid != request.uid() {
                reply.error(EACCES);
                return;
            }
            let size = if handle.running {
                0
            } else {
                handle.readable_bytes().len() as u64
            };
            match self.attr(&handle.node, Some(size)) {
                Ok(attr) => reply.attr(&TTL, &attr),
                Err(error) => reply.error(error),
            }
            return;
        }
        if self.namespace.refresh_for_inode(&self.store, ino).is_err() {
            reply.error(EIO);
            return;
        }
        match self.namespace.node(ino) {
            Some(node) => match self.attr(node, None) {
                Ok(attr) => reply.attr(&TTL, &attr),
                Err(error) => reply.error(error),
            },
            None => reply.error(ENOENT),
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn setattr(
        &mut self,
        request: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<std::time::SystemTime>,
        fh: Option<u64>,
        _crtime: Option<std::time::SystemTime>,
        _chgtime: Option<std::time::SystemTime>,
        _bkuptime: Option<std::time::SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        if mode.is_some() || uid.is_some() || gid.is_some() {
            reply.error(EROFS);
            return;
        }
        let Some(fh) = fh else {
            reply.error(EACCES);
            return;
        };
        let mut handle = match self.data_access(ino, fh, request.uid(), true) {
            Ok(handle) => handle,
            Err(error) => return reply.error(error),
        };
        if !node_writable(&handle.node) {
            reply.error(EROFS);
            return;
        }
        if let Err(error) = authorize_node(
            &self.store,
            &self.namespace.target,
            self.route.as_ref(),
            &handle.node,
        ) {
            handle.dirty = false;
            handle.bytes = Buffer::empty(&self.budget);
            let body = diagnostic(
                &self.budget,
                &handle.node,
                "authorization",
                &error.to_string(),
                None,
            );
            handle.completed = Some(Err((EACCES, body)));
            reply.error(EACCES);
            return;
        }
        if let Some(size) = size {
            let size = match usize::try_from(size) {
                Ok(size) => size,
                Err(_) => {
                    reply.error(libc::EFBIG);
                    return;
                }
            };
            let limit = handle.limit();
            if let Err(error) = handle.bytes.resize(size, limit) {
                reply.error(error);
                return;
            }
            handle.dirty = !matches!(handle.node.kind, NodeKind::CallFile { .. }) || size > 0;
        }
        match self.attr(&handle.node, Some(handle.bytes.bytes.len() as u64)) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(error) => reply.error(error),
        }
    }
    fn readlink(&mut self, _request: &Request<'_>, ino: u64, reply: ReplyData) {
        if self.namespace.refresh_for_inode(&self.store, ino).is_err() {
            reply.error(EIO);
            return;
        }
        match self.namespace.node(ino).map(|node| &node.kind) {
            Some(NodeKind::Symlink(target)) => reply.data(target.as_bytes()),
            Some(_) => reply.error(EINVAL),
            None => reply.error(ENOENT),
        }
    }
    fn open(&mut self, request: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        if self.is_publication(ino) {
            self.publication_open(ino, request.uid(), flags, reply);
            return;
        }
        if self.is_duplex(ino) {
            self.duplex_open(ino, request.uid(), flags, reply);
            return;
        }
        if self.guard_mode(ino, flags) {
            match self.open_guard(ino, request.uid()) {
                Ok(fh) => reply.opened(fh, fuser::consts::FOPEN_DIRECT_IO | fuser::consts::FOPEN_NONSEEKABLE),
                Err(error) => reply.error(error),
            }
            return;
        }
        match self.open_handle(ino, flags, request.uid()) {
            Ok(fh) => reply.opened(fh, fuser::consts::FOPEN_DIRECT_IO),
            Err(error) => reply.error(error),
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn read(
        &mut self,
        request: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        let Ok(start) = usize::try_from(offset) else {
            reply.error(EINVAL);
            return;
        };
        if self.is_publication(ino) {
            self.publication_read(ino, fh, request.uid(), start, size as usize, reply);
            return;
        }
        if self.is_duplex(ino) {
            if start != 0 {
                reply.error(libc::ESPIPE);
            } else {
                self.duplex_read(ino, fh, request.uid(), size as usize, reply);
            }
            return;
        }
        let mut handle = match self.data_access(ino, fh, request.uid(), false) {
            Ok(handle) => handle,
            Err(error) => return reply.error(error),
        };
        if handle.running {
            // A read while the call runs returns what the operation has
            // published so far; the receipt is read after fsync, as before.
            // A bus-routed call's worker reads it on the call's own bound
            // connection, which the bridge answers only for that running call.
            if let (Some(CallRoute::Bus { .. }), Some(live)) = (&self.route, &handle.live) {
                let Some(bytes) = live.read() else {
                    reply.error(EAGAIN);
                    return;
                };
                let start = start.min(bytes.len());
                let end = start.saturating_add(size as usize).min(bytes.len());
                reply.data(&bytes[start..end]);
                return;
            }
            let (Some(CallRoute::Local(executor)), Some(operation)) = (&self.route, handle.operation)
            else {
                reply.error(EAGAIN);
                return;
            };
            let fresh = handle
                .progress_authorized
                .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(1));
            if !fresh {
                if authorize_node(
                    &self.store,
                    &self.namespace.target,
                    self.route.as_ref(),
                    &handle.node,
                )
                .is_err()
                {
                    reply.error(EACCES);
                    return;
                }
                handle.progress_authorized = Some(std::time::Instant::now());
            }
            let Some(bytes) = executor.progress(operation) else {
                reply.error(EAGAIN);
                return;
            };
            let start = start.min(bytes.len());
            let end = start.saturating_add(size as usize).min(bytes.len());
            reply.data(&bytes[start..end]);
            return;
        }
        // A receipt is read in many small pieces. The current grant is checked
        // before the first piece and again after a second, as for progress.
        let fresh = handle
            .progress_authorized
            .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(1));
        if matches!(handle.completed, Some(Ok(_))) && !fresh {
            if let Err(error) = authorize_node(
                &self.store,
                &self.namespace.target,
                self.route.as_ref(),
                &handle.node,
            ) {
                let body = diagnostic(
                    &self.budget,
                    &handle.node,
                    "disclosure",
                    &error.to_string(),
                    None,
                );
                handle.completed = Some(Err((EACCES, body)));
                let bytes = handle.readable_bytes();
                let start = start.min(bytes.len());
                let end = start.saturating_add(size as usize).min(bytes.len());
                reply.data(&bytes[start..end]);
                return;
            }
            handle.progress_authorized = Some(std::time::Instant::now());
        }
        let bytes = handle.readable_bytes();
        let start = start.min(bytes.len());
        let end = start.saturating_add(size as usize).min(bytes.len());
        reply.data(&bytes[start..end]);
    }
    #[allow(clippy::too_many_arguments)]
    fn write(
        &mut self,
        request: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let Ok(start) = usize::try_from(offset) else {
            reply.error(EINVAL);
            return;
        };
        if self.is_duplex(ino) {
            if start != 0 {
                reply.error(libc::ESPIPE);
            } else {
                self.duplex_write(ino, fh, request.uid(), data, reply);
            }
            return;
        }
        let mut handle = match self.data_access(ino, fh, request.uid(), true) {
            Ok(handle) => handle,
            Err(error) => return reply.error(error),
        };
        if !node_writable(&handle.node) {
            reply.error(EROFS);
            return;
        }
        if let Err(error) = authorize_node(
            &self.store,
            &self.namespace.target,
            self.route.as_ref(),
            &handle.node,
        ) {
            handle.dirty = false;
            handle.bytes = Buffer::empty(&self.budget);
            let body = diagnostic(
                &self.budget,
                &handle.node,
                "authorization",
                &error.to_string(),
                None,
            );
            handle.completed = Some(Err((EACCES, body)));
            reply.error(EACCES);
            return;
        }
        let Some(end) = start.checked_add(data.len()) else {
            reply.error(libc::EFBIG);
            return;
        };
        let limit = handle.limit();
        if end > limit || data.len() > INPUT_LIMIT {
            reply.error(libc::EFBIG);
            return;
        }
        if data.is_empty() {
            reply.written(0);
            return;
        }
        let new_len = handle.bytes.bytes.len().max(end);
        if let Err(error) = handle.bytes.resize(new_len, limit) {
            reply.error(error);
            return;
        }
        handle.bytes.bytes[start..end].copy_from_slice(data);
        handle.dirty = true;
        reply.written(data.len() as u32);
    }
    fn flush(
        &mut self,
        request: &Request<'_>,
        ino: u64,
        fh: u64,
        _lock_owner: u64,
        reply: ReplyEmpty,
    ) {
        if self.is_duplex(ino) {
            if self.duplex.contains(ino, fh) {
                reply.ok();
            } else {
                reply.error(EBADF);
            }
            return;
        }
        if self.is_publication(ino) { reply.ok(); return; }
        if self.desktop_guards.get(&fh).is_some_and(|guard| guard.ino == ino) {
            // Each dup closes independently; only RELEASE closes the last.
            reply.ok();
            return;
        }
        if let Some(state) = self.open_files.get(&fh) {
            let handle = state.lock();
            // FLUSH runs for every close, including an inherited descriptor
            // closed by exec. Waiting here can block the bridge that owns the
            // in-flight call. Only fsync submits a call and waits for its receipt.
            if matches!(handle.node.kind, NodeKind::CallFile { .. })
                && (handle.dirty || handle.running)
            {
                if handle.node.ino != ino || handle.uid != request.uid() {
                    reply.error(EACCES);
                    return;
                }
                reply.ok();
                return;
            }
        }
        self.submit(ino, fh, request.uid(), PendingReply::Fuse(reply), false);
    }
    fn release(
        &mut self,
        request: &Request<'_>,
        ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        if self.is_duplex(ino) {
            self.duplex_release(ino, fh, reply);
            return;
        }
        if self.is_publication(ino) {
            self.publication_release(ino, fh, reply);
            return;
        }
        if self.desktop_guards.get(&fh).is_some_and(|guard| guard.ino == ino) {
            self.desktop_guards.remove(&fh);
            reply.ok();
            return;
        }
        if let Some(state) = self.open_files.get(&fh) {
            let mut handle = state.lock();
            if matches!(handle.node.kind, NodeKind::CallFile { .. }) && !handle.running {
                handle.dirty = false;
                handle.bytes = Buffer::empty(&self.budget);
            }
        }
        self.submit(ino, fh, request.uid(), PendingReply::Fuse(reply), true);
    }
    fn fsync(
        &mut self,
        request: &Request<'_>,
        ino: u64,
        fh: u64,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        if self.is_duplex(ino) {
            if self.duplex.contains(ino, fh) {
                reply.ok();
            } else {
                reply.error(EBADF);
            }
            return;
        }
        self.submit(ino, fh, request.uid(), PendingReply::Fuse(reply), false);
    }

    fn poll(
        &mut self,
        request: &Request<'_>,
        ino: u64,
        fh: u64,
        handle: fuser::PollHandle,
        events: u32,
        flags: u32,
        reply: ReplyPoll,
    ) {
        if self.is_duplex(ino) {
            self.duplex_poll(
                ino,
                fh,
                request.uid(),
                handle,
                events,
                flags,
                reply,
            );
        } else if let Some(guard) = self.desktop_guards.get(&fh).filter(|guard| guard.ino == ino) {
            guard.poll(handle, events, flags, reply);
        } else {
            // ENOSYS permanently disables FUSE_POLL for the whole mount.
            reply.error(libc::EOPNOTSUPP);
        }
    }
    fn opendir(&mut self, request: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        if flags & libc::O_ACCMODE != libc::O_RDONLY {
            reply.error(EROFS);
            return;
        }
        if self.namespace.refresh_for_inode(&self.store, ino).is_err() {
            reply.error(EIO);
            return;
        }
        let Some(node) = self.namespace.node(ino) else {
            reply.error(ENOENT);
            return;
        };
        if !matches!(node.kind, NodeKind::Directory) {
            reply.error(EINVAL);
            return;
        }
        let Some(children) = self.namespace.children(ino) else {
            reply.error(EIO);
            return;
        };
        let count = match children.len().checked_add(2) {
            Some(count) => count,
            None => {
                reply.error(libc::EFBIG);
                return;
            }
        };
        let charge_size = children.keys().fold(
            count
                .checked_mul(std::mem::size_of::<(u64, FileType, OsString)>())
                .and_then(|bytes| bytes.checked_add(3)),
            |sum, name| sum.and_then(|sum| sum.checked_add(name.len())),
        );
        let Some(charge_size) = charge_size.filter(|size| *size <= DOCUMENT_LIMIT) else {
            reply.error(libc::EFBIG);
            return;
        };
        let slot = match self.slots.take(1, HANDLE_LIMIT) {
            Ok(slot) => slot,
            Err(error) => {
                reply.error(error);
                return;
            }
        };
        let charge = match self.budget.take(charge_size, TOTAL_LIMIT) {
            Ok(charge) => charge,
            Err(error) => {
                reply.error(error);
                return;
            }
        };
        let mut entries = Vec::new();
        if entries.try_reserve_exact(count).is_err() {
            reply.error(libc::ENOMEM);
            return;
        }
        entries.push((ino, FileType::Directory, OsString::from(".")));
        entries.push((node.parent, FileType::Directory, OsString::from("..")));
        for (name, child_ino) in children {
            let Some(child) = self.namespace.node(*child_ino) else {
                reply.error(EIO);
                return;
            };
            let kind = match &child.kind {
                NodeKind::Directory => FileType::Directory,
                NodeKind::Symlink(_) => FileType::Symlink,
                _ => FileType::RegularFile,
            };
            entries.push((*child_ino, kind, name.clone()));
        }
        let fh = self.next_handle();
        self.directories.insert(
            fh,
            OpenDirectory {
                ino,
                uid: request.uid(),
                entries,
                _bytes: charge,
                _slot: slot,
            },
        );
        reply.opened(fh, 0);
    }
    fn readdir(
        &mut self,
        request: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let Ok(offset) = usize::try_from(offset) else {
            reply.error(EINVAL);
            return;
        };
        let Some(directory) = self.directories.get(&fh) else {
            reply.error(EBADF);
            return;
        };
        if directory.ino != ino || directory.uid != request.uid() {
            reply.error(EACCES);
            return;
        }
        for (index, (child_ino, kind, name)) in directory.entries.iter().enumerate().skip(offset) {
            if reply.add(*child_ino, (index + 1) as i64, *kind, name) {
                break;
            }
        }
        reply.ok();
    }
    fn releasedir(
        &mut self,
        _request: &Request<'_>,
        ino: u64,
        fh: u64,
        _flags: i32,
        reply: ReplyEmpty,
    ) {
        match self.directories.get(&fh) {
            Some(directory) if directory.ino == ino => {
                self.directories.remove(&fh);
                reply.ok();
            }
            Some(_) => reply.error(EACCES),
            None => reply.error(EBADF),
        }
    }
    fn access(&mut self, request: &Request<'_>, ino: u64, mask: i32, reply: ReplyEmpty) {
        if self.namespace.refresh_for_inode(&self.store, ino).is_err() {
            reply.error(EIO);
            return;
        }
        match self.namespace.node(ino) {
            None => reply.error(ENOENT),
            Some(node) if mask & libc::W_OK != 0 && !node_writable(node) => reply.error(EROFS),
            Some(node) if node_writable(node) && !self.caller_allowed(request.uid()) => {
                reply.error(EACCES)
            }
            Some(_) => reply.ok(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PluginGuarantees, PluginSchema, TypedObjectBlob};
    use crate::namespace::ROOT_INO;
    use crate::source::SourceSnapshot;
    use std::collections::BTreeMap;
    use tempfile::tempdir;
    fn call_fixture() -> (tempfile::TempDir, TypedFuse) {
        call_fixture_with(CallRoute::Bus {
            address: "unix:path=/nonexistent/plugins.sock".into(),
            session: String::new(),
        })
    }

    fn call_fixture_with(route: CallRoute) -> (tempfile::TempDir, TypedFuse) {
        call_fixture_plugin(route, "demo")
    }

    fn call_fixture_plugin(route: CallRoute, plugin: &str) -> (tempfile::TempDir, TypedFuse) {
        let directory = tempdir().unwrap();
        let state = directory.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let store = ObjectStore::open(directory.path().join("store")).unwrap();
        let method = crate::model::MethodDecl {
            name: "record_event".into(),
            args: serde_json::json!({
                "type": "object",
                "properties": {"event": {"type": "string"}},
                "required": ["event"],
                "additionalProperties": false
            }),
            returns: Some(
                serde_json::json!({"type":"object", "properties":{"method":{"type":"string"},"args":{"type":"string"}}, "required":["method","args"],"additionalProperties":false}),
            ),
            side_effect: crate::model::SideEffect::Mutation,
            idempotent: false,
            required_capability: Some("cap.demo.record@v1".into()),
            subid: "mut.demo.record@v1".into(),
        };
        let object = TypedObjectBlob::new(
            plugin.into(),
            "a".repeat(64),
            PluginSchema {
                name: plugin.into(),
                category: String::new(),
                version: "1".into(),
                description: String::new(),
                display_name: None,
                fields: BTreeMap::new(),
                dependencies: Vec::new(),
                immutable_paths: Vec::new(),
                tags: Vec::new(),
                dialect: String::new(),
                mutation_index: None,
                subids: BTreeMap::new(),
                org: None,
                methods: BTreeMap::from([("record_event".into(), method)]),
                signals: Vec::new(),
                guarantees: PluginGuarantees::default(),
                ..Default::default()
            },
            serde_json::json!({}),
        )
        .unwrap();
        store
            .capture_snapshot(
                SourceSnapshot {
                    catalog_hash: "catalog".into(),
                    catalog_generation: 1,
                    objects: BTreeMap::from([(plugin.into(), object)]),
                },
                true,
            )
            .unwrap();
        let target = ProjectionTarget::View(store.current_view_id().unwrap().unwrap());
        let fs = TypedFuse::callable(store, target, state, route).unwrap();
        (directory, fs)
    }

    fn method_node<'a>(fs: &'a TypedFuse, name: &str) -> &'a Node {
        let plugins = fs
            .namespace
            .lookup(ROOT_INO, OsStr::new("plugins"))
            .unwrap();
        let demo = fs
            .namespace
            .lookup(plugins.ino, OsStr::new("demo"))
            .unwrap();
        let operations = fs
            .namespace
            .lookup(demo.ino, OsStr::new("operations"))
            .unwrap();
        let method = fs
            .namespace
            .lookup(operations.ino, OsStr::new("record_event"))
            .unwrap();
        fs.namespace.lookup(method.ino, OsStr::new(name)).unwrap()
    }

    fn stage_call(fs: &mut TypedFuse, bytes: &[u8]) -> u64 {
        let ino = method_node(fs, "call").ino;
        let fh = fs.open_handle(ino, libc::O_RDWR, fs.uid).unwrap();
        let mut handle = fs.open_files[&fh].lock();
        handle.bytes.resize(bytes.len(), INPUT_LIMIT).unwrap();
        handle.bytes.bytes.copy_from_slice(bytes);
        handle.dirty = !bytes.is_empty();
        fh
    }
    fn run_staged(fs: &mut TypedFuse, fh: u64) -> Result<(), i32> {
        let state = fs.open_files[&fh].clone();
        let mut handle = state.lock();
        if let Some(result) = &handle.completed {
            return result.as_ref().map(|_| ()).map_err(|(errno, _)| *errno);
        }
        if !handle.dirty {
            return Ok(());
        }
        let bytes = std::mem::replace(&mut handle.bytes, Buffer::empty(&fs.budget));
        let node = handle.node.clone();
        let surface = handle.surface.clone();
        handle.dirty = false;
        handle.running = true;
        drop(handle);
        complete(
            &state,
            execute(
                &fs.store,
                &fs.namespace.target,
                fs.route.as_ref(),
                surface.as_deref(),
                &node,
                bytes,
                &fs.budget,
                &fs.cancelled,
                None,
                None,
                None,
            ),
        );
        let handle = state.lock();
        handle
            .completed
            .as_ref()
            .map(|result| result.as_ref().map(|_| ()).map_err(|(errno, _)| *errno))
            .unwrap_or(Ok(()))
    }
    fn handle_json(fs: &TypedFuse, fh: u64) -> Value {
        serde_json::from_slice(fs.open_files[&fh].lock().readable_bytes()).unwrap()
    }
    #[test]
    fn ordinary_calls_cannot_be_substituted_for_a_bound_desktop() {
        let (_directory, mut fs) = call_fixture();
        let fh = stage_call(&mut fs, b"");
        let mut file = fs.open_files[&fh].lock();
        let ino = file.node.ino;
        assert!(file.check(ino, fs.uid, true).is_ok());
        file.node.kind = NodeKind::CallFile {
            plugin_id: "browser_desktop".into(),
            method: "open".into(),
        };
        assert_eq!(file.check(ino, fs.uid, true), Err(EACCES));
    }

    #[test]
    fn rejected_desktop_settings_do_not_echo_the_supplied_confirmation() {
        let (_directory, fs) = call_fixture();
        let mut node = method_node(&fs, "call").clone();
        node.kind = NodeKind::CallFile {
            plugin_id: "browser_desktop".into(),
            method: "set_mode".into(),
        };
        let rejected = diagnostic(&fs.budget, &node, "validate",
            "confirmation: private-token is not valid", None);
        let document: Value = serde_json::from_slice(&rejected.bytes).unwrap();
        assert_eq!(document["stage"], "validate");
        assert!(!document.to_string().contains("private-token"));
    }

    #[test]
    fn zero_ttl_private_calls_and_public_schema() {
        let (_directory, fs) = call_fixture();
        let call = method_node(&fs, "call");
        assert_eq!(fs.attr(call, None).unwrap().perm, 0o600);
        assert_eq!(
            fs.attr(method_node(&fs, "input.schema.json"), None)
                .unwrap()
                .perm,
            0o444
        );
        assert_eq!(TTL, Duration::ZERO);
        assert!(
            fs.namespace
                .lookup(call.parent, OsStr::new("result"))
                .is_none()
        );
        assert!(
            fs.namespace
                .lookup(call.parent, OsStr::new("error"))
                .is_none()
        );
    }
    #[test]
    fn terminal_errors_are_same_fd_only_and_empty_handles_never_execute() {
        let (_directory, mut fs) = call_fixture();
        let first = stage_call(&mut fs, b"not json");
        let second = stage_call(&mut fs, br#"{"event":7}"#);
        let empty = stage_call(&mut fs, b"");
        assert!(fs.open_files[&first].lock().readable_bytes().is_empty());
        assert_eq!(run_staged(&mut fs, first), Err(EINVAL));
        assert_eq!(run_staged(&mut fs, second), Err(EINVAL));
        assert_eq!(handle_json(&fs, first)["stage"], "parse");
        assert_eq!(handle_json(&fs, second)["stage"], "validate");
        assert_eq!(run_staged(&mut fs, first), Err(EINVAL));
        assert_eq!(run_staged(&mut fs, empty), Ok(()));
        assert!(fs.open_files[&empty].lock().completed.is_none());
        assert!(
            fs.open_files[&first]
                .lock()
                .check(method_node(&fs, "call").ino, fs.uid, true)
                .is_err()
        );
    }
    #[test]
    fn anonymous_and_named_bind_failures_before_connection_are_transport_errors() {
        let (_directory, mut fs) = call_fixture();
        let fh = stage_call(&mut fs, br#"{"event":"arrival"}"#);
        assert_eq!(run_staged(&mut fs, fh), Err(EIO));
        assert_eq!(handle_json(&fs, fh)["stage"], "transport");
        let (_fixture, mut fs) = call_fixture_with(CallRoute::Bus {
            address: "unix:path=/nonexistent/plugins.sock".into(),
            session: "session".into(),
        });
        let fh = stage_call(&mut fs, br#"{"event":"arrival"}"#);
        assert_eq!(run_staged(&mut fs, fh), Err(EIO));
        assert_eq!(handle_json(&fs, fh)["stage"], "transport");
    }
    #[test]
    fn mount_modes_uuid_and_local_owner_survive_refresh() {
        for (route, identity) in [
            (
                CallRoute::Bus {
                    address: "unix:path=/nonexistent/plugins.sock".into(),
                    session: "declared-session".into(),
                },
                "host_session",
            ),
            (
                CallRoute::Bus {
                    address: "unix:path=/nonexistent/plugins.sock".into(),
                    session: String::new(),
                },
                "guest_kernel",
            ),
        ] {
            let (_directory, mut fs) = call_fixture_with(route);
            let instance = fs.namespace.instance_uuid.clone().unwrap();
            uuid::Uuid::parse_str(&instance).unwrap();
            for _ in 0..2 {
                let node = fs
                    .namespace
                    .lookup(ROOT_INO, OsStr::new(".3tchedfs.json"))
                    .unwrap();
                let value: Value =
                    serde_json::from_slice(&fs.node_bytes(node).unwrap().bytes).unwrap();
                assert_eq!(value["instance_uuid"], instance);
                assert_eq!(value["mount_identity"]["kind"], identity);
                assert_eq!(value["local_call_owner_uid"], fs.uid);
                assert!(value.get("credential").is_none());
                fs.refresh_namespace().unwrap();
            }
        }
    }
    #[test]
    fn handles_enforce_access_uid_and_keep_descriptor_after_shape_change() {
        let (_directory, mut fs) = call_fixture();
        let node = method_node(&fs, "input.schema.json").clone();
        let fh = fs.open_handle(node.ino, libc::O_RDONLY, fs.uid).unwrap();
        let state = fs.open_files[&fh].clone();
        assert_eq!(state.lock().check(node.ino, fs.uid, true), Err(EBADF));
        assert_eq!(
            state.lock().check(node.ino, fs.uid.wrapping_add(1), false),
            Err(EACCES)
        );
        fs.namespace.nodes.remove(&node.ino);
        assert_eq!(state.lock().node.path, node.path);
        assert!(!state.lock().readable_bytes().is_empty());
        let ino = method_node(&fs, "call").ino;
        let fh = fs.open_handle(ino, libc::O_WRONLY, fs.uid).unwrap();
        assert_eq!(
            fs.open_files[&fh].lock().check(ino, fs.uid, false),
            Err(EBADF)
        );
        let stranger = fs.uid.wrapping_add(7);
        assert_eq!(fs.open_handle(ino, libc::O_RDWR, stranger), Err(EACCES));
        assert!(!fs.open_files.contains_key(&u64::MAX));
    }
    #[test]
    fn buffer_limits_and_aggregate_charges_follow_moves() {
        let budget = Arc::new(Budget::default());
        let mut buffer = Buffer::empty(&budget);
        assert_eq!(
            buffer.resize(INPUT_LIMIT + 1, INPUT_LIMIT),
            Err(libc::EFBIG)
        );
        buffer.resize(INPUT_LIMIT, INPUT_LIMIT).unwrap();
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(budget.take(DOCUMENT_LIMIT, TOTAL_LIMIT).unwrap());
        }
        assert!(budget.take(DOCUMENT_LIMIT, TOTAL_LIMIT).is_err());
        drop(buffer);
        let full = budget.take(DOCUMENT_LIMIT, TOTAL_LIMIT).unwrap();
        assert!(budget.take(1, TOTAL_LIMIT).is_err());
        drop(full);
        assert!(budget.take(1, TOTAL_LIMIT).is_ok());
        let jobs = Arc::new(Budget::default());
        let permits: Vec<_> = (0..JOB_LIMIT)
            .map(|_| jobs.take(1, JOB_LIMIT).unwrap())
            .collect();
        assert!(jobs.take(1, JOB_LIMIT).is_err());
        drop(permits);
        assert!(jobs.take(1, JOB_LIMIT).is_ok());
    }
    fn workspace_fixture() -> (tempfile::TempDir, TypedFuse, u64) {
        let directory = tempdir().unwrap();
        let store = ObjectStore::open(directory.path()).unwrap();
        let schema = PluginSchema {
            name: "demo".into(),
            version: "1".into(),
            public_state: serde_json::json!({"paths":["/x"]}),
            fields: BTreeMap::from([(
                "x".into(),
                crate::model::FieldSchema {
                    field_type: crate::model::FieldType::Integer,
                    required: true,
                    description: String::new(),
                    default: None,
                    example: None,
                    constraints: Vec::new(),
                    read_only: false,
                    read_only_when: None,
                },
            )]),
            ..Default::default()
        };
        let object = TypedObjectBlob::new(
            "demo".into(),
            "a".repeat(64),
            schema,
            serde_json::json!({"x":1}),
        )
        .unwrap();
        store
            .capture_snapshot(
                SourceSnapshot {
                    catalog_hash: "catalog".into(),
                    catalog_generation: 1,
                    objects: BTreeMap::from([("demo".into(), object)]),
                },
                true,
            )
            .unwrap();
        store.create_workspace(Some("edit"), None).unwrap();
        let fs = TypedFuse::new(store, ProjectionTarget::Workspace("edit".into())).unwrap();
        let ino = fs
            .namespace
            .nodes
            .values()
            .find(|node| {
                node.write_target
                    .as_ref()
                    .is_some_and(|target| target.pointer == "/x")
            })
            .unwrap()
            .ino;
        (directory, fs, ino)
    }
    #[test]
    fn workspace_guard_and_atomic_conflict_do_not_overwrite_newer_state() {
        let (_directory, mut fs, ino) = workspace_fixture();
        let fh = fs.open_handle(ino, libc::O_RDWR, fs.uid).unwrap();
        assert_eq!(fs.open_handle(ino, libc::O_RDWR, fs.uid), Err(EBUSY));
        {
            let mut handle = fs.open_files[&fh].lock();
            handle.bytes.resize(1, DOCUMENT_LIMIT).unwrap();
            handle.bytes.bytes[0] = b'2';
            handle.dirty = true;
        }
        fs.store
            .stage_pointer("edit", "demo", "/x", Value::from(3))
            .unwrap();
        assert_eq!(run_staged(&mut fs, fh), Err(ESTALE));
        let workspace = fs.store.read_workspace("edit").unwrap();
        assert_eq!(
            fs.store.workspace_object(&workspace, "demo").unwrap().value["x"],
            3
        );
        fs.open_files.remove(&fh);
        let fh = fs.open_handle(ino, libc::O_RDWR, fs.uid).unwrap();
        for replacement in [b'4', b'5'] {
            {
                let mut handle = fs.open_files[&fh].lock();
                handle.bytes.resize(1, DOCUMENT_LIMIT).unwrap();
                handle.bytes.bytes[0] = replacement;
                handle.dirty = true;
            }
            assert_eq!(run_staged(&mut fs, fh), Ok(()));
        }
        assert_eq!(
            fs.store
                .workspace_object(&fs.store.read_workspace("edit").unwrap(), "demo")
                .unwrap()
                .value["x"],
            5
        );
        fs.refresh_namespace().unwrap();
        assert_eq!(
            fs.attr(fs.namespace.node(ino).unwrap(), None).unwrap().perm,
            0o600
        );
    }
    struct FixtureBridge {
        entered: std::sync::mpsc::Sender<()>,
        resume: Arc<tokio::sync::Notify>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }
    #[zbus::interface(name = "org.opdbus.v1.PluginV1")]
    impl FixtureBridge {
        async fn call_with_operation_id(
            &self,
            method: String,
            json_args: String,
            operation_id: String,
        ) -> String {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.entered.send(()).unwrap();
            self.resume.notified().await;
            serde_json::json!({"success":true,"operation_id":operation_id,"outcome":"completed",
                "event_id":7,"event_hash":"a".repeat(64),"terminal_event_id":8,"terminal_event_hash":"b".repeat(64),
                "plugin_id":"demo","method":method,"result":{"method":method,"args":json_args}}).to_string()
        }
    }
    struct FixtureCaller {
        bound: Arc<Mutex<Option<String>>>,
        refuse: bool,
    }
    #[zbus::interface(name = "org.opdbus.v1.CallerV1")]
    impl FixtureCaller {
        async fn bind(&self, session_id: String) -> zbus::fdo::Result<bool> {
            if self.refuse {
                return Err(zbus::fdo::Error::AccessDenied("fixture refusal".into()));
            }
            *self.bound.lock() = Some(session_id);
            Ok(true)
        }
        async fn bind_current_container(&self) -> bool {
            *self.bound.lock() = Some("kernel-container".into());
            true
        }
    }

    /// A private dbus-daemon for one test, configured like the plugins bus
    /// (ANONYMOUS accepted), so the client takes the production path.
    struct TestBus {
        child: std::process::Child,
        address: String,
        _directory: tempfile::TempDir,
    }
    impl TestBus {
        fn start() -> Self {
            let directory = tempdir().unwrap();
            let socket = directory.path().join("plugins.sock");
            let config = directory.path().join("bus.conf");
            std::fs::write(
                &config,
                format!(
                    "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \
                     \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n\
                     <busconfig><type>session</type><listen>unix:path={}</listen>\
                     <auth>EXTERNAL</auth><auth>ANONYMOUS</auth><allow_anonymous/>\
                     <policy context=\"default\"><allow user=\"*\"/><allow own=\"*\"/>\
                     <allow send_destination=\"*\"/><allow receive_sender=\"*\"/></policy></busconfig>\n",
                    socket.display()
                ),
            )
            .unwrap();
            let child = std::process::Command::new("dbus-daemon")
                .arg(format!("--config-file={}", config.display()))
                .arg("--nofork")
                .arg("--nopidfile")
                .spawn()
                .expect("dbus-daemon is required for plugins-bus tests");
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !socket.exists() {
                assert!(std::time::Instant::now() < deadline, "test bus did not start");
                std::thread::sleep(Duration::from_millis(10));
            }
            Self {
                child,
                address: format!("unix:path={}", socket.display()),
                _directory: directory,
            }
        }
    }
    impl Drop for TestBus {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    /// Own the plugins name on `bus` and serve the fixture objects until
    /// `stop` fires; `ready` fires once the name is owned.
    fn serve_fixture_bus(
        address: String,
        bridge: Option<FixtureBridge>,
        caller: FixtureCaller,
        ready: std::sync::mpsc::Sender<()>,
        stop: tokio::sync::oneshot::Receiver<()>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let mut builder = zbus::connection::Builder::address(address.as_str())
                    .unwrap()
                    .name(crate::dispatch::PLUGIN_BUS_NAME)
                    .unwrap()
                    .serve_at(crate::dispatch::CALLER_OBJECT_PATH, caller)
                    .unwrap();
                if let Some(bridge) = bridge {
                    builder = builder.serve_at("/org/opdbus/v1/plugins/demo", bridge).unwrap();
                }
                let connection = builder.build().await.unwrap();
                ready.send(()).unwrap();
                let _ = stop.await;
                drop(connection);
            });
        })
    }
    #[test]
    fn restricted_description_cannot_read_or_submit_its_sibling_calls_receipt() {
        let (_directory, mut fs) = call_fixture();
        let ino = method_node(&fs, "call").ino;
        let uid = fs.uid;
        assert!(matches!(fs.open_guard(ino, uid), Err(EACCES)));
        let call = fs.open_handle(ino, libc::O_RDONLY, uid).unwrap();
        let receipt = Buffer::load(&fs.budget, || Ok(b"private receipt".to_vec())).unwrap();
        fs.open_files[&call].lock().completed = Some(Ok(receipt));
        let guard = desktop_files::Guard::new(ino, uid, &fs.slots, &fs.budget).unwrap();
        let fh = fs.next_handle();
        fs.desktop_guards.insert(fh, guard);
        assert_eq!(fs.data_access(ino, call, uid, false).unwrap().readable_bytes(), b"private receipt");
        assert!(matches!(fs.data_access(ino, fh, uid, false), Err(EBADF)));
        assert!(matches!(fs.data_access(ino, fh, uid, true), Err(EBADF)));
        let proof = [0; crate::mounted::desktop::PROOF_SIZE];
        assert!(matches!(fs.desktop_call_ioctl(
            ino, fh, uid, crate::mounted::desktop::CONFIRM, &proof, 0,
        ), Err(EBADF)));
        let (reply, result) = reply();
        fs.submit(ino, fh, uid, reply, false);
        assert_eq!(result.recv().unwrap(), EBADF);
    }

    fn reply() -> (PendingReply, std::sync::mpsc::Receiver<i32>) {
        let (sender, receiver) = std::sync::mpsc::channel();
        (PendingReply::Test(sender), receiver)
    }
    #[test]
    fn async_dispatch_duplicate_flush_release_and_guest_bind_are_one_operation() {
        for session in ["", "named-session"] {
            let bus = TestBus::start();
            let (entered, received) = std::sync::mpsc::channel();
            let resume = Arc::new(tokio::sync::Notify::new());
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let bound = Arc::new(Mutex::new(None));
            let (ready, ready_rx) = std::sync::mpsc::channel();
            let (stop, stop_rx) = tokio::sync::oneshot::channel();
            let server = serve_fixture_bus(
                bus.address.clone(),
                Some(FixtureBridge {
                    entered,
                    resume: resume.clone(),
                    calls: calls.clone(),
                }),
                FixtureCaller {
                    bound: bound.clone(),
                    refuse: false,
                },
                ready,
                stop_rx,
            );
            ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let (_fixture, mut fs) = call_fixture_with(CallRoute::Bus {
                address: bus.address.clone(),
                session: session.into(),
            });
            let fh = stage_call(&mut fs, br#"{"event":"arrival"}"#);
            let ino = method_node(&fs, "call").ino;
            let state = fs.open_files[&fh].clone();
            let (first, first_rx) = reply();
            fs.submit(ino, fh, fs.uid, first, false);
            // If submit blocks on the reply this test cannot reach the resume.
            received.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(state.lock().check(ino, fs.uid, false), Err(EAGAIN));
            let schema = method_node(&fs, "input.schema.json").ino;
            assert!(fs.open_handle(schema, libc::O_RDONLY, fs.uid).is_ok());
            let (second, second_rx) = reply();
            fs.submit(ino, fh, fs.uid, second, false);
            let (released, released_rx) = reply();
            fs.submit(ino, fh, fs.uid, released, true);
            assert!(!fs.open_files.contains_key(&fh));
            assert!(first_rx.try_recv().is_err());
            resume.notify_one();
            for rx in [first_rx, second_rx, released_rx] {
                assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 0);
            }
            let receipt: Value = serde_json::from_slice(state.lock().readable_bytes()).unwrap();
            assert_eq!(receipt["result"]["result"]["method"], "record_event");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                bound.lock().as_deref(),
                Some(if session.is_empty() {
                    "kernel-container"
                } else {
                    session
                })
            );
            stop.send(()).unwrap();
            server.join().unwrap();
        }
    }
    #[test]
    fn local_owner_assignment_requires_operator_and_handles_stay_private() {
        let (_directory, fs) = call_fixture();
        let daemon_uid = fs.uid;
        let owner = daemon_uid.wrapping_add(7);
        if daemon_uid == 0 {
            let mut fs = fs.with_call_owner_uid(owner).unwrap();
            let ino = method_node(&fs, "call").ino;
            assert_eq!(fs.attr(method_node(&fs, "call"), None).unwrap().uid, owner);
            let fh = fs.open_handle(ino, libc::O_RDWR, owner).unwrap();
            assert_eq!(
                fs.open_files[&fh].lock().check(ino, daemon_uid, false),
                Err(EACCES)
            );
            assert!(fs.open_handle(ino, libc::O_RDWR, daemon_uid).is_ok());
            fs.refresh_namespace().unwrap();
            assert_eq!(fs.namespace.local_call_owner_uid, Some(owner));
        } else {
            assert!(fs.with_call_owner_uid(owner).is_err());
        }
    }
    #[test]
    fn private_owner_is_only_for_bound_mounts_and_closes_the_root() {
        struct Refuses;
        impl LocalExecutor for Refuses {
            fn authorize(&self, _plugin: &str, _method: &str, _declaration: &crate::model::MethodDecl) -> Result<(), CallError> {
                Ok(())
            }
            fn call<'a>(
                &'a self,
                _plugin_id: &'a str,
                _method_name: &'a str,
                _method: &'a crate::model::MethodDecl,
                _arguments: Value,
                _operation_id: &'a str,
            ) -> std::pin::Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send + 'a>> {
                Box::pin(async { Err(CallError::Refused("not in this test".into())) })
            }
        }
        let (_bus, bus) = call_fixture();
        assert!(bus.with_private_owner(4242).is_err());
        let (_root, bound) = call_fixture_with(CallRoute::Local(Arc::new(Refuses)));
        assert!(bound.with_private_owner(0).is_err());
        let (_directory, bound) = call_fixture_with(CallRoute::Local(Arc::new(Refuses)));
        let daemon_uid = bound.uid;
        let owner = daemon_uid.wrapping_add(7);
        let mut fs = bound.with_private_owner(owner).unwrap();
        let root = fs.attr(fs.namespace.node(ROOT_INO).unwrap(), None).unwrap();
        assert_eq!((root.uid, root.perm), (owner, 0o500));
        let plugins = fs.namespace.lookup(ROOT_INO, OsStr::new("plugins")).unwrap().clone();
        assert_eq!(fs.attr(&plugins, None).unwrap().perm, 0o555);
        let ino = method_node(&fs, "call").ino;
        assert_eq!(fs.attr(method_node(&fs, "call"), None).unwrap().uid, owner);
        assert!(fs.open_handle(ino, libc::O_RDWR, owner).is_ok());
        assert_eq!(fs.open_handle(ino, libc::O_RDWR, owner.wrapping_add(1)).err(), Some(EACCES));
        fs.refresh_namespace().unwrap();
        assert_eq!(fs.namespace.local_call_owner_uid, Some(owner));
    }
    #[derive(Clone, Default)]
    struct Logins {
        senders: Arc<Mutex<std::collections::HashSet<String>>>,
        count: Arc<std::sync::atomic::AtomicUsize>,
    }
    struct GrantCaller(Logins);
    #[zbus::interface(name = "org.opdbus.v1.CallerV1")]
    impl GrantCaller {
        async fn bind_current_container(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
        ) -> bool {
            self.0.count.fetch_add(1, Ordering::SeqCst);
            self.0.senders.lock().insert(header.sender().unwrap().to_string())
        }
    }
    struct GrantBridge(Logins);
    #[zbus::interface(name = "org.opdbus.v1.PluginV1")]
    impl GrantBridge {
        async fn authorize_method(
            &self,
            _method: String,
            capability: String,
            #[zbus(header)] header: zbus::message::Header<'_>,
        ) -> zbus::fdo::Result<bool> {
            if !self.0.senders.lock().contains(header.sender().unwrap().as_str()) {
                return Err(zbus::fdo::Error::AccessDenied("caller is not bound".into()));
            }
            Ok(capability == "demo.read")
        }
    }
    #[test]
    fn grant_questions_share_one_login_and_survive_a_bridge_restart() {
        let bus = TestBus::start();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let route = CallRoute::Bus { address: bus.address.clone(), session: String::new() };
        let (_fixture, fs) = call_fixture_with(route.clone());
        let mut allowed =
            dispatch::method_decl(&fs.store, &fs.namespace.target, "demo", "record_event").unwrap();
        allowed.required_capability = Some("demo.read".into());
        let mut denied = allowed.clone();
        denied.required_capability = Some("demo.write".into());
        for bridge in 1..=2 {
            // A new bridge knows none of the senders bound to the one before.
            let logins = Logins { count: count.clone(), ..Default::default() };
            let (ready, ready_rx) = std::sync::mpsc::channel();
            let (stop, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let address = bus.address.clone();
            let server = std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async move {
                        let _connection = zbus::connection::Builder::address(address.as_str())
                            .unwrap()
                            .name(dispatch::PLUGIN_BUS_NAME)
                            .unwrap()
                            .serve_at(dispatch::CALLER_OBJECT_PATH, GrantCaller(logins.clone()))
                            .unwrap()
                            .serve_at("/org/opdbus/v1/plugins/demo", GrantBridge(logins))
                            .unwrap()
                            .build()
                            .await
                            .unwrap();
                        ready.send(()).unwrap();
                        let _ = stop_rx.await;
                    });
            });
            ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            for _ in 0..3 {
                dispatch::authorize_mounted(&route, "demo", "record_event", &allowed).unwrap();
                assert!(matches!(
                    dispatch::authorize_mounted(&route, "demo", "record_event", &denied),
                    Err(CallError::Refused(_))
                ));
            }
            assert_eq!(count.load(Ordering::SeqCst), bridge);
            stop.send(()).unwrap();
            server.join().unwrap();
        }
    }
    #[test]
    fn bus_binding_refusal_is_terminal_before_plugin_execution() {
        let bus = TestBus::start();
        let (ready, ready_rx) = std::sync::mpsc::channel();
        let (stop, stop_rx) = tokio::sync::oneshot::channel();
        let server = serve_fixture_bus(
            bus.address.clone(),
            None,
            FixtureCaller {
                bound: Arc::new(Mutex::new(None)),
                refuse: true,
            },
            ready,
            stop_rx,
        );
        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (_fixture, mut fs) = call_fixture_with(CallRoute::Bus {
            address: bus.address.clone(),
            session: "named-session".into(),
        });
        let fh = stage_call(&mut fs, br#"{"event":"arrival"}"#);
        assert_eq!(run_staged(&mut fs, fh), Err(EACCES));
        assert_eq!(handle_json(&fs, fh)["stage"], "register");
        assert_eq!(run_staged(&mut fs, fh), Err(EACCES));
        stop.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn sealed_threetched_call_without_fixture_surface_requires_bus_admission() {
        let bus = TestBus::start();
        let (ready, ready_rx) = std::sync::mpsc::channel();
        let (stop, stop_rx) = tokio::sync::oneshot::channel();
        let server = serve_fixture_bus(
            bus.address.clone(),
            None,
            FixtureCaller {
                bound: Arc::new(Mutex::new(None)),
                refuse: true,
            },
            ready,
            stop_rx,
        );
        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (_fixture, mut fs) = call_fixture_plugin(
            CallRoute::Bus {
                address: bus.address.clone(),
                session: "named-session".into(),
            },
            "threetched",
        );
        assert!(fs.namespace.threetched_surface.is_none());
        let ino = fs
            .namespace
            .nodes
            .values()
            .find(|node| node.path == "/plugins/threetched/operations/record_event/call")
            .unwrap()
            .ino;
        let fh = fs.open_handle(ino, libc::O_RDWR, fs.uid).unwrap();
        {
            let mut handle = fs.open_files[&fh].lock();
            let bytes = br#"{"event":"arrival"}"#;
            handle.bytes.resize(bytes.len(), INPUT_LIMIT).unwrap();
            handle.bytes.bytes.copy_from_slice(bytes);
            handle.dirty = true;
        }
        assert_eq!(run_staged(&mut fs, fh), Err(EACCES));
        assert_eq!(handle_json(&fs, fh)["stage"], "register");
        assert_eq!(run_staged(&mut fs, fh), Err(EACCES));
        stop.send(()).unwrap();
        server.join().unwrap();
    }
    #[test]
    fn fresh_opens_follow_commits_without_invalidating_old_handle() {
        let (directory, workspace, _) = workspace_fixture();
        let state = directory.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let publish = |x: i32| {
            op_core::projection_shm::update_projection_in(state.to_str().unwrap(), "demo", |_| {
                Ok(Some(
                    serde_json::to_vec(&serde_json::json!({"x":x})).unwrap(),
                ))
            })
            .unwrap();
        };
        publish(1);
        let base = workspace
            .store
            .read_view(&workspace.store.current_view_id().unwrap().unwrap())
            .unwrap();
        let schema = workspace
            .store
            .object_for_view(&base, "demo")
            .unwrap()
            .schema;
        let catalog = crate::source::tests::fixture_catalog(directory.path(), &schema);
        let view = workspace
            .store
            .capture_snapshot(catalog.capture_schema_only().unwrap(), false)
            .unwrap();
        let target = ProjectionTarget::View(view.view_id);
        let mut fs = TypedFuse::with_state_dir(workspace.store.clone(), target, state.clone())
            .unwrap()
            .with_catalog_dir(directory.path().join("catalog"))
            .unwrap();
        let data = fs
            .namespace
            .nodes
            .values()
            .find(|node| node.path == "/plugins/demo/data")
            .unwrap()
            .ino;
        fs.namespace.refresh_for_inode(&fs.store, data).unwrap();
        let ino = fs
            .namespace
            .nodes
            .values()
            .find(|node| matches!(&node.kind,NodeKind::LiveFile {pointer,..} if pointer=="/x"))
            .unwrap()
            .ino;
        let first = fs.open_handle(ino, libc::O_RDONLY, fs.uid).unwrap();
        assert_eq!(fs.open_files[&first].lock().readable_bytes(), b"1\n");
        publish(2);
        let second = fs.open_handle(ino, libc::O_RDONLY, fs.uid).unwrap();
        assert_eq!(fs.open_files[&second].lock().readable_bytes(), b"2\n");
        assert_eq!(fs.open_files[&first].lock().readable_bytes(), b"1\n");
        std::fs::remove_file(state.join("demo.json")).unwrap();
        assert!(fs.open_handle(ino, libc::O_RDONLY, fs.uid).is_err());
        assert_eq!(fs.open_files[&first].lock().readable_bytes(), b"1\n");
    }

    #[test]
    #[ignore = "explicit disposable kernel FUSE check; requires root and /dev/fuse"]
    fn upstream_kernel_nonroot_handle_lifecycle() {
        use std::os::unix::{fs::PermissionsExt, process::CommandExt};
        assert_eq!(unsafe { libc::geteuid() }, 0, "run explicitly as root");
        let (directory, mut fs) = call_fixture();
        let binary = crate::threetched_surface::test_fixture_binary(directory.path());
        fs.graft_threetched(ThreetchedSurface::capture(&binary).unwrap())
            .unwrap();
        let slots = fs.slots.clone();
        let budget = fs.budget.clone();
        let jobs = fs.jobs.clone();
        let mountpoint = directory.path().join("mount");
        std::fs::create_dir(&mountpoint).unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let session = fuser::spawn_mount2(
            fs,
            &mountpoint,
            &[
                fuser::MountOption::FSName("threetched-inode-fixture".into()),
                fuser::MountOption::AllowOther,
                fuser::MountOption::DefaultPermissions,
                fuser::MountOption::NoDev,
                fuser::MountOption::NoSuid,
                fuser::MountOption::NoExec,
            ],
        )
        .unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "fuse_fs::tests::upstream_kernel_probe",
                "--ignored",
                "--nocapture",
            ])
            .env("THREETCHED_INODE_TEST_MOUNT", &mountpoint)
            .uid(1001)
            .gid(1001)
            .status()
            .unwrap();
        drop(session);
        assert!(status.success());
        // Session teardown drops all remaining namespace handles and charges.
        drop(slots.take(HANDLE_LIMIT, HANDLE_LIMIT).unwrap());
        drop(budget.take(TOTAL_LIMIT, TOTAL_LIMIT).unwrap());
        drop(jobs.take(JOB_LIMIT, JOB_LIMIT).unwrap());
    }

    #[test]
    #[ignore = "child probe of upstream_kernel_nonroot_handle_lifecycle"]
    fn upstream_kernel_probe() {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(unsafe { libc::geteuid() }, 1001);
        let mount = PathBuf::from(std::env::var_os("THREETCHED_INODE_TEST_MOUNT").unwrap());
        let directory = mount.join("plugins/threetched/operations/self-test");
        let schema = directory.join("input.schema.json");
        let ino = std::fs::metadata(&schema).unwrap().ino();
        for _ in 0..512 {
            let names: Vec<_> = std::fs::read_dir(&directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert!(names.contains(&OsString::from("call")));
            assert_eq!(std::fs::metadata(&schema).unwrap().ino(), ino);
            serde_json::from_slice::<Value>(&std::fs::read(&schema).unwrap()).unwrap();
        }
        for _ in 0..4 {
            let handles: Vec<_> = (0..HANDLE_LIMIT)
                .map(|_| std::fs::File::open(&schema).unwrap())
                .collect();
            assert_eq!(
                std::fs::File::open(&schema).unwrap_err().raw_os_error(),
                Some(libc::ENOMEM)
            );
            drop(handles);
            // RELEASE may follow close asynchronously in the kernel.
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                match std::fs::read(&schema) {
                    Ok(_) => break,
                    Err(error)
                        if error.raw_os_error() == Some(libc::ENOMEM)
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("handle slots did not drain: {error}"),
                }
            }
        }
    }

    #[test]
    fn upstream_open_pins_surface_and_kernel_release_drains_exact_limit() {
        let (directory, mut fs) = call_fixture();
        let binary = crate::threetched_surface::test_fixture_binary(directory.path());
        fs.graft_threetched(ThreetchedSurface::capture(&binary).unwrap())
            .unwrap();
        fs = fs.with_call_owner_uid(unsafe { libc::getuid() }).unwrap();
        let path = "/plugins/threetched/operations/self-test/call";
        let ino = fs
            .namespace
            .nodes
            .values()
            .find(|node| node.path == path)
            .unwrap()
            .ino;
        let surface = fs.namespace.threetched_surface.clone().unwrap();
        for _ in 0..3 {
            let mut handles = Vec::new();
            for _ in 0..HANDLE_LIMIT {
                handles.push(fs.open_handle(ino, libc::O_RDWR, fs.uid).unwrap());
            }
            assert_eq!(fs.open_handle(ino, libc::O_RDWR, fs.uid), Err(libc::ENOMEM));
            fs.refresh_namespace().unwrap();
            assert_eq!(fs.namespace.nodes[&ino].path, path);
            for fh in handles {
                assert!(Arc::ptr_eq(
                    fs.open_files[&fh].lock().surface.as_ref().unwrap(),
                    &surface
                ));
                let (sender, receiver) = std::sync::mpsc::channel();
                fs.submit(ino, fh, 0, PendingReply::Test(sender), true);
                assert_eq!(receiver.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
            }
            drop(fs.slots.take(HANDLE_LIMIT, HANDLE_LIMIT).unwrap());
            drop(fs.budget.take(TOTAL_LIMIT, TOTAL_LIMIT).unwrap());
        }
    }

    #[test]
    fn upstream_rejected_fsync_stays_terminal_under_job_and_byte_exhaustion() {
        let (directory, mut fs) = call_fixture();
        let binary = crate::threetched_surface::test_fixture_binary(directory.path());
        fs.graft_threetched(ThreetchedSurface::capture(&binary).unwrap())
            .unwrap();
        let ino = fs
            .namespace
            .nodes
            .values()
            .find(|node| node.path == "/plugins/threetched/operations/self-test/call")
            .unwrap()
            .ino;
        let fh = fs.open_handle(ino, libc::O_RDWR, fs.uid).unwrap();
        {
            let mut handle = fs.open_files[&fh].lock();
            handle.bytes.resize(2, INPUT_LIMIT).unwrap();
            handle.bytes.bytes.copy_from_slice(b"{}");
            handle.dirty = true;
        }
        let jobs = fs.jobs.take(JOB_LIMIT, JOB_LIMIT).unwrap();
        // Leave no space for a freshly allocated diagnostic.
        let mut held = Vec::new();
        for amount in [DOCUMENT_LIMIT, 8192, 1] {
            while let Ok(charge) = fs.budget.take(amount, TOTAL_LIMIT) {
                held.push(charge);
            }
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        fs.submit(ino, fh, fs.uid, PendingReply::Test(sender), false);
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(2)).unwrap(),
            EBUSY
        );
        assert_eq!(handle_json(&fs, fh)["stage"], "admission");
        assert!(handle_json(&fs, fh)["operation_id"].is_null());
        drop((jobs, held));
        let (sender, receiver) = std::sync::mpsc::channel();
        fs.submit(ino, fh, 0, PendingReply::Test(sender), true);
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(2)).unwrap(),
            EBUSY
        );
        assert!(fs.open_files.is_empty());
        drop(fs.slots.take(HANDLE_LIMIT, HANDLE_LIMIT).unwrap());
        drop(fs.budget.take(TOTAL_LIMIT, TOTAL_LIMIT).unwrap());
        drop(fs.jobs.take(JOB_LIMIT, JOB_LIMIT).unwrap());
    }

    #[test]
    fn upstream_cancelled_before_spawn_keeps_admission_when_diagnostics_cannot_allocate() {
        let (directory, mut fs) = call_fixture();
        let binary = crate::threetched_surface::test_fixture_binary(directory.path());
        fs.graft_threetched(ThreetchedSurface::capture(&binary).unwrap())
            .unwrap();
        let ino = fs
            .namespace
            .nodes
            .values()
            .find(|node| node.path == "/plugins/threetched/operations/self-test/call")
            .unwrap()
            .ino;
        let fh = fs.open_handle(ino, libc::O_RDWR, fs.uid).unwrap();
        {
            let mut handle = fs.open_files[&fh].lock();
            handle.bytes.resize(2, INPUT_LIMIT).unwrap();
            handle.bytes.bytes.copy_from_slice(b"{}");
            handle.dirty = true;
        }
        let mut held = Vec::new();
        for amount in [DOCUMENT_LIMIT, 8192, 1] {
            while let Ok(charge) = fs.budget.take(amount, TOTAL_LIMIT) {
                held.push(charge);
            }
        }
        fs.cancelled.store(true, Ordering::Release);
        assert_eq!(run_staged(&mut fs, fh), Err(EBUSY));
        assert_eq!(handle_json(&fs, fh)["stage"], "admission");
        drop(held);
        let (sender, receiver) = std::sync::mpsc::channel();
        fs.submit(ino, fh, 0, PendingReply::Test(sender), true);
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(2)).unwrap(),
            EBUSY
        );
        drop(fs.budget.take(TOTAL_LIMIT, TOTAL_LIMIT).unwrap());
    }

    #[test]
    fn upstream_discovered_method_executes_exact_flags_and_positionals() {
        use std::os::unix::fs::PermissionsExt;
        let (directory, mut fs) = call_fixture();
        let binary = directory.path().join("discovered-cli");
        std::fs::write(
            &binary,
            r#"#!/bin/sh
case "$*" in
  '--version') printf 'fixture 1\n' ;;
  'config schema') printf '{"type":"object"}\n' ;;
  '--help')
    cat <<'EOF'
Usage: fixture <COMMAND>

Commands:
  widgets  Widget operations
EOF
    ;;
  'widgets --help')
    cat <<'EOF'
Usage: fixture widgets <COMMAND>

Commands:
  publish  Publish one widget
EOF
    ;;
  'widgets publish --help')
    cat <<'EOF'
Usage: fixture widgets publish [OPTIONS] <NAME>

Arguments:
  <NAME>  Widget name

Options:
      --format <FORMAT>  Wire format [possible values: json, yaml]
  -v, --verbose          Verbose output
  -h, --help             Print help
EOF
    ;;
  *) printf '%s\n' "$@" ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        fs.graft_threetched(ThreetchedSurface::capture(&binary).unwrap())
            .unwrap();
        let ino = fs
            .namespace
            .nodes
            .values()
            .find(|node| node.path == "/plugins/threetched/operations/widgets.publish/call")
            .expect("discovered leaf becomes a method")
            .ino;
        let fh = fs.open_handle(ino, libc::O_RDWR, fs.uid).unwrap();
        let input = br#"{"--format":["json"],"--verbose":true,"arguments":["sample"]}"#;
        {
            let mut handle = fs.open_files[&fh].lock();
            handle.bytes.resize(input.len(), INPUT_LIMIT).unwrap();
            handle.bytes.bytes.copy_from_slice(input);
            handle.dirty = true;
        }
        assert_eq!(run_staged(&mut fs, fh), Ok(()));
        assert_eq!(
            handle_json(&fs, fh)["stdout"],
            "widgets\npublish\n--format\njson\n--verbose\n--\nsample\n"
        );
        let surface = fs.namespace.threetched_surface.as_ref().unwrap();
        let invalid = run_threetched_call(
            "widgets.publish",
            br#"{"--invented":true,"arguments":["sample"]}"#,
            Some(surface),
            &fs.budget,
            &fs.cancelled,
        );
        assert!(matches!(invalid, Err(ThreetchedCallError::Arguments(_))));
    }

    #[test]
    fn upstream_exec_uses_captured_binary_and_retains_same_descriptor_receipt() {
        let (directory, mut fs) = call_fixture();
        let binary = crate::threetched_surface::test_fixture_binary(directory.path());
        fs.graft_threetched(ThreetchedSurface::capture(&binary).unwrap())
            .unwrap();
        let ino = fs
            .namespace
            .nodes
            .values()
            .find(|node| node.path == "/plugins/threetched/operations/self-test/call")
            .unwrap()
            .ino;
        let fh = fs.open_handle(ino, libc::O_RDWR, fs.uid).unwrap();
        {
            let mut handle = fs.open_files[&fh].lock();
            handle.bytes.resize(2, INPUT_LIMIT).unwrap();
            handle.bytes.bytes.copy_from_slice(b"{}");
            handle.dirty = true;
        }
        // Discovery can change while this descriptor retains its original surface.
        fs.namespace.threetched_surface = None;
        let (sender, receiver) = std::sync::mpsc::channel();
        fs.submit(ino, fh, fs.uid, PendingReply::Test(sender), false);
        assert_eq!(receiver.recv_timeout(Duration::from_secs(3)).unwrap(), 0);
        assert_eq!(handle_json(&fs, fh)["stdout"], "ok\n");
        assert_eq!(handle_json(&fs, fh)["exit"], 0);
        let (sender, receiver) = std::sync::mpsc::channel();
        fs.submit(ino, fh, 0, PendingReply::Test(sender), true);
        assert_eq!(receiver.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
    }

    #[test]
    fn workspace_rejected_fsync_cannot_commit_on_release() {
        let (_directory, mut fs, ino) = workspace_fixture();
        let fh = fs.open_handle(ino, libc::O_RDWR, fs.uid).unwrap();
        let before = fs
            .node_bytes(&fs.open_files[&fh].lock().node)
            .unwrap()
            .bytes;
        {
            let mut handle = fs.open_files[&fh].lock();
            handle.bytes.resize(2, DOCUMENT_LIMIT).unwrap();
            handle.bytes.bytes.copy_from_slice(b"99");
            handle.dirty = true;
        }
        let jobs = fs.jobs.take(JOB_LIMIT, JOB_LIMIT).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        fs.submit(ino, fh, fs.uid, PendingReply::Test(sender), false);
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(2)).unwrap(),
            EBUSY
        );
        drop(jobs);
        let (sender, receiver) = std::sync::mpsc::channel();
        fs.submit(ino, fh, 0, PendingReply::Test(sender), true);
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(2)).unwrap(),
            EBUSY
        );
        fs.refresh_namespace().unwrap();
        assert_eq!(
            fs.node_bytes(fs.namespace.node(ino).unwrap())
                .unwrap()
                .bytes,
            before
        );
        drop(fs.budget.take(TOTAL_LIMIT, TOTAL_LIMIT).unwrap());
    }

    #[test]
    fn kernel_release_reclaims_nonroot_handles_without_weakening_io_checks() {
        let (_directory, mut fs) = call_fixture();
        let ino = method_node(&fs, "input.schema.json").ino;
        let owner = 1001;
        for _ in 0..HANDLE_LIMIT * 2 {
            let fh = fs.open_handle(ino, libc::O_RDONLY, owner).unwrap();
            assert_eq!(fs.open_files[&fh].lock().check(ino, 0, false), Err(EACCES));
            let (sender, receiver) = std::sync::mpsc::channel();
            fs.submit(ino, fh, 0, PendingReply::Test(sender), false);
            assert_eq!(receiver.recv().unwrap(), EACCES);
            assert!(fs.open_files.contains_key(&fh));
            let (sender, receiver) = std::sync::mpsc::channel();
            fs.submit(ino.wrapping_add(1), fh, 0, PendingReply::Test(sender), true);
            assert_eq!(receiver.recv().unwrap(), EACCES);
            assert!(fs.open_files.contains_key(&fh));
            let (sender, receiver) = std::sync::mpsc::channel();
            fs.submit(ino, fh, 0, PendingReply::Test(sender), true);
            assert_eq!(receiver.recv().unwrap(), 0);
            assert!(fs.open_files.is_empty());
        }
        let slots = fs.slots.take(HANDLE_LIMIT, HANDLE_LIMIT).unwrap();
        let bytes = fs.budget.take(TOTAL_LIMIT, TOTAL_LIMIT).unwrap();
        drop((slots, bytes));
    }
}
