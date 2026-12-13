//! Trusted local handoff for an already-authenticated browser login.
//!
//! One root-owned Unix control connection represents exactly one admitted login
//! generation. Its first fixed-width frame contains the committed lifetime
//! session ID. After the bridge resolves that session against the current sled,
//! every later message contains only one `SCM_RIGHTS` TCP descriptor. Browser
//! bytes, addresses and request fields never select an identity.
//!
//! This is the host half of the contract. The pre-merge transport owner must
//! already know which admitted login owns each untouched socket. A network
//! relay, Cloudflare route, SNI value, Host header, source address, listener
//! port, chat ID or browser-supplied credential is not an identity source here.

use std::collections::HashMap;
use std::fs;
use std::io::{self, IoSliceMut, Read as _, Write as _};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{
    FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Component, Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::runtime::Runtime;

const DEFAULT_SOCKET: &str = "/run/opdbus/browser-login-owner.sock";
const DEFAULT_READINESS: &str = "/run/opdbus/runit-ready/browser-login-owner";
const LOGIN_MAGIC: [u8; 8] = *b"3LOGIN1\0";
const LOGIN_FRAME_BYTES: usize = LOGIN_MAGIC.len() + 16;
const ACK: u8 = 0x06;
const STREAM: u8 = 0x01;
const MAX_ACTIVE_CONTROLS: usize = 128;
const MAX_NEGOTIATING_CONTROLS: usize = 16;
const MAX_CONTROL_TASKS: usize = MAX_ACTIVE_CONTROLS + MAX_NEGOTIATING_CONTROLS;
const LOGIN_DEADLINE: Duration = Duration::from_secs(5);
const UPGRADE_SESSION_ENV: &str = "OP_BROWSER_LOGIN_UPGRADE_SESSION_ID";
const UPGRADE_RECEIPT_ENV: &str = "OP_BROWSER_LOGIN_UPGRADE_RECEIPT_SHA256";
const ADAPTER_EXECUTABLE: &str = "/usr/local/libexec/op-dbus/bin/op-browser-route-adapter";
const ADAPTER_SUPERVISE_PID: &str =
    "/etc/runit/sv/op-browser-route-adapter/supervise/pid";

pub(crate) fn configured_root_upgrade() -> Result<Option<(String, String)>> {
    let session = std::env::var(UPGRADE_SESSION_ENV).ok();
    let receipt = std::env::var(UPGRADE_RECEIPT_ENV).ok();
    let (session_id, receipt_sha256) = match (session, receipt) {
        (None, None) => return Ok(None),
        (Some(session_id), Some(receipt_sha256)) => (session_id, receipt_sha256),
        _ => anyhow::bail!("browser login upgrade settings must be supplied together"),
    };
    ensure!(
        uuid::Uuid::parse_str(&session_id)
            .is_ok_and(|session| !session.is_nil() && session.to_string() == session_id),
        "browser login upgrade session is not canonical"
    );
    ensure!(
        receipt_sha256.len() == 64
            && receipt_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
        "browser login upgrade receipt digest is not lowercase SHA-256"
    );
    Ok(Some((session_id, receipt_sha256)))
}

struct LoginUpgrade {
    session_id: String,
    receipt_sha256: String,
    running_or_completed: AtomicBool,
}

impl LoginUpgrade {
    fn from_env() -> Result<Option<Arc<Self>>> {
        let Some((session_id, receipt_sha256)) = configured_root_upgrade()? else {
            return Ok(None);
        };
        Ok(Some(Arc::new(Self {
            session_id,
            receipt_sha256,
            running_or_completed: AtomicBool::new(false),
        })))
    }

    fn claim(&self, session_id: &str) -> bool {
        self.session_id == session_id
            && self
                .running_or_completed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    fn retry_after_failure(&self) {
        self.running_or_completed.store(false, Ordering::Release);
    }
}

fn normalized_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.file_name().is_some()
        && path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
}

fn protected_parent(path: &Path, purpose: &str) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{purpose} has no parent"))?;
    let metadata = fs::symlink_metadata(parent)?;
    ensure!(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == 0
            && metadata.permissions().mode() & 0o022 == 0,
        "{purpose} parent is not protected"
    );
    Ok(())
}

fn process_start_ticks() -> Result<u64> {
    let stat = fs::read_to_string("/proc/self/stat")?;
    stat.rsplit_once(") ")
        .context("invalid browser login owner process record")?
        .1
        .split_ascii_whitespace()
        .nth(19)
        .context("browser login owner process start is absent")?
        .parse()
        .context("browser login owner process start is invalid")
}

struct ReadinessState {
    current: HashMap<String, (u64, uuid::Uuid)>,
}

struct Readiness {
    path: PathBuf,
    pid: u32,
    start_ticks: u64,
    state: Mutex<ReadinessState>,
}

impl Readiness {
    fn from_env() -> Result<Arc<Self>> {
        let path = std::env::var_os("OP_BROWSER_LOGIN_OWNER_READY_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_READINESS));
        ensure!(
            normalized_absolute(&path),
            "browser login owner readiness path must be absolute and normalized"
        );
        protected_parent(&path, "browser login owner readiness path")?;
        let readiness = Arc::new(Self {
            path,
            pid: std::process::id(),
            start_ticks: process_start_ticks()?,
            state: Mutex::new(ReadinessState {
                current: HashMap::new(),
            }),
        });
        readiness.publish(0)?;
        Ok(readiness)
    }

    fn publish(&self, active: usize) -> Result<()> {
        let parent = self
            .path
            .parent()
            .context("browser login owner readiness path has no parent")?;
        let temporary = parent.join(format!(
            ".browser-login-owner-{}-{}",
            self.pid,
            uuid::Uuid::new_v4().simple()
        ));
        let result = (|| -> Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temporary)?;
            serde_json::to_writer(
                &mut file,
                &serde_json::json!({
                    "schema": "opdbus.browser-login-owner-ready.v1",
                    "pid": self.pid,
                    "start_time_ticks": self.start_ticks,
                    "owner_control_bound": active > 0,
                    "active_login_generations": active,
                    "browser_route_ready": false,
                    "browser_route_ready_reason": "guest mount and initial hydration require separate verification"
                }),
            )?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)?;
            let metadata = fs::symlink_metadata(&self.path)?;
            ensure!(
                metadata.is_file()
                    && metadata.uid() == 0
                    && metadata.permissions().mode() & 0o077 == 0,
                "browser login owner readiness receipt is not protected"
            );
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    fn remove_own_receipt(&self) {
        let owned = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path)
            .ok()
            .and_then(|file| serde_json::from_reader::<_, serde_json::Value>(file).ok())
            .is_some_and(|receipt| {
                receipt["pid"].as_u64() == Some(u64::from(self.pid))
                    && receipt["start_time_ticks"].as_u64() == Some(self.start_ticks)
            });
        if owned {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn bind(self: &Arc<Self>, session_id: &str, generation: u64) -> Result<ReadinessLease> {
        let token = uuid::Uuid::new_v4();
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => {
                self.remove_own_receipt();
                anyhow::bail!("browser login owner readiness is unavailable");
            }
        };
        if !state.current.contains_key(session_id) {
            state.current.try_reserve(1)?;
        }
        ensure!(
            state
                .current
                .get(session_id)
                .is_none_or(|(current, _)| *current < generation),
            "browser login route was replaced before readiness binding"
        );
        let previous = state
            .current
            .insert(session_id.to_owned(), (generation, token));
        if let Err(error) = self.publish(state.current.len()) {
            match previous {
                Some(previous) => {
                    state.current.insert(session_id.to_owned(), previous);
                }
                None => {
                    state.current.remove(session_id);
                }
            }
            return Err(error);
        }
        Ok(ReadinessLease {
            readiness: self.clone(),
            session_id: session_id.to_owned(),
            generation,
            token,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Readiness {
    fn drop(&mut self) {
        self.remove_own_receipt();
    }
}

struct ReadinessLease {
    readiness: Arc<Readiness>,
    session_id: String,
    generation: u64,
    token: uuid::Uuid,
}

impl Drop for ReadinessLease {
    fn drop(&mut self) {
        let mut state = match self.readiness.state.lock() {
            Ok(state) => state,
            Err(_) => {
                self.readiness.remove_own_receipt();
                tracing::error!("browser login owner readiness state poisoned");
                return;
            }
        };
        if state.current.get(&self.session_id) != Some(&(self.generation, self.token)) {
            return;
        }
        state.current.remove(&self.session_id);
        if let Err(error) = self.readiness.publish(state.current.len()) {
            self.readiness.remove_own_receipt();
            tracing::error!(%error, "browser login owner readiness update failed");
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SocketIdentity {
    device: u64,
    inode: u64,
    uid: u32,
    ctime: i64,
    ctime_nsec: i64,
}

impl SocketIdentity {
    fn read(path: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.file_type().is_socket() && metadata.uid() == 0,
            "browser login owner path is not a root-owned Unix socket"
        );
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        })
    }

    fn same_inode(self, other: Self) -> bool {
        self.device == other.device && self.inode == other.inode && self.uid == other.uid
    }
}

struct SocketPath {
    path: PathBuf,
    identity: SocketIdentity,
    _lock: fs::File,
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        // Never unlink a successor or an operator-provided replacement.
        if SocketIdentity::read(&self.path).ok() == Some(self.identity) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn acquire_owner_lock(path: &Path) -> Result<fs::File> {
    let lock_path = path.with_extension("owner.lock");
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .with_context(|| format!("open browser login owner lock {}", lock_path.display()))?;
    let metadata = lock.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == 0
            && metadata.nlink() == 1
            && metadata.permissions().mode() & 0o077 == 0,
        "browser login owner lock is not protected"
    );
    // SAFETY: lock owns a live descriptor and LOCK_NB prevents startup from blocking.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error())
            .context("browser login owner socket already has an owner");
    }
    Ok(lock)
}

async fn bind_owner_socket(path: &Path) -> Result<(UnixListener, SocketPath)> {
    let lock = acquire_owner_lock(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => {
            let stale = SocketIdentity::read(path)?;
            match tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path)).await {
                Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                Ok(Err(error)) => {
                    return Err(error).context("cannot prove browser login owner socket stale");
                }
                Ok(Ok(_)) => anyhow::bail!("browser login owner socket has a live listener"),
                Err(_) => anyhow::bail!("browser login owner socket liveness check timed out"),
            }
            ensure!(
                SocketIdentity::read(path)? == stale,
                "browser login owner socket changed during stale check"
            );
            fs::remove_file(path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let listener = UnixListener::bind(path)
        .with_context(|| format!("bind browser login owner socket {}", path.display()))?;
    let created = SocketIdentity::read(path)?;
    let configured = (|| -> Result<SocketIdentity> {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let identity = SocketIdentity::read(path)?;
        ensure!(
            identity.same_inode(created)
                && fs::symlink_metadata(path)?.permissions().mode() & 0o777 == 0o600,
            "browser login owner socket changed during bind"
        );
        Ok(identity)
    })();
    let identity = match configured {
        Ok(identity) => identity,
        Err(error) => {
            drop(listener);
            if SocketIdentity::read(path)
                .is_ok_and(|current| current.same_inode(created))
            {
                let _ = fs::remove_file(path);
            }
            return Err(error).context("configure browser login owner socket");
        }
    };
    Ok((
        listener,
        SocketPath {
            path: path.to_owned(),
            identity,
            _lock: lock,
        },
    ))
}

/// Pins the connector process while its control connection owns a route.
struct PeerLifetime(tokio::io::unix::AsyncFd<OwnedFd>);

fn supervised_adapter_pid() -> Result<u32> {
    let path = Path::new(ADAPTER_SUPERVISE_PID);
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .context("open browser route adapter supervision PID")?;
    let before = file.metadata()?;
    ensure!(
        before.is_file()
            && before.uid() == 0
            && before.nlink() == 1
            && before.permissions().mode() & 0o022 == 0
            && before.len() <= 32,
        "browser route adapter supervision PID is not protected"
    );
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let value = text.strip_suffix('\n').unwrap_or(&text);
    ensure!(
        !value.is_empty()
            && value.bytes().all(|byte| byte.is_ascii_digit())
            && !value.starts_with('0'),
        "browser route adapter supervision PID is invalid"
    );
    let pid = value.parse::<u32>()?;
    let current = fs::symlink_metadata(path)?;
    ensure!(
        current.dev() == before.dev() && current.ino() == before.ino(),
        "browser route adapter supervision PID changed while opening"
    );
    Ok(pid)
}

fn verify_adapter_peer(pid: u32) -> Result<()> {
    ensure!(
        supervised_adapter_pid()? == pid,
        "browser login owner peer is not the supervised route adapter"
    );
    let expected = fs::metadata(ADAPTER_EXECUTABLE)
        .context("read expected browser route adapter executable")?;
    let actual = fs::metadata(format!("/proc/{pid}/exe"))
        .context("read browser login owner peer executable")?;
    ensure!(
        expected.is_file()
            && expected.uid() == 0
            && expected.permissions().mode() & 0o022 == 0
            && expected.dev() == actual.dev()
            && expected.ino() == actual.ino(),
        "browser login owner peer executable differs from the active release adapter"
    );
    Ok(())
}

impl PeerLifetime {
    fn capture(stream: &UnixStream) -> Result<Self> {
        let credentials = stream.peer_cred()?;
        ensure!(
            credentials.uid() == 0,
            "browser login owner is not host root"
        );
        let pid = credentials
            .pid()
            .and_then(|pid| u32::try_from(pid).ok())
            .context("browser login owner PID is unavailable")?;
        let mut fd: libc::c_int = -1;
        let mut length = std::mem::size_of_val(&fd) as libc::socklen_t;
        // SAFETY: stream remains open and fd/length are correctly sized outputs.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERPIDFD,
                (&mut fd as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error())
                .context("browser login owner lifetime unavailable");
        }
        ensure!(fd >= 0, "browser login owner lifetime is invalid");
        // SAFETY: successful SO_PEERPIDFD returned a new close-on-exec descriptor.
        let lifetime = Self(tokio::io::unix::AsyncFd::new(unsafe {
            OwnedFd::from_raw_fd(fd)
        })?);
        ensure!(
            length as usize == std::mem::size_of::<libc::c_int>(),
            "browser login owner lifetime is invalid"
        );
        lifetime.revalidate()?;
        verify_adapter_peer(pid)?;
        Ok(lifetime)
    }

    fn revalidate(&self) -> Result<()> {
        let mut poll = libc::pollfd {
            fd: self.0.get_ref().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll points to one initialized descriptor and timeout zero cannot block.
        let result = unsafe { libc::poll(&mut poll, 1, 0) };
        if result < 0 {
            return Err(io::Error::last_os_error())
                .context("browser login owner lifetime unavailable");
        }
        ensure!(
            result == 0 && poll.revents == 0,
            "browser login owner exited"
        );
        Ok(())
    }

    async fn exited(&self) -> Result<()> {
        self.0
            .readable()
            .await
            .context("observe browser login owner lifetime")?;
        Ok(())
    }
}

struct ControlByte {
    value: u8,
    descriptors: Vec<OwnedFd>,
}

fn receive_nonblocking(fd: RawFd) -> io::Result<Option<ControlByte>> {
    let mut value = [0u8; 1];
    let mut vectors = [IoSliceMut::new(&mut value)];
    let mut ancillary = nix::cmsg_space!([RawFd; 4]);
    let (bytes, flags, controls) = {
        let message = recvmsg::<()>(
            fd,
            &mut vectors,
            Some(&mut ancillary),
            MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_CMSG_CLOEXEC,
        )
        .map_err(|error| io::Error::from_raw_os_error(error as i32))?;
        (
            message.bytes,
            message.flags,
            message.cmsgs().collect::<Vec<_>>(),
        )
    };
    let mut descriptors = Vec::new();
    let mut unexpected = false;
    for control in controls {
        match control {
            ControlMessageOwned::ScmRights(received) => {
                for descriptor in received {
                    // SAFETY: recvmsg transferred each SCM_RIGHTS descriptor to this process.
                    descriptors.push(unsafe { OwnedFd::from_raw_fd(descriptor) });
                }
            }
            _ => unexpected = true,
        }
    }
    if flags.intersects(MsgFlags::MSG_CTRUNC | MsgFlags::MSG_TRUNC) || unexpected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid browser login owner control message",
        ));
    }
    if bytes == 0 {
        if descriptors.is_empty() {
            return Ok(None);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "descriptor arrived without browser login owner control data",
        ));
    }
    Ok(Some(ControlByte {
        value: value[0],
        descriptors,
    }))
}

async fn receive(stream: &UnixStream) -> io::Result<Option<ControlByte>> {
    loop {
        stream.readable().await?;
        match stream.try_io(tokio::io::Interest::READABLE, || {
            receive_nonblocking(stream.as_raw_fd())
        }) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
}

fn control_interrupted(result: io::Result<Option<ControlByte>>) -> Result<()> {
    match result? {
        None => anyhow::bail!("browser login owner control connection closed"),
        Some(_) => anyhow::bail!("browser login owner sent data before acknowledgment"),
    }
}

async fn acknowledge(stream: &UnixStream) -> io::Result<()> {
    loop {
        stream.writable().await?;
        match stream.try_write(&[ACK]) {
            Ok(1) => return Ok(()),
            Ok(_) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
    }
}

async fn receive_login(stream: &UnixStream) -> Result<String> {
    let mut frame = [0u8; LOGIN_FRAME_BYTES];
    for byte in &mut frame {
        let control = receive(stream)
            .await?
            .context("browser login owner closed before binding a session")?;
        ensure!(
            control.descriptors.is_empty(),
            "browser login frame must not carry a descriptor"
        );
        *byte = control.value;
    }
    ensure!(
        frame[..LOGIN_MAGIC.len()] == LOGIN_MAGIC,
        "browser login owner protocol mismatch"
    );
    let session = uuid::Uuid::from_slice(&frame[LOGIN_MAGIC.len()..])?;
    ensure!(!session.is_nil(), "browser login session is nil");
    Ok(session.to_string())
}

fn socket_option(fd: RawFd, option: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: fd is borrowed and value/length are correctly sized outputs.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of_val(&value) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid handed-off socket option",
        ));
    }
    Ok(value)
}

fn adopt_tcp(descriptor: OwnedFd) -> Result<tokio::net::TcpStream> {
    let fd = descriptor.as_raw_fd();
    ensure!(
        socket_option(fd, libc::SO_TYPE)? == libc::SOCK_STREAM,
        "handed-off descriptor is not a stream socket"
    );
    ensure!(
        matches!(
            socket_option(fd, libc::SO_DOMAIN)?,
            libc::AF_INET | libc::AF_INET6
        ),
        "handed-off descriptor is not an Internet socket"
    );
    ensure!(
        socket_option(fd, libc::SO_PROTOCOL)? == libc::IPPROTO_TCP,
        "handed-off descriptor is not TCP"
    );
    ensure!(
        socket_option(fd, libc::SO_ACCEPTCONN)? == 0,
        "handed-off descriptor is a listener"
    );
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&address) as libc::socklen_t;
    // SAFETY: address and length are valid outputs; success proves a connected peer.
    if unsafe {
        libc::getpeername(
            fd,
            (&mut address as *mut libc::sockaddr_storage).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error()).context("handed-off TCP socket is not connected");
    }
    let raw = descriptor.into_raw_fd();
    // SAFETY: ownership was transferred out of descriptor exactly once.
    let socket = unsafe { std::net::TcpStream::from_raw_fd(raw) };
    socket.set_nonblocking(true)?;
    Ok(tokio::net::TcpStream::from_std(socket)?)
}

async fn own_login(
    runtime: Arc<Runtime>,
    readiness: Arc<Readiness>,
    upgrade: Option<Arc<LoginUpgrade>>,
    stream: UnixStream,
    peer: PeerLifetime,
    negotiation: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    let session_id = tokio::time::timeout(LOGIN_DEADLINE, receive_login(&stream))
        .await
        .context("browser login owner negotiation timed out")??;
    peer.revalidate()?;
    let route = tokio::select! {
        biased;
        control = receive(&stream) => return control_interrupted(control),
        exited = peer.exited() => {
            exited?;
            anyhow::bail!("browser login owner exited");
        }
        route = crate::runtime_fuse::establish_browser_route(&runtime, &session_id) => route?,
    };
    peer.revalidate()?;
    ensure!(
        route.is_active(),
        "browser login route was replaced during admission"
    );
    let _ready = readiness.bind(route.session_id(), route.generation())?;
    ensure!(
        route.is_active(),
        "browser login route was replaced during admission"
    );
    tokio::select! {
        biased;
        control = receive(&stream) => return control_interrupted(control),
        exited = peer.exited() => {
            exited?;
            anyhow::bail!("browser login owner exited");
        }
        _ = route.ended() => return Ok(()),
        result = acknowledge(&stream) => result?,
    }
    drop(negotiation);

    if let Some(upgrade) = upgrade.filter(|upgrade| upgrade.claim(route.session_id())) {
        let receipt = upgrade.receipt_sha256.clone();
        let session_id = route.session_id().to_owned();
        let task = route.spawn_own_root_upgrade(runtime.clone(), receipt);
        tokio::spawn(async move {
            match task.await {
                Ok(Ok(())) => {
                    tracing::info!(%session_id, "configured login-owned root upgrade finished");
                }
                Ok(Err(error)) => {
                    upgrade.retry_after_failure();
                    tracing::warn!(%session_id, %error, "configured login-owned root upgrade failed");
                }
                Err(error) => {
                    upgrade.retry_after_failure();
                    tracing::warn!(%session_id, %error, "configured login-owned root upgrade task stopped");
                }
            }
        });
    }

    loop {
        let control = match tokio::select! {
            biased;
            control = receive(&stream) => control?,
            _ = route.ended() => return Ok(()),
            exited = peer.exited() => {
                exited?;
                anyhow::bail!("browser login owner exited");
            }
        } {
            Some(control) => control,
            None => return Ok(()),
        };
        peer.revalidate()?;
        ensure!(
            control.value == STREAM && control.descriptors.len() == 1,
            "browser stream handoff must carry exactly one TCP descriptor"
        );
        let descriptor = control
            .descriptors
            .into_iter()
            .next()
            .context("browser stream descriptor disappeared")?;
        let browser = adopt_tcp(descriptor)?;
        tokio::select! {
            biased;
            control = receive(&stream) => return control_interrupted(control),
            exited = peer.exited() => {
                exited?;
                anyhow::bail!("browser login owner exited");
            }
            _ = route.ended() => return Ok(()),
            result = route.admit_stream(&runtime, browser) => result?,
        }
        tokio::select! {
            biased;
            control = receive(&stream) => return control_interrupted(control),
            exited = peer.exited() => {
                exited?;
                anyhow::bail!("browser login owner exited");
            }
            _ = route.ended() => return Ok(()),
            result = acknowledge(&stream) => result?,
        }
    }
}

pub(crate) struct BrowserLoginOwner {
    listener: UnixListener,
    _path: SocketPath,
    readiness: Arc<Readiness>,
    runtime: Arc<Runtime>,
    upgrade: Option<Arc<LoginUpgrade>>,
}

impl BrowserLoginOwner {
    pub(crate) async fn bind_from_env(runtime: Arc<Runtime>) -> Result<Self> {
        ensure!(
            nix::unistd::geteuid().is_root(),
            "browser login owner requires the bridge's root service identity"
        );
        let path = std::env::var_os("OP_BROWSER_LOGIN_OWNER_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
        ensure!(
            normalized_absolute(&path),
            "browser login owner socket path must be absolute and normalized"
        );
        protected_parent(&path, "browser login owner socket")?;
        let (listener, owned_path) = bind_owner_socket(&path).await?;
        let readiness = Readiness::from_env()?;
        let upgrade = LoginUpgrade::from_env()?;
        tracing::info!(socket = %path.display(), "browser login owner control socket listening");
        Ok(Self {
            listener,
            _path: owned_path,
            readiness,
            runtime,
            upgrade,
        })
    }

    pub(crate) async fn serve(self, mut stop: watch::Receiver<bool>) -> Result<()> {
        // Active sessions may fill the route registry's 128 slots. Separate
        // negotiation headroom lets a new generation for one of those same
        // sessions enter and atomically replace it instead of deadlocking on
        // the old control task's capacity permit.
        let control_slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_TASKS));
        let negotiations = Arc::new(tokio::sync::Semaphore::new(MAX_NEGOTIATING_CONTROLS));
        let mut control_tasks = JoinSet::new();
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    let _ = changed;
                    control_tasks.abort_all();
                    while control_tasks.join_next().await.is_some() {}
                    return Ok(());
                }
                accepted = self.listener.accept() => {
                    let (stream, _) = accepted.context("accept browser login owner control")?;
                    let control_permit = match control_slots.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            tracing::warn!("browser login owner control capacity exhausted");
                            continue;
                        }
                    };
                    let negotiation_permit = match negotiations.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            tracing::warn!("browser login owner negotiation capacity exhausted");
                            continue;
                        }
                    };
                    let peer = match PeerLifetime::capture(&stream) {
                        Ok(peer) => peer,
                        Err(error) => {
                            tracing::warn!(%error, "browser login owner peer refused");
                            continue;
                        }
                    };
                    let runtime = self.runtime.clone();
                    let readiness = self.readiness.clone();
                    let upgrade = self.upgrade.clone();
                    control_tasks.spawn(async move {
                        let _control_permit = control_permit;
                        if let Err(error) = own_login(
                            runtime,
                            readiness,
                            upgrade,
                            stream,
                            peer,
                            negotiation_permit,
                        )
                        .await
                        {
                            tracing::warn!(%error, "browser login owner generation closed");
                        }
                    });
                }
                completed = control_tasks.join_next(), if !control_tasks.is_empty() => {
                    if let Some(Err(error)) = completed {
                        tracing::warn!(%error, "browser login owner task failed");
                    }
                }
            }
        }
    }

    pub(crate) fn readiness_path(&self) -> &Path {
        self.readiness.path()
    }
}
