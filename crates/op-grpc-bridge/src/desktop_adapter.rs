//! Guest kernel identity checks for the resolver. A native adapter must still
//! authenticate its protocol and establish an output; no socket is opened here.

use std::{
    collections::HashSet,
    fs,
    io::Read,
    mem::size_of_val,
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        linux::net::SocketAddrExt,
        unix::{fs::MetadataExt, net::UnixStream},
    },
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use nix::sys::socket::{SockType, getsockopt, sockopt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    X11,
    Wayland,
}

/// Only an adapter's existing connection, never an address or door-sent fd.
/// The borrow prevents silently replacing the connection during revalidation.
pub(crate) enum NativePeer<'a> {
    X11(&'a UnixStream),
    Wayland(&'a UnixStream),
}

impl NativePeer<'_> {
    fn socket(&self) -> &UnixStream {
        match self {
            Self::X11(stream) | Self::Wayland(stream) => stream,
        }
    }

    fn check_endpoint(&self, protocol: Protocol, display: &str, runtime: &Path) -> Result<()> {
        let address = self.socket().peer_addr()?;
        match (self, protocol) {
            (Self::X11(_), Protocol::X11) => {
                let endpoint = address.as_pathname().map(|p| p.as_os_str().as_encoded_bytes())
                    .or_else(|| address.as_abstract_name()).context("unnamed display socket")?;
                ensure!(display.strip_prefix(':') == Some(x_number(endpoint)?),
                    "socket does not match the resolved X display");
            }
            (Self::Wayland(_), Protocol::Wayland) => {
                let path = address.as_pathname().context("missing local compositor endpoint")?;
                ensure!(path.parent() == Some(runtime) && path.file_name().is_some(),
                    "compositor outside the session directory");
            }
            _ => bail!("native protocol mismatch"),
        }
        connected(self.socket())
    }

    pub(super) fn pin(
        &self, uid: u32, leader: u32, protocol: Protocol, display: &str, runtime: &Path,
    ) -> Result<Process> {
        self.check_endpoint(protocol, display, runtime)?;
        let process = Process::socket(self.socket(), uid)?;
        // login1 has no authoritative Wayland socket property. Without a
        // stronger compositor attestation only the session leader qualifies.
        ensure!(protocol != Protocol::Wayland || process.pid == leader,
            "unproven compositor owner");
        Ok(process)
    }

    pub(super) fn revalidate(&self, process: &Process) -> Result<()> {
        process.check()?;
        connected(self.socket())
    }
}

fn x_number(endpoint: &[u8]) -> Result<&str> {
    let number = std::str::from_utf8(endpoint)?.strip_prefix("/tmp/.X11-unix/X")
        .context("non-local X endpoint")?;
    ensure!(number.parse::<u16>().is_ok_and(|n| n.to_string() == number), "invalid X endpoint");
    Ok(number)
}

fn unique_server(pids: impl IntoIterator<Item = Result<Option<u32>>>) -> Result<u32> {
    let mut matched = None;
    for pid in pids {
        if let Some(pid) = pid? {
            ensure!(matched.replace(pid).is_none(), "multiple X servers");
        }
    }
    matched.context("native X server not in session")
}

// Linux proc_pid_net(5), AF_UNIX: Flags, Type, St, Inode, optional Path.
// Only consider stream listeners belonging to the already pinned server.
// Do not probe a range of displays or retain other processes' socket names.
fn listening_display(rows: &[u8], sockets: &HashSet<u64>) -> Result<String> {
    displays(rows, Some(sockets))?.context("missing X listener")
}

fn displays(rows: &[u8], sockets: Option<&HashSet<u64>>) -> Result<Option<String>> {
    let mut selected = None;
    for line in rows.split(|&b| b == b'\n').skip(1) {
        let mut fields = line.split(u8::is_ascii_whitespace).filter(|s| !s.is_empty());
        if fields.nth(3) != Some(b"00010000".as_slice())
            || fields.next() != Some(b"0001".as_slice()) || fields.next() != Some(b"01".as_slice()) {
            continue;
        }
        let inode: u64 = std::str::from_utf8(fields.next().context("missing listener inode")?)?.parse()?;
        if sockets.is_some_and(|s| !s.contains(&inode)) { continue; }
        let Some(address) = fields.next() else { continue };
        let path = address.strip_prefix(b"@").unwrap_or(address);
        ensure!(sockets.is_some() || !path.starts_with(b"/run/user/1000/wayland-"),
            "competing guest compositor");
        if !path.starts_with(b"/tmp/.X11-unix/") { continue; }
        ensure!(fields.next().is_none() && line.ends_with(address), "invalid X listener");
        let number = x_number(path)?;
        ensure!(selected.is_none_or(|old| old == number), "multiple X displays");
        selected = Some(number);
    }
    Ok(selected.map(|number| format!(":{number}")))
}

fn listeners(pid: u32) -> Result<Vec<u8>> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let mut rows = Vec::new();
    fs::File::open(format!("/proc/{pid}/net/unix"))?.take(MAX_BYTES + 1).read_to_end(&mut rows)?;
    ensure!(rows.len() as u64 <= MAX_BYTES && rows.ends_with(b"\n"), "invalid guest socket inventory");
    Ok(rows)
}

pub(super) fn single_display() -> Result<Option<String>> {
    displays(&listeners(std::process::id())?, None)
}

pub(super) struct XServer {
    process: Process,
    pub(super) display: String,
}

impl XServer {
    pub(super) fn discover(uid: u32, scope: &[u32]) -> Result<Self> {
        let process = Process::pin(xorg_pid(scope)?, uid)?;
        Self::inspect(process)
    }

    fn inspect(process: Process) -> Result<Self> {
        process.check_network()?;
        let pid = process.pid;
        let mut sockets = HashSet::new();
        for (index, entry) in fs::read_dir(format!("/proc/{pid}/fd"))?.enumerate() {
            ensure!(index < 1024, "X server descriptor inventory exceeds bound");
            let link = fs::read_link(entry?.path())?;
            if let Some(inode) = link.to_str().and_then(|value| value.strip_prefix("socket:["))
                .and_then(|value| value.strip_suffix(']')) {
                sockets.insert(inode.parse::<u64>()?);
            }
        }
        let display = listening_display(&listeners(pid)?, &sockets)?;
        process.check_network()?;
        Ok(Self { process, display })
    }

    // A PAM scope can include a non-dumpable helper. For the dedicated
    // launch unit start from the actual connected peer, not an exe scan of
    // unrelated tasks. The peer must own the guest's sole native display.
    pub(super) fn verify_managed(peer: &Process, scope: &[u32], display: &str) -> Result<()> {
        peer.check_network()?;
        ensure!(scope.contains(&peer.pid) && single_display()?.as_deref() == Some(display)
            && xorg_pid(&[peer.pid])? == peer.pid, "foreign managed X server");
        let owner = Self::inspect(Process::pin(peer.pid, peer.uid)?)?;
        ensure!(owner.display == display, "unowned managed listener");
        peer.check_network()
    }

    pub(super) fn verify(&self, peer: &Process, scope: &[u32]) -> Result<()> {
        self.process.check_network()?;
        ensure!(self.process.pid == peer.pid && xorg_pid(scope)? == peer.pid,
            "connected X server differs from resolved owner");
        peer.check_network()
    }
}

/// The service may create multiple processes. Neither a process name nor
/// an X-looking socket identifies the native server. Match the actual pinned
/// peer to the root-owned guest Xorg image and its one occurrence in the
/// exact scope's GetUnitProcesses result. Never inspect argv or environment.
fn xorg_pid(scope: &[u32]) -> Result<u32> {
    for dir in ["/usr", "/usr/lib", "/usr/lib/xorg"] {
        super::root_directory(dir)?;
    }
    let image = fs::symlink_metadata("/usr/lib/xorg/Xorg")?;
    ensure!(image.is_file() && image.uid() == 0 && image.mode() & 0o022 == 0,
        "untrusted native X server image");
    let servers = scope.iter().map(|pid| {
        let executable = fs::metadata(format!("/proc/{pid}/exe"))?;
        Ok(((executable.dev(), executable.ino()) == (image.dev(), image.ino())).then_some(*pid))
    });
    unique_server(servers)
}

fn connected(stream: &UnixStream) -> Result<()> {
    ensure!(getsockopt(stream, sockopt::SockType)? == SockType::Stream,
        "display is not a stream");
    quiet(stream, libc::POLLRDHUP)
}

fn quiet(fd: &impl AsRawFd, events: i16) -> Result<()> {
    let mut poll = libc::pollfd { fd: fd.as_raw_fd(), events, revents: 0 };
    // SAFETY: one initialized writable pollfd; timeout zero never blocks.
    let result = unsafe { libc::poll(&mut poll, 1, 0) };
    ensure!(result == 0 && poll.revents == 0, "guest peer no longer live");
    Ok(())
}

pub(super) fn agent_uid() -> Result<u32> {
    let uid = nix::unistd::getuid();
    ensure!(!uid.is_root() && uid == nix::unistd::geteuid(), "non-root session owner required");
    let pid = std::process::id();
    check_status(&fs::read_to_string("/proc/self/status")?, pid, uid.as_raw())?;
    Ok(uid.as_raw())
}

fn check_status(status: &str, pid: u32, uid: u32) -> Result<()> {
    let mut ids = status.lines().find_map(|s| s.strip_prefix("Uid:"))
        .context("missing guest user")?.split_ascii_whitespace();
    for _ in 0..4 {
        ensure!(ids.next().and_then(|s| s.parse::<u32>().ok()) == Some(uid), "guest UID changed");
    }
    let mut pids = status.lines().find_map(|s| s.strip_prefix("NSpid:"))
        .context("missing guest namespace")?.split_ascii_whitespace();
    ensure!(ids.next().is_none() && pids.next().and_then(|s| s.parse::<u32>().ok()) == Some(pid)
        && pids.next().is_none(), "foreign PID namespace");
    Ok(())
}

pub(super) struct Process {
    pub(super) pid: u32,
    uid: u32,
    lifetime: OwnedFd,
    service: bool,
}

impl Process {
    /// For an owner PID obtained from the pinned guest manager. The caller
    /// repeats the authoritative mapping after acquiring this lifetime.
    pub(super) fn pin(pid: u32, uid: u32) -> Result<Self> {
        let process = Self::open_pid(pid, uid, false)?;
        process.check()?;
        Ok(process)
    }

    /// The non-dumpable agent's namespace symlinks are deliberately not
    /// ptrace-readable. Its PID must also match both the unique bus owner
    /// and PID 1's exact service invocation. Native peers still use pin().
    pub(super) fn pin_service(pid: u32, uid: u32) -> Result<Self> {
        let process = Self::open_pid(pid, uid, true)?;
        process.check_service()?;
        Ok(process)
    }

    fn open_pid(pid: u32, uid: u32, service: bool) -> Result<Self> {
        ensure!(pid > 0 && pid <= i32::MAX as u32, "invalid guest process");
        // SAFETY: pidfd_open accepts scalar arguments and returns a fresh fd.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 { return Err(std::io::Error::last_os_error().into()); }
        // SAFETY: successful pidfd_open transferred ownership of this fd.
        let lifetime = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        Ok(Self { pid, uid, lifetime, service })
    }

    pub(super) async fn exited(&self) {
        use tokio::io::{Interest, unix::AsyncFd};
        if let Ok(fd) = AsyncFd::with_interest(self.lifetime.as_fd(), Interest::READABLE) {
            let _ = fd.readable().await;
        }
    }

    /// The socket's original peer, never a new pidfd opened by a recycled PID.
    pub(super) fn socket(stream: &impl AsFd, uid: u32) -> Result<Self> {
        Self::socket_with(stream, uid, false)
    }

    /// The user manager owns the socket-activated session bus listener. Its
    /// PID/InvocationID and D-Bus owner are checked by the caller; native
    /// display and session peers still use socket().
    pub(super) fn socket_service(stream: &impl AsFd, uid: u32) -> Result<Self> {
        Self::socket_with(stream, uid, true)
    }

    fn socket_with(stream: &impl AsFd, uid: u32, service: bool) -> Result<Self> {
        let credentials = getsockopt(stream, sockopt::PeerCredentials)?;
        ensure!(credentials.uid() == uid && credentials.pid() > 0, "foreign guest peer");
        let mut fd = -1i32;
        let mut length = size_of_val(&fd) as libc::socklen_t;
        // SAFETY: live socket, initialized output length and matching writable fd.
        let result = unsafe {
            libc::getsockopt(stream.as_fd().as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERPIDFD,
                (&mut fd as *mut i32).cast(), &mut length)
        };
        if result != 0 { return Err(std::io::Error::last_os_error().into()); }
        ensure!(fd >= 0, "missing guest peer lifetime");
        // SAFETY: SO_PEERPIDFD transferred a new owned fd.
        let lifetime = unsafe { OwnedFd::from_raw_fd(fd) };
        ensure!(length as usize == size_of_val(&fd), "invalid guest peer lifetime");
        let process = Self { pid: credentials.pid() as u32, uid, lifetime, service };
        process.check()?;
        Ok(process)
    }

    fn check_network(&self) -> Result<()> {
        let ours = fs::metadata("/proc/self/ns/net")?;
        let theirs = fs::metadata(format!("/proc/{}/ns/net", self.pid))?;
        ensure!((ours.dev(), ours.ino()) == (theirs.dev(), theirs.ino()), "foreign display network");
        self.check()
    }

    pub(super) fn check_service(&self) -> Result<()> {
        quiet(&self.lifetime, libc::POLLIN)?;
        let pid = self.pid;
        check_status(&fs::read_to_string(format!("/proc/{pid}/status"))?, pid, self.uid)?;
        quiet(&self.lifetime, libc::POLLIN)
    }

    pub(super) fn check(&self) -> Result<()> {
        self.check_service()?;
        let pid = self.pid;
        // The fixed root-owned guest system bus and PID 1 are separately
        // checked via SO_PEERCRED, NSpid and unique D-Bus credentials.
        // Every session-side process must share the agent's namespaces.
        if self.uid != 0 && !self.service {
            for ns in ["pid", "user", "mnt"] {
                let ours = fs::metadata(format!("/proc/self/ns/{ns}"))?;
                let theirs = fs::metadata(format!("/proc/{pid}/ns/{ns}"))?;
                ensure!((ours.dev(), ours.ino()) == (theirs.dev(), theirs.ino()),
                    "session owner changed namespaces");
            }
        }
        quiet(&self.lifetime, libc::POLLIN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_competing_display_blocks_the_managed_peer() {
        let empty = b"Num RefCount Protocol Flags Type St Inode Path\n";
        let single = "0: 2 0 00010000 0001 01 22 /tmp/.X11-unix/X2\n";
        let other = "0: 2 0 00010000 0001 01 23 @/tmp/.X11-unix/X4\n";
        let wayland = "0: 2 0 00010000 0001 01 44 /run/user/1000/wayland-0\n";
        assert!(displays(empty, None).unwrap().is_none());
        assert_eq!(displays(format!("head\n{single}").as_bytes(), None).unwrap().as_deref(), Some(":2"));
        assert!(displays(format!("head\n{single}{other}").as_bytes(), None).is_err());
        assert!(displays(format!("head\n{wayland}").as_bytes(), None).is_err());
    }

    #[test]
    fn only_a_unique_listening_display_held_by_the_server_is_a_hint() {
        let sockets = [51, 52].into_iter().collect();
        let rows = "Num RefCount Protocol Flags Type St Inode Path\n\
            0: 2 0 00010000 0001 01 22 /tmp/.X11-unix/X2\n\
            0: 2 0 00000000 0001 03 51 /tmp/.X11-unix/X3\n\
            0: 2 0 00010000 0001 01 51 @/tmp/.X11-unix/X47\n\
            0: 2 0 00010000 0001 01 52 /tmp/.X11-unix/X47\n";
        assert_eq!(listening_display(rows.as_bytes(), &sockets).unwrap(), ":47");
        let two = rows.replace("52 /tmp/.X11-unix/X47", "52 /tmp/.X11-unix/X48");
        assert!(listening_display(two.as_bytes(), &sockets).is_err());
        assert!(listening_display(rows.as_bytes(), &Default::default()).is_err());
    }

    #[test]
    fn an_external_x_server_needs_a_canonical_endpoint_even_without_a_login_display() {
        let endpoint = b"/tmp/.X11-unix/X47";
        assert_eq!(x_number(endpoint).unwrap(), "47");
        for path in ["X47", "/tmp/.X11-unix/X047", "/tmp/.X11-unix/X0/../X47",
            "/tmp/.X11-unix/X", "/tmp/.X11-unix/X-1", "/run/user/5/wayland-0"] {
            assert!(x_number(path.as_bytes()).is_err());
        }
    }

    #[test]
    fn an_unrelated_or_second_x_server_cannot_replace_the_designated_peer() {
        assert_eq!(unique_server([Ok(None), Ok(Some(22))]).unwrap(), 22);
        assert!(unique_server([Ok(Some(22)), Ok(Some(23))]).is_err());
        assert!(unique_server([Ok(Some(22)), Err(anyhow::anyhow!("unknown image"))]).is_err());
        assert!(unique_server([Ok(None)]).is_err());
    }

    #[test]
    fn unnamed_door_socket_cannot_be_a_native_display_peer() {
        let (door, _other) = UnixStream::pair().unwrap();
        let runtime = Path::new("/run/user/1001");
        for peer in [NativePeer::X11(&door), NativePeer::Wayland(&door)] {
            assert!(peer.check_endpoint(Protocol::X11, ":1", runtime).is_err());
            assert!(peer.check_endpoint(Protocol::Wayland, ":1", runtime).is_err());
        }
    }

    #[test]
    fn a_connected_socket_does_not_outlive_its_original_peer() {
        let (socket, peer) = UnixStream::pair().unwrap();
        connected(&socket).unwrap();
        drop(peer);
        assert!(connected(&socket).is_err());
    }

    #[test]
    fn effective_uid_alone_cannot_hide_a_privileged_or_nested_owner() {
        assert!(check_status("Uid:\t8 8 8 8\nNSpid:\t71\n", 71, 8).is_ok());
        for status in ["Uid:\t0 8 0 8\nNSpid:\t71\n", "Uid:\t8 8 8 8\nNSpid:\t71 1\n", "Uid:\t8 8 8 8\n"] {
            assert!(check_status(status, 71, 8).is_err());
        }
    }
}
