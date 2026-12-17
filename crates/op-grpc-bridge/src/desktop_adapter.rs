//! Guest kernel identity checks for the resolver. A native adapter must still
//! authenticate its protocol and establish an output; no socket is opened here.

use std::{
    fs,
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
                let number = display.strip_prefix(':').context("non-local X display")?;
                let expected = format!("/tmp/.X11-unix/X{number}");
                ensure!(address.as_pathname() == Some(Path::new(&expected))
                    || address.as_abstract_name() == Some(expected.as_bytes()),
                    "socket does not match login display");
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
}

impl Process {
    /// For an owner PID obtained from the pinned guest manager. The caller
    /// repeats the authoritative mapping after acquiring this lifetime.
    pub(super) fn pin(pid: u32, uid: u32) -> Result<Self> {
        ensure!(pid > 0 && pid <= i32::MAX as u32, "invalid guest process");
        // SAFETY: pidfd_open accepts scalar arguments and returns a fresh fd.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 { return Err(std::io::Error::last_os_error().into()); }
        // SAFETY: successful pidfd_open transferred ownership of this fd.
        let lifetime = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let process = Self { pid, uid, lifetime };
        process.check()?;
        Ok(process)
    }

    /// The socket's original peer, never a new pidfd opened by a recycled PID.
    pub(super) fn socket(stream: &impl AsFd, uid: u32) -> Result<Self> {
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
        let process = Self { pid: credentials.pid() as u32, uid, lifetime };
        process.check()?;
        Ok(process)
    }

    pub(super) fn check(&self) -> Result<()> {
        quiet(&self.lifetime, libc::POLLIN)?;
        let pid = self.pid;
        check_status(&fs::read_to_string(format!("/proc/{pid}/status"))?, pid, self.uid)?;
        // The fixed root-owned guest system bus and PID 1 are separately
        // checked via SO_PEERCRED, NSpid and unique D-Bus credentials.
        // Every session-side process must share the agent's namespaces.
        if self.uid != 0 {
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
