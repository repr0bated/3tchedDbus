//! The runit launcher lends the host bridge one anonymous control socket.
//! Each job has its own CDP pipes. No page data travels on the shared socket.
use std::{
    fs::File,
    io::{self, IoSlice},
    os::fd::{AsFd, AsRawFd, OwnedFd},
    sync::OnceLock,
};

use nix::{
    fcntl::{FcntlArg, FdFlag, OFlag, fcntl},
    sys::socket::{ControlMessage, MsgFlags, SockType, getsockopt, sendmsg, sockopt},
    unistd::{dup2, pipe2},
};
use tokio::net::unix::pipe::{Receiver, Sender};

static CONTROL: OnceLock<OwnedFd> = OnceLock::new();

/// The launcher created the pair as root before exec, in this very PID.
/// Ordinary starts (including old releases) have no renderer. Restore stdin
/// to /dev/null and retain only a private close-on-exec copy of the channel.
pub(crate) fn initialize() {
    let input = io::stdin();
    if getsockopt(&input, sockopt::SockType) != Ok(SockType::SeqPacket)
        || !getsockopt(&input, sockopt::PeerCredentials)
            .is_ok_and(|peer| peer.uid() == 0 && peer.pid() as u32 == std::process::id())
    {
        return;
    }
    let take = || -> io::Result<OwnedFd> {
        fcntl(input.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        let control = input.as_fd().try_clone_to_owned()?;
        dup2(File::open("/dev/null")?.as_raw_fd(), input.as_raw_fd())?;
        Ok(control)
    };
    if let Ok(control) = take() {
        let _ = CONTROL.set(control);
    }
}

/// Called only inside the admitted shared-link backend. The last descriptor
/// is the job's lease: dropping it cancels even a wedged browser. The browser
/// ends stay blocking; Tokio sets nonblocking mode only on the bridge ends.
pub(super) fn open() -> io::Result<(Sender, Receiver, OwnedFd)> {
    let control = CONTROL.get().ok_or_else(|| io::Error::other("renderer unavailable"))?;
    let (input, writer) = pipe2(OFlag::O_CLOEXEC)?;
    let (reader, output) = pipe2(OFlag::O_CLOEXEC)?;
    let (cancel, lease) = pipe2(OFlag::O_CLOEXEC)?;
    let writer = Sender::from_owned_fd(writer)?;
    let reader = Receiver::from_owned_fd(reader)?;
    let ends = [input.as_raw_fd(), output.as_raw_fd(), cancel.as_raw_fd()];
    let sent = sendmsg::<()>(
        control.as_raw_fd(),
        &[IoSlice::new(b"R")],
        &[ControlMessage::ScmRights(&ends)],
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
        None,
    )?;
    if sent != 1 {
        return Err(io::Error::other("renderer handoff failed"));
    }
    Ok((writer, reader, lease))
}
