//! Runit startup helper, not a bridge backend. The supervised PID execs the
//! adjacent bridge. Only an unprivileged, networkless-browser launcher stays
//! behind, with an anonymous socketpair and no access to the service's I/O.
use std::{
    env,
    io::{self, IoSliceMut},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
};

use nix::{
    fcntl::{FcntlArg, fcntl},
    sys::{
        socket::{
            AddressFamily, ControlMessageOwned, MsgFlags, SockFlag, SockType, getsockopt,
            recvmsg, socketpair, sockopt,
        },
        stat::fstat,
    },
    unistd::{dup2, getegid, geteuid, getgid, getgroups, getuid},
};

const LIMIT_MS: i32 = 25_000;

fn main() -> io::Result<()> {
    match env::args_os().nth(1).as_deref().and_then(|s| s.to_str()) {
        None if geteuid().is_root() => {
            let launcher = env::current_exe()?;
            let mut bridge = Command::new(launcher.with_file_name("op-grpc-bridge"));
            if let Ok(channel) = start_launcher(&launcher) {
                bridge.stdin(channel);
            }
            Err(bridge.exec())
        }
        Some("broker") => broker(),
        Some("browser") => browser(),
        _ => Err(io::ErrorKind::PermissionDenied.into()),
    }
}

/// The launcher's children inherit only their explicitly assigned stdio.
/// Arm the death signal before exec and close the fork-to-prctl race.
fn spawn(command: &mut Command) -> io::Result<Child> {
    let parent = std::process::id() as libc::pid_t;
    command.env_clear().current_dir("/").stderr(Stdio::null());
    // SAFETY: the post-fork child performs only raw Linux syscalls here.
    unsafe {
        command.pre_exec(move || {
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) < 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    command.spawn()
}

fn start_launcher(launcher: &Path) -> io::Result<OwnedFd> {
    let (control, worker) = socketpair(
        AddressFamily::Unix, SockType::SeqPacket, None, SockFlag::SOCK_CLOEXEC,
    )?;
    spawn(Command::new("/usr/bin/setpriv")
        .args([
            "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
            "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all",
            "--pdeathsig=KILL", "--",
        ])
        .arg(launcher).arg("broker").stdin(worker).stdout(Stdio::null()))?;
    Ok(control)
}

fn unprivileged() -> io::Result<bool> {
    // SAFETY: PR_GET_NO_NEW_PRIVS reads a process flag without pointers.
    let locked = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 };
    Ok(locked
        && getuid().as_raw() == 65534
        && geteuid() == getuid()
        && getgid().as_raw() == 65534
        && getegid() == getgid()
        && getgroups()?.is_empty())
}

fn broker() -> io::Result<()> {
    let peer = getsockopt(&io::stdin(), sockopt::PeerCredentials)?;
    // SAFETY: these prctls take only scalar arguments. Check again after
    // setpriv, since changing credentials can clear the parent death signal.
    let guarded = unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0) == 0
            && libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == 0
            && libc::getppid() == peer.pid()
    };
    if !guarded || peer.uid() != 0 || !unprivileged()? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let launcher = env::current_exe()?;
    while let Some([input, output, cancel]) = receive()? {
        let mut lease = libc::pollfd { fd: cancel.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: the live read end reports HUP if the queued job was cancelled.
        if unsafe { libc::poll(&mut lease, 1, 0) } != 0 {
            continue;
        }
        // Never pass the cancellation pipe or the control socket to bwrap.
        // On startup failure dropping the job closes its two CDP endpoints.
        if let Ok(mut child) = sandbox(&launcher, input, output) {
            wait_for_job(&child, lease);
            // --die-with-parent propagates this to the fresh PID namespace.
            let _ = child.kill();
            child.wait()?;
        }
    }
    Ok(())
}

/// One fixed request, no executable name, options, URLs or content. Kernel
/// packet boundaries and fresh pipes prevent cross-talk after a lost job.
fn receive() -> io::Result<Option<[OwnedFd; 3]>> {
    let mut tag = [0];
    let mut iov = [IoSliceMut::new(&mut tag)];
    let mut ancillary = nix::cmsg_space!([RawFd; 3]);
    let message = recvmsg::<()>(
        0, &mut iov, Some(&mut ancillary), MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    let mut descriptors = Vec::with_capacity(3);
    for control in message.cmsgs() {
        if let ControlMessageOwned::ScmRights(fds) = control {
            for fd in fds {
                // SAFETY: each received descriptor transfers ownership once.
                descriptors.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    if message.bytes == 0 && descriptors.is_empty() {
        return Ok(None);
    }
    if message.flags.intersects(MsgFlags::MSG_CTRUNC | MsgFlags::MSG_TRUNC) || tag != *b"R" {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let pipes: [OwnedFd; 3] = descriptors.try_into().map_err(|_| io::ErrorKind::InvalidData)?;
    for (fd, access) in pipes.iter().zip([libc::O_RDONLY, libc::O_WRONLY, libc::O_RDONLY]) {
        let fd = fd.as_raw_fd();
        if fstat(fd)?.st_mode & libc::S_IFMT != libc::S_IFIFO
            || fcntl(fd, FcntlArg::F_GETFL)? & libc::O_ACCMODE != access
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(Some(pipes))
}

/// Reap failed starts immediately, even if the caller still owns its lease.
/// On any syscall error, fail closed by returning to kill and reap.
fn wait_for_job(child: &Child, lease: libc::pollfd) {
    // SAFETY: the direct child cannot have its PID reused before wait().
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0u32) };
    if fd < 0 {
        return;
    }
    // SAFETY: successful pidfd_open returned a new descriptor.
    let pid = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let mut events = [lease, libc::pollfd { fd: pid.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
    // SAFETY: both descriptors and pollfd entries stay live during the wait.
    unsafe { libc::poll(events.as_mut_ptr(), events.len() as libc::nfds_t, LIMIT_MS) };
}

fn sandbox(launcher: &Path, input: OwnedFd, output: OwnedFd) -> io::Result<Child> {
    // No host root, home, devices, session bus, display, profile or DNS config.
    // Keep nested user namespaces available for Chromium's own sandbox.
    let mut command = Command::new("/usr/bin/prlimit");
    command.stdin(input).stdout(output).args([
        "--core=0", "--cpu=20", "--nproc=256", "--nofile=1024", "--fsize=67108864", "--",
        "/usr/bin/bwrap", "--die-with-parent", "--new-session", "--clearenv",
        "--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-net",
        "--unshare-uts", "--unshare-cgroup-try", "--hostname", "renderer",
        "--cap-drop", "ALL", "--proc", "/proc", "--dev", "/dev",
        "--size", "67108864", "--tmpfs", "/dev/shm",
        "--size", "134217728", "--tmpfs", "/tmp",
        "--dir", "/tmp/home", "--chdir", "/tmp/home", "--setenv", "HOME", "/tmp/home",
        "--setenv", "LANG", "C.UTF-8", "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
    ]);
    for path in [
        "/usr/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib/chromium",
        "/usr/share/fonts/truetype", "/usr/share/fontconfig", "/etc/fonts",
    ] {
        command.args(["--ro-bind", path, path]);
    }
    command.arg("--ro-bind").arg(launcher).args([
        "/launch", "--remount-ro", "/", "--", "/launch", "browser",
    ]);
    spawn(&mut command)
}

/// Inside bwrap, adapt the two standard pipes to Chromium's fd 3/4. Neither
/// diagnostics nor browser stdout may enter the protocol or service log.
fn browser() -> io::Result<()> {
    if env::current_exe()? != Path::new("/launch") || !unprivileged()? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    dup2(0, 3)?;
    dup2(1, 4)?;
    let error = Command::new("/usr/lib/chromium/chromium-headless-shell")
        .args([
            "--remote-debugging-pipe", "--user-data-dir=/tmp/profile", "--site-per-process",
            "--disable-background-networking", "--disable-component-update", "--disable-sync",
            "--disable-breakpad", "--disable-gpu", "--no-first-run", "--lang=en-US",
            "--js-flags=--max-old-space-size=128", "about:blank",
        ])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).exec();
    Err(error)
}
