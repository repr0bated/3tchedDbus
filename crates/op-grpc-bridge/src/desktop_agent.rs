//! One guest-local transfer. The guard owns authority; the D-Bus return only
//! acknowledges the transfer, never a launch, a receipt or a usable display.

#[path = "desktop_agent_bus.rs"]
mod bus;

use std::{
    os::{fd::{AsFd, AsRawFd, OwnedFd}, unix::net::UnixStream as StdStream},
    sync::Arc,
    time::Duration,
};

use _3tched_fs::mounted::{
    DesktopCommand, DesktopDecision, DesktopGuard, DesktopPhase, DesktopReceipt, DesktopRefusal,
    DesktopReport,
};
use anyhow::{Context, Result, bail, ensure};
use futures::StreamExt;
use nix::sys::socket::{MsgFlags, SockType, getsockopt, recv, setsockopt, sockopt};
use tokio::{
    io::{Interest, unix::AsyncFd}, net::UnixStream,
    time::{Instant, timeout_at},
};
use zbus::{
    Connection, MatchRule, Message, MessageStream,
    fdo::{RequestNameFlags, RequestNameReply},
    message::{Flags, Type},
    zvariant::{Fd, Type as VariantType},
};

use super::{Candidate, Guest, NativePeer, Process, Resolution, Workspace};
use bus::{Link, Role, unique};

const NAME: &str = "org.opdbus.DesktopAgent1";
const PATH: &str = "/org/opdbus/DesktopAgent1";
const MEMBER: &str = "Attach";
const BRIDGE: &str = "/usr/local/libexec/op-dbus/bin/op-grpc-bridge";
const AGENT_UNIT: &str = "desktop-agent.service";
const DOOR_UNIT: &str = "op-grpc-bridge.service";
const UID: u32 = 1000;
const USER: &str = "gnoppix";
const PREPARE: Duration = Duration::from_secs(2);
const SOCKET_BYTES: usize = 64 * 1024;

fn monotonic_ns() -> Result<u64> {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: one writable timespec, using the guest's shared monotonic clock.
    ensure!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } == 0,
        "monotonic clock unavailable");
    Ok(Duration::new(time.tv_sec.try_into()?, time.tv_nsec.try_into()?).as_nanos().try_into()?)
}

fn remaining(deadline: u64, now: u64) -> Result<Duration> {
    let left = Duration::from_nanos(deadline.checked_sub(now).context("expired handoff")?);
    ensure!(!left.is_zero() && left <= PREPARE, "invalid preparation budget");
    Ok(left)
}

// Sample in opposite orders so conversion can only shorten the inherited
// deadline. Neither service activation nor scheduling grants extra time.
fn encode_deadline(deadline: Instant) -> Result<u64> {
    let now = monotonic_ns()?;
    let left = deadline.saturating_duration_since(Instant::now());
    ensure!(!left.is_zero() && left <= PREPARE, "invalid preparation budget");
    now.checked_add(left.as_nanos().try_into()?).context("deadline overflow")
}

fn decode_deadline(deadline: u64) -> Result<Instant> {
    let before = Instant::now();
    Ok(before + remaining(deadline, monotonic_ns()?)?)
}

fn ensure_prepare(guard: &DesktopGuard, deadline: Instant) -> Result<()> {
    ensure!(guard.status()?.phase == DesktopPhase::Prepare && Instant::now() < deadline,
        "desktop preparation ended");
    Ok(())
}

fn channel() -> Result<(UnixStream, StdStream)> {
    let (door, agent) = StdStream::pair()?;
    for end in [&door, &agent] {
        end.set_nonblocking(true)?;
        // Linux reports double the value requested (including overhead).
        setsockopt(end, sockopt::SndBuf, &(SOCKET_BYTES / 2))?;
        setsockopt(end, sockopt::RcvBuf, &(SOCKET_BYTES / 2))?;
        bounded(end)?;
    }
    Ok((UnixStream::from_std(door)?, agent))
}

fn bounded(socket: &StdStream) -> Result<()> {
    ensure!(getsockopt(socket, sockopt::SndBuf)? <= SOCKET_BYTES
        && getsockopt(socket, sockopt::RcvBuf)? <= SOCKET_BYTES, "unbounded guest socket");
    Ok(())
}

fn descriptor(fd: &impl AsFd, mode: i32) -> Result<()> {
    let raw = fd.as_fd().as_raw_fd();
    // SAFETY: both commands query the live descriptor without a third argument.
    let (access, flags) = unsafe { (libc::fcntl(raw, libc::F_GETFL), libc::fcntl(raw, libc::F_GETFD)) };
    ensure!(access >= 0 && flags == libc::FD_CLOEXEC
        && access & (libc::O_NONBLOCK | libc::O_ACCMODE) == libc::O_NONBLOCK | mode
        && access & (libc::O_APPEND | libc::O_ASYNC | libc::O_PATH | libc::O_DIRECT) == 0,
        "unsafe attachment descriptor");
    Ok(())
}

fn check_channel(socket: &StdStream, pid: u32, uid: u32) -> Result<()> {
    descriptor(socket, libc::O_RDWR)?;
    let creds = getsockopt(socket, sockopt::PeerCredentials)?;
    ensure!(creds.pid() > 0 && creds.pid() as u32 == pid && creds.uid() == uid
        && getsockopt(socket, sockopt::SockType)? == SockType::Stream
        && socket.local_addr()?.is_unnamed() && socket.peer_addr()?.is_unnamed(),
        "not the guest door socketpair");
    bounded(socket)?;
    ensure!(matches!(recv(socket.as_raw_fd(), &mut [0u8], MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT),
        Err(nix::errno::Errno::EAGAIN)), "closed or preloaded guest channel");
    Ok(())
}

// zvariant normalizes `hht` and `(hht)` to the same structure. Walk just
// the seven permitted D-Bus (yv) fields, in any order, at actual field
// boundaries. Never interpret data inside a string or extension as a field.
fn canonical_fields(bytes: &[u8]) -> bool {
    if !(16..=1024).contains(&bytes.len()) {
        return false;
    }
    let decode = match bytes[0] {
        b'l' => u32::from_le_bytes,
        b'B' => u32::from_be_bytes,
        _ => return false,
    };
    let word = |data: &[u8]| decode([data[0], data[1], data[2], data[3]]);
    let Some(fields) = bytes[16..].get(..word(&bytes[12..]) as usize) else { return false; };
    let mut at = 0usize;
    let mut seen = 0u16;
    while at < fields.len() {
        let field = &fields[at..];
        let [code, 1, kind, 0, ..] = *field else { return false; };
        let size = match (code, kind) {
            (1, b'o') | (2 | 3 | 6 | 7, b's') if field.len() >= 8 => {
                let length = word(&field[4..]) as usize;
                if length > field.len() { return false; }
                8 + length + 1
            }
            (8, b'g') if field.get(4..9) == Some(b"\x03hht\0") => 9,
            (9, b'u') => 8,
            _ => return false,
        };
        if size > field.len() || seen & (1 << code) != 0 { return false; }
        seen |= 1 << code;
        at += size;
        if at != fields.len() {
            let aligned = at.next_multiple_of(8);
            if aligned >= fields.len() || fields[at..aligned].iter().any(|&b| b != 0) {
                return false;
            }
            at = aligned;
        }
    }
    // Only the seven distinct codes above can be set.
    seen.count_ones() == 7
}

fn envelope<'a>(message: &'a Message, destination: &str) -> Result<zbus::names::UniqueName<'a>> {
    let header = message.header();
    let sender = header.sender().context("missing door sender")?;
    let body = message.body();
    ensure!(header.message_type() == Type::MethodCall && sender.as_str().starts_with(':')
        && header.primary().flags().bits() == Flags::NoAutoStart as u8
        && header.path().is_some_and(|v| v.as_str() == PATH)
        && header.interface().is_some_and(|v| v.as_str() == NAME)
        && header.member().is_some_and(|v| v.as_str() == MEMBER)
        && header.destination().is_some_and(|v| v.as_str() == destination)
        && header.reply_serial().is_none() && header.error_name().is_none()
        && header.unix_fds() == Some(2) && message.data().fds().len() == 2
        && body.len() == 16 && body.signature() == <(Fd<'_>, Fd<'_>, u64) as VariantType>::SIGNATURE,
        "invalid desktop transfer");
    ensure!(canonical_fields(message.data().bytes()), "noncanonical Attach fields");
    Ok(sender.clone())
}

struct Transfer {
    guard: OwnedFd,
    socket: StdStream,
    deadline: Instant,
}

fn indices(body: &zbus::message::Body) -> Result<(Fd<'_>, Fd<'_>, u64)> {
    // OwnedFd deserialization would duplicate an index used twice, making
    // an unused ancillary descriptor look like a second transfer.
    let (guard, socket, deadline): (Fd<'_>, Fd<'_>, u64) = body.deserialize()?;
    ensure!(matches!(body.data().fds(), [first, second]
        if &guard == first && &socket == second && guard != socket),
        "noncanonical descriptor indices");
    Ok((guard, socket, deadline))
}

fn transfer(message: &Message) -> Result<Transfer> {
    let body = message.body();
    let (guard, socket, deadline) = indices(&body)?;
    let deadline = decode_deadline(deadline)?;
    // SCM_RIGHTS transfers descriptions, not FD_CLOEXEC. zbus 5.18
    // receives with empty flags. Prevent inheritance even on the temporary
    // message-owned copies, then take independent CLOEXEC descriptors.
    for fd in [&guard, &socket] {
        // SAFETY: F_SETFD takes a scalar and the message owns both fds.
        ensure!(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
            "cannot isolate attachment descriptor");
    }
    descriptor(&guard, libc::O_RDONLY)?;
    descriptor(&socket, libc::O_RDWR)?;
    Ok(Transfer {
        guard: guard.as_fd().try_clone_to_owned()?,
        socket: StdStream::from(socket.as_fd().try_clone_to_owned()?),
        deadline,
    })
}

async fn send(connection: &Connection, agent: &str, guard: &DesktopGuard,
    socket: &StdStream, deadline: Instant) -> Result<()>
{
    let me = unique(connection)?;
    let call = Message::method_call(PATH, MEMBER)?.sender(me)?.destination(agent)?
        .interface(NAME)?.with_flags(Flags::NoAutoStart)?
        .build(&(Fd::from(guard), Fd::from(socket), encode_deadline(deadline)?))?;
    let serial = call.primary_header().serial_num();
    let mut replies = MessageStream::from(connection);
    ensure_prepare(guard, deadline)?;
    connection.send(&call).await?;
    drop(call);
    while let Some(message) = replies.next().await {
        let message = message?;
        let header = message.header();
        if header.reply_serial() != Some(serial) { continue; }
        ensure!(header.message_type() == Type::MethodReturn
            && header.sender().is_some_and(|v| v.as_str() == agent)
            && header.destination().is_some_and(|v| v.as_str() == me)
            && header.unix_fds().is_none() && message.data().fds().is_empty()
            && message.body().is_empty() && *header.signature() == zbus::zvariant::Signature::Unit,
            "guest attachment refused");
        return ensure_prepare(guard, deadline);
    }
    bail!("guest handoff lost")
}

/// Only available after the runtime activates the matched receipt. These
/// borrows cannot outlive the peer watches or the original door guard.
pub(crate) struct Attachment<'a> {
    pub(crate) guard: &'a DesktopGuard,
    pub(crate) channel: &'a UnixStream,
}

async fn closed(guard: &DesktopGuard) {
    while let Ok(status) = guard.changed().await {
        if status.phase == DesktopPhase::Closed { break; }
    }
}

async fn while_open<T>(guard: &DesktopGuard, work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::select! {
        biased;
        _ = closed(guard) => bail!("attachment closed"),
        result = work => result,
    }
}

async fn activated(guard: &DesktopGuard) -> Result<()> {
    loop {
        match guard.changed().await?.phase {
            DesktopPhase::Prepare => continue,
            DesktopPhase::ActiveView | DesktopPhase::ActiveControl => return Ok(()),
            _ => bail!("attachment not activated"),
        }
    }
}

/// Task 21 starts DesktopCall::submit on a blocking worker, then passes
/// the original Pending guard, absolute Prepare deadline and receipt future.
/// This helper is the sole `changed()` consumer on the door side. The
/// post-activation consumer may sample `status()` but must not wait on events.
pub(crate) async fn handoff(
    guard: DesktopGuard,
    deadline: Instant,
    receipt: impl Future<Output = Result<DesktopReceipt>>,
    consume: impl for<'a> AsyncFnOnce(Attachment<'a>) -> Result<()>,
) -> Result<(), DesktopRefusal> {
    let work = async {
        let (guest, link) = timeout_at(deadline, async {
            encode_deadline(deadline)?;
            if guard.status()?.phase == DesktopPhase::Pending {
                ensure!(guard.changed().await?.phase == DesktopPhase::Prepare, "guard not admitted");
            }
            ensure_prepare(&guard, deadline)?;
            while_open(&guard, async {
                let guest = bus::local(Role::Door).await?;
                let link = bus::start(&guest, &guard, deadline).await?;
                Ok((guest, link))
            }).await
        }).await??;
        link.monitor(&guest, async |link| {
            let (door, agent) = channel()?;
            timeout_at(deadline, while_open(&guard,
                send(&guest.bus.connection, link.agent_name(), &guard, &agent, deadline))).await??;
            drop(agent);
            // The runtime's confirmation timeout starts after Prepare. Its
            // sticky closure also cancels a late or lost receipt here.
            let confirm = async {
                let receipt = receipt.await?;
                ensure!(receipt.operation_id() == guard.operation_id(), "foreign desktop receipt");
                tokio::task::spawn_blocking(move || receipt.confirm()).await?
            };
            tokio::try_join!(activated(&guard), confirm)?;
            while_open(&guard, consume(Attachment { guard: &guard, channel: &door })).await
        }).await
    };
    work.await.map_err(|_| guard.refusal().ok().flatten().unwrap_or(DesktopRefusal::Unavailable))
}

// A blocked ioctl needs an owned descriptor reference, but that worker must
// never extend authority if its awaiting future is cancelled or times out.
struct PendingReport<'a>(Option<&'a DesktopGuard>);

impl Drop for PendingReport<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.0 { let _ = guard.close(); }
    }
}

async fn report(guard: &Arc<DesktopGuard>, deadline: Instant, value: DesktopReport) -> Result<DesktopDecision> {
    ensure_prepare(guard, deadline)?;
    let mut cancel = PendingReport(Some(guard));
    let worker = guard.clone();
    let decision = timeout_at(deadline, tokio::task::spawn_blocking(move || {
        ensure_prepare(&worker, deadline)?;
        Ok::<_, anyhow::Error>(worker.request(DesktopCommand::Report(value))?)
    })).await???;
    cancel.0 = None;
    Ok(decision)
}

pub(super) async fn unavailable(guard: &Arc<DesktopGuard>, deadline: Instant) {
    if report(guard, deadline, DesktopReport::Unavailable).await.is_ok() {
        // The rejected command can return before the runtime records its
        // typed refusal. Don't race it by closing the guard on this thread.
        let _ = timeout_at(deadline, closed(guard)).await;
    }
}

async fn native(candidate: &Candidate) -> Result<StdStream> {
    let display = candidate.x_display().context("no verified local X11 display")?;
    let number = display.strip_prefix(':').context("non-local display")?;
    // Only the canonical filesystem endpoint for this resolved X11 display.
    // No X credentials, native protocol bytes, compositor probe or fallback.
    let path = format!("/tmp/.X11-unix/X{number}");
    candidate.joined.during_prepare(async { Ok(UnixStream::connect(path).await?.into_std()?) }).await
}

async fn retain(workspace: Workspace<'_>, stream: &StdStream, request: Message,
    guest: &Guest, link: &Link) -> Result<()>
{
    let candidate = &workspace.candidate;
    let guard = workspace.guard();
    let deadline = candidate.joined.deadline;
    let native = AsyncFd::with_interest(stream.as_fd(), Interest::READABLE)?;
    let (mut user, mut login) = timeout_at(deadline, async {
        let user = bus::owner_change(&candidate.user_bus.connection, super::SYSTEMD).await?;
        let login = bus::owner_change(&candidate.guest.bus.connection, super::LOGIN).await?;
        Ok::<_, anyhow::Error>((user, login))
    }).await??;
    let lifetime = async {
        let proof = timeout_at(deadline, async {
            link.check(guest).await?;
            workspace.revalidate().await
        }).await?;
        let generation = match proof {
            Ok(id) => id,
            Err(error) => {
                unavailable(&candidate.joined.guard, deadline).await;
                return Err(error);
            }
        };
        ensure!(report(&candidate.joined.guard, deadline, DesktopReport::Existing(generation)).await?
            == DesktopDecision::Allowed, "workspace not accepted");
        ensure_prepare(guard, deadline)?;
        timeout_at(deadline, guest.bus.connection.reply(&request.header(), &())).await??;
        drop(request);
        // Only the runtime can advance the guard following the matched
        // receipt. An attachment has no protocol bytes before native auth.
        activated(guard).await?;
        closed(guard).await;
        Ok(())
    };
    tokio::select! {
        biased;
        _ = native.readable() => bail!("native stream changed"),
        _ = user.next() => bail!("session bus owner changed"),
        _ = login.next() => bail!("login owner changed"),
        _ = candidate.leader.exited() => bail!("session leader exited"),
        _ = workspace.process.exited() => bail!("display server exited"),
        _ = candidate.user_manager.process.exited() => bail!("session manager exited"),
        result = lifetime => result,
    }
}

async fn serve(request: Message, guest: &Guest, link: &Link, fd: OwnedFd, deadline: Instant) -> Result<()> {
    let candidate = match super::resolve(fd, deadline).await? {
        Resolution::NoGraphicalLogin(joined) => {
            unavailable(&joined.guard, deadline).await;
            bail!("no graphical login")
        }
        Resolution::Candidate(candidate) => candidate,
    };
    let guard = candidate.joined.guard.clone();
    let stream = match native(&candidate).await {
        Ok(stream) => stream,
        Err(error) => {
            unavailable(&guard, deadline).await;
            return Err(error);
        }
    };
    let workspace = match candidate.bind(NativePeer::X11(&stream)).await {
        Ok(workspace) => workspace,
        Err(error) => {
            unavailable(&guard, deadline).await;
            return Err(error);
        }
    };
    retain(workspace, &stream, request, guest, link).await
}

async fn receive() -> Result<(Guest, Message, Link, Transfer)> {
    let guest = bus::local(Role::Agent).await?;
    let connection = &guest.bus.connection;
    // Install the receiver before acquiring the name that completes the
    // systemd Type=dbus start job. Accept at most one call per invocation.
    let rule = MatchRule::builder().msg_type(Type::MethodCall).build();
    let mut calls = MessageStream::for_match_rule(rule, connection, Some(1)).await?;
    let name = connection.request_name_with_flags(NAME, RequestNameFlags::DoNotQueue.into()).await?;
    ensure!(name == RequestNameReply::PrimaryOwner, "guest agent name already taken");
    let request = calls.next().await.context("guest bus disconnected")??;
    drop(calls);
    let me = unique(connection)?;
    let sender = envelope(&request, me)?;
    let transfer = transfer(&request)?;
    let link = timeout_at(transfer.deadline, Link::pin(&guest, sender.as_str(), Role::Agent)).await??;
    check_channel(&transfer.socket, link.door_pid(), 0)?;
    Ok((guest, request, link, transfer))
}

async fn with_channel(channel: &UnixStream, attachment: impl Future<Output = Result<()>>) -> Result<()> {
    tokio::select! {
        biased;
        _ = channel.readable() => bail!("closed or unexpected guest channel data"),
        result = attachment => result,
    }
}

async fn session() -> Result<()> {
    let (guest, request, link, transfer) = tokio::time::timeout(PREPARE, receive()).await??;
    let peer = Process::socket(&transfer.socket, 0)?;
    ensure!(peer.pid == link.door_pid(), "substituted socket creator");
    let channel = UnixStream::from_std(transfer.socket)?;
    link.monitor(&guest, async |link| {
        tokio::select! {
            biased;
            _ = peer.exited() => bail!("guest socket owner lost"),
            result = with_channel(&channel, serve(request, &guest, link, transfer.guard,
                transfer.deadline)) => result,
        }
    }).await
}

/// Binary entry only. Never include a bus error, command, identity, native
/// address or method body in process diagnostics.
pub async fn run() -> Result<()> {
    nix::sys::prctl::set_dumpable(false)?;
    let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: setrlimit reads a fully initialized value for this process.
    ensure!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } == 0, "cannot disable core dumps");
    session().await.map_err(|_| anyhow::anyhow!("desktop attachment unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use super::bus::{exec_matches, isolated, job_complete};

    #[test]
    fn root_guest_ui_is_not_an_arbitrary_bridge_or_another_invocation() {
        let mut command = (BRIDGE.to_owned(), vec![BRIDGE.to_owned(), "guest-ui".into()],
            false, 1, 2, 0, 0, 112, 0, 0);
        assert!(exec_matches(&command, Role::Door, 112));
        assert!(!exec_matches(&command, Role::Door, 113));
        assert!(!exec_matches(&command, Role::Agent, 112));
        command.1.pop();
        assert!(!exec_matches(&command, Role::Door, 112));
        command.1.extend(["guest-ui".into(), "--other".into()]);
        assert!(!exec_matches(&command, Role::Door, 112));
        command.1 = vec![BRIDGE.to_owned(), "desktop-agent".into()];
        assert!(exec_matches(&command, Role::Agent, 112));
        command.0 = "/bin/sh".into();
        assert!(!exec_matches(&command, Role::Agent, 112));
    }

    #[test]
    fn guest_identity_and_deadline_are_not_inferred_from_the_bus_address() {
        assert!(!isolated("0 0 4294967295\n"));
        assert!(!isolated("0 65536 1000\n"));
        assert!(!isolated("0 65536 1001\n1001 0 1\n"));
        assert!(isolated("0 65536 65536\n"));
        assert!(remaining(9, 10).is_err());
        assert!(remaining(10, 10).is_err());
        assert!(remaining(2_000_000_011, 10).is_err());
        assert_eq!(remaining(2_000_000_000, 1_999_999_999).unwrap(), Duration::from_nanos(1));
    }

    #[test]
    fn job_completion_must_match_the_submitted_job_path_id_and_unit() {
        let submitted = "/org/freedesktop/systemd1/job/27";
        assert!(!job_complete(submitted, 26, "/org/freedesktop/systemd1/job/26", AGENT_UNIT, "done").unwrap());
        assert!(job_complete(submitted, 27, submitted, AGENT_UNIT, "done").unwrap());
        assert!(job_complete(submitted, 26, submitted, AGENT_UNIT, "done").is_err());
        assert!(job_complete(submitted, 27, submitted, DOOR_UNIT, "done").is_err());
        assert!(job_complete(submitted, 27, submitted, AGENT_UNIT, "failed").is_err());
    }

    #[test]
    fn attach_rejects_missing_interface_unauthorized_destination_and_extra_arguments() {
        let file = File::open("/dev/null").unwrap();
        let (socket, _peer) = StdStream::pair().unwrap();
        let body = (Fd::from(&file), Fd::from(&socket), 123u64);
        let call = || Message::method_call(PATH, MEMBER).unwrap()
            .sender(":1.30").unwrap().destination(":1.31").unwrap();
        let valid = || call().interface(NAME).unwrap().with_flags(Flags::NoAutoStart).unwrap();
        let message = valid().build(&body).unwrap();
        assert_eq!(envelope(&message, ":1.31").unwrap().as_str(), ":1.30");
        assert_eq!(indices(&message.body()).unwrap().2, 123);
        assert!(envelope(&message, ":1.32").is_err());
        assert!(envelope(&call().with_flags(Flags::NoAutoStart).unwrap().build(&body).unwrap(), ":1.31").is_err());
        assert!(envelope(&call().interface(NAME).unwrap().with_flags(Flags::NoReplyExpected).unwrap()
            .build(&body).unwrap(), ":1.31").is_err());
        let nested = valid().build(&((Fd::from(&file), Fd::from(&socket), 123u64),)).unwrap();
        assert!(!canonical_fields(nested.data().bytes()));
        let mut unknown = message.data().bytes().to_vec();
        unknown[16] = 10;
        assert!(!canonical_fields(&unknown));
        let extra = (Fd::from(&file), Fd::from(&socket), 123u64, "command");
        assert!(envelope(&valid().build(&extra).unwrap(), ":1.31").is_err());
        assert!(envelope(&valid().build(&(1u32, 2u32, 123u64)).unwrap(), ":1.31").is_err());
        let extra = (Fd::from(&file), Fd::from(&socket), Fd::from(&file), 123u64);
        assert!(envelope(&valid().build(&extra).unwrap(), ":1.31").is_err());
    }

    #[test]
    fn repeated_index_or_unused_ancillary_descriptor_is_not_two_transfers() {
        let (left, right) = StdStream::pair().unwrap();
        let mut bytes = [0u8; 16];
        for (index, count) in [(0u32, 2), (1, 3)] {
            bytes[4..8].copy_from_slice(&index.to_ne_bytes());
            let mut fds = vec![left.as_fd().try_clone_to_owned().unwrap().into(),
                right.as_fd().try_clone_to_owned().unwrap().into()];
            if count == 3 { fds.push(right.as_fd().try_clone_to_owned().unwrap().into()); }
            let call = Message::method_call(PATH, MEMBER).unwrap().interface(NAME).unwrap()
                .sender(":1.30").unwrap().destination(":1.31").unwrap()
                .with_flags(Flags::NoAutoStart).unwrap();
            // SAFETY: two valid h indices and a u64, all aligned, native endian;
            // only the stricter application contract forbids these legal bodies.
            let msg = unsafe { call.build_raw_body(&bytes, "hht", fds) }.unwrap();
            assert!(indices(&msg.body()).is_err());
        }
    }

    #[tokio::test]
    async fn losing_the_door_cancels_an_armed_attachment_before_delivery() {
        let (door, agent) = channel().unwrap();
        let agent = UnixStream::from_std(agent).unwrap();
        let (deliver, next) = tokio::sync::oneshot::channel::<u8>();
        let held = with_channel(&agent, async move {
            next.await?;
            Ok(())
        });
        tokio::pin!(held);
        assert!(futures::poll!(&mut held).is_pending());
        drop(door);
        assert!(tokio::time::timeout(Duration::from_secs(1), held).await.unwrap().is_err());
        assert_eq!(deliver.send(42), Err(42));
    }

    #[tokio::test]
    async fn private_channel_rejects_wrong_owner_unbounded_or_closed_sockets() {
        let (peer, fd) = channel().unwrap();
        let uid = nix::unistd::getuid().as_raw();
        let pid = std::process::id();
        assert!(check_channel(&fd, pid, uid).is_ok());
        assert!(check_channel(&fd, pid + 1, uid).is_err());
        assert!(check_channel(&fd, pid, uid ^ 1).is_err());
        let (other, _still_open) = StdStream::pair().unwrap();
        assert!(check_channel(&other, pid, uid).is_err());
        drop(peer);
        assert!(check_channel(&fd, pid, uid).is_err());
        let (mut peer, fd) = channel().unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut peer, b"unexpected").await.unwrap();
        assert!(check_channel(&fd, pid, uid).is_err());
    }
}
