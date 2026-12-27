//! One guest-local transfer. The guard owns authority; the D-Bus return only
//! acknowledges the transfer, never a launch, a receipt or a usable display.

#[path = "desktop_agent_bus.rs"]
mod bus;
#[path = "desktop_capture.rs"]
pub(super) mod capture;

use std::{
    os::{fd::{AsFd, AsRawFd, OwnedFd}, unix::net::UnixStream as StdStream},
    sync::Arc,
    time::Duration,
};

use _3tched_fs::mounted::{
    DesktopCommand, DesktopDecision, DesktopGuard, DesktopPhase, DesktopReceipt, DesktopRefusal,
    DesktopReport, StopResult, StopTarget,
};
use anyhow::{Context, Result, bail, ensure};
use futures::StreamExt;
use nix::sys::socket::{MsgFlags, SockType, getsockopt, recv, setsockopt, sockopt};
use uuid::Uuid;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt}, net::UnixStream,
    time::{Instant, timeout_at},
};
use zbus::{
    Connection, MatchRule, Message, MessageStream,
    fdo::{RequestNameFlags, RequestNameReply},
    message::{Flags, Type},
    zvariant::{Fd, Type as VariantType},
};

use super::{Candidate, Guest, NativePeer, Process, Resolution, Workspace, launch};
use bus::{Link, Role, unique};
pub(super) use bus::owner_change;
use capture::ScreenCapture;

const NAME: &str = "org.opdbus.DesktopAgent1";
const PATH: &str = "/org/opdbus/DesktopAgent1";
const MEMBER: &str = "Attach";
const BRIDGE: &str = "/usr/local/libexec/op-dbus/bin/op-grpc-bridge";
const AGENT_UNIT: &str = "desktop-agent.service";
const DOOR_UNIT: &str = "op-grpc-bridge.service";
const UID: u32 = 1000;
const USER: &str = "gnoppix";
const PREPARE: Duration = Duration::from_secs(10);
const SOCKET_BYTES: usize = 64 * 1024;
const COLD: u8 = 1;
const READY: u8 = 2;

// Derive the outer opening limit from the same start instant as Prepare.
fn opening_deadline(prepare: Instant) -> Instant {
    prepare + (Duration::from_secs(30) - PREPARE)
}

/// Two seconds for admission. The cold start and consent budget is the
/// remaining part of the same 30-second Open, not a second clock.
pub(crate) fn prepare_deadline(opened: Instant) -> Instant {
    opened + PREPARE
}

pub(crate) enum OpenEnd {
    Refused(DesktopRefusal),
    Disconnected,
    Unavailable,
    Unknown,
}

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

pub(super) fn ensure_prepare(guard: &DesktopGuard, deadline: Instant) -> Result<()> {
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
    socket: StdStream, deadline: Instant) -> Result<()>
{
    let me = unique(connection)?;
    let call = Message::method_call(PATH, MEMBER)?.sender(me)?.destination(agent)?
        .interface(NAME)?.with_flags(Flags::NoAutoStart)?
        .build(&(Fd::from(guard), Fd::from(&socket), encode_deadline(deadline)?))?;
    let serial = call.primary_header().serial_num();
    let mut replies = MessageStream::from(connection);
    ensure_prepare(guard, deadline)?;
    connection.send(&call).await?;
    drop(call);
    drop(socket);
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

async fn cold_request(channel: &mut UnixStream) -> Result<()> {
    ensure!(channel.read_u8().await? == COLD, "unexpected workspace request");
    ensure!(matches!(channel.try_read(&mut [0u8]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "closed or overlong workspace request");
    Ok(())
}

// The session user has no authority to start units. The pinned door
// accepts only one request with no arguments, while Attach is outstanding.
async fn attach(guest: &Guest, link: &Link, guard: &Arc<DesktopGuard>, door: &mut UnixStream,
    agent: StdStream, deadline: Instant) -> Result<bool>
{
    let call = send(&guest.bus.connection, link.agent_name(), guard, agent, deadline);
    tokio::pin!(call);
    tokio::select! {
        biased;
        result = &mut call => { result?; return Ok(false); }
        result = cold_request(door) => result?,
    }
    let submit = async {
        let ticket = with_channel(door, async {
            let plan = match launch::Plan::inspect(guest).await {
                Ok(plan) => plan,
                Err(error) => {
                    let _ = report(guard, deadline, DesktopReport::Unavailable).await;
                    return Err(error);
                }
            };
            link.check(guest).await?;
            let job = guard.operation_id();
            ensure!(command(guard, deadline, DesktopCommand::NeedStart(job)).await?
                == DesktopDecision::Allowed, "workspace launch not permitted");
            link.check(guest).await?;
            let ticket = plan.submit(guest, guard, deadline).await?;
            // Only dispatch acceptance is reported under the root gate.
            ensure!(report(guard, deadline, DesktopReport::StartAccepted(job)).await?
                == DesktopDecision::Allowed, "workspace dispatch not committed");
            Ok(ticket)
        }).await?;
        door.write_all(&ticket.encode()).await?;
        Ok::<_, anyhow::Error>(())
    };
    // Drain Attach's message stream while using this same pinned connection
    // for the unit checks; a stalled subscriber can block all zbus replies.
    tokio::try_join!(call, submit)?;
    Ok(true)
}

/// Only available after the runtime activates the matched receipt. These
/// borrows cannot outlive the peer watches or the original door guard.
pub(crate) struct Attachment<'a> {
    pub(crate) guard: &'a Arc<DesktopGuard>,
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

/// The door starts `DesktopCall::submit` on a blocking worker, then
/// passes the original Pending guard, absolute Prepare deadline and receipt
/// future. This helper is the sole `changed()` consumer on the door side.
/// The post-activation consumer may sample `status()` but must not wait on events.
pub(crate) async fn handoff(
    guard: DesktopGuard,
    opened: Instant,
    receipt: impl Future<Output = Result<DesktopReceipt>>,
    consume: impl for<'a> AsyncFnOnce(Attachment<'a>) -> Result<()>,
    admitted: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(), OpenEnd> {
    let guard = Arc::new(guard);
    let mut admitted = admitted;
    let mut confirmed = false;
    let mut ready = false;
    let work = async {
        // Wait for host admission into Prepare before starting the 2-second
        // guest Prepare budget; the host starts its own 2-second Prepare
        // timeout at binding.prepare(), after FUSE/Cozo admission completes.
        let pending_limit = opened + Duration::from_secs(30);
        if guard.status()?.phase == DesktopPhase::Pending {
            let status = timeout_at(pending_limit, guard.changed()).await??;
            ensure!(status.phase == DesktopPhase::Prepare, "guard not admitted");
        }
        tracing::info!("desktop handoff prepare admitted");
        if let Some(signal) = admitted.take() { let _ = signal.send(()); }
        let deadline = prepare_deadline(Instant::now());
        let (guest, link) = timeout_at(deadline, async {
            encode_deadline(deadline)?;
            ensure_prepare(&guard, deadline)?;
            while_open(&guard, async {
                let guest = bus::local(Role::Door).await?;
                let link = bus::start(&guest, &guard, deadline).await?;
                Ok((guest, link))
            }).await
        }).await??;
        link.monitor(&guest, async |link| {
            let (mut door, agent) = channel()?;
            let cold = timeout_at(deadline, while_open(&guard,
                attach(&guest, link, &guard, &mut door, agent, deadline))).await??;
            tracing::info!(cold, "desktop attach handshake returned");
            // The runtime starts the confirmation window when it offers the
            // verified receipt. Closing the guard cancels either waiter.
            let confirm = async {
                let receipt = receipt.await?;
                ensure!(receipt.operation_id() == guard.operation_id(), "foreign desktop receipt");
                tokio::task::spawn_blocking(move || receipt.confirm()).await?
            };
            let result = tokio::try_join!(activated(&guard), confirm);
            result.map_err(|error| {
                tracing::warn!(error = %error, "desktop activate or confirm failed");
                error
            })?;
            confirmed = true;
            tracing::info!("desktop activated and confirmed");
            if cold {
                timeout_at(opening_deadline(deadline), while_open(&guard, async {
                    ensure!(door.read_u8().await? == READY, "workspace not ready");
                    Ok(())
                })).await??;
                tracing::info!("desktop workspace ready");
            }
            ready = true;
            while_open(&guard, consume(Attachment { guard: &guard, channel: &door })).await
        }).await
    };
    let result = work.await;
    // A terminal failure before Prepare still releases the caller that is
    // sequencing the chat turn after this handoff.
    if let Some(signal) = admitted.take() { let _ = signal.send(()); }
    result.map_err(|err| {
        tracing::warn!(error = %err, "desktop door handoff failed");
        match guard.refusal() {
            Ok(Some(reason)) => OpenEnd::Refused(reason),
            _ if ready && guard.status().is_ok_and(|s| s.phase == DesktopPhase::Closed) => OpenEnd::Disconnected,
            _ if confirmed => OpenEnd::Unavailable,
            _ => OpenEnd::Unknown,
        }
    })
}

// A blocked ioctl needs an owned descriptor reference, but that worker must
// never extend authority if its awaiting future is cancelled or times out.
struct PendingDecision<'a>(Option<&'a DesktopGuard>);

impl Drop for PendingDecision<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.0 { let _ = guard.close(); }
    }
}

pub(crate) async fn guard_worker<T: Send + 'static>(guard: &Arc<DesktopGuard>,
    decide: impl FnOnce(&DesktopGuard) -> Result<T> + Send + 'static) -> Result<T>
{
    let mut cancel = PendingDecision(Some(guard));
    let worker = guard.clone();
    let result = tokio::task::spawn_blocking(move || decide(&worker)).await??;
    cancel.0 = None;
    Ok(result)
}

async fn report(guard: &Arc<DesktopGuard>, deadline: Instant, value: DesktopReport) -> Result<DesktopDecision> {
    command(guard, deadline, DesktopCommand::Report(value)).await
}

async fn command(guard: &Arc<DesktopGuard>, deadline: Instant, request: DesktopCommand)
    -> Result<DesktopDecision>
{
    timeout_at(deadline, guard_worker(guard, move |worker| {
        if matches!(request, DesktopCommand::Ready { .. }) {
            ensure!(Instant::now() < deadline && matches!(worker.status()?.phase,
                DesktopPhase::ActiveView | DesktopPhase::ActiveControl), "late readiness");
        } else {
            ensure_prepare(worker, deadline)?;
        }
        Ok::<_, anyhow::Error>(worker.request(request)?)
    })).await?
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
    // The setup request is sent only after the workspace verifies this peer.
    let path = format!("/tmp/.X11-unix/X{number}");
    candidate.joined.during_admission(async { Ok(UnixStream::connect(path).await?.into_std()?) }).await
}

/// Finish X11 setup on the already verified socket. Xorg expires clients that
/// connect without a setup request even while the workspace is still running.
async fn authenticate_display(stream: &StdStream, display: &str, guard: &Arc<DesktopGuard>) -> Result<ScreenCapture> {
    use x11rb_protocol::{connect::Connect, xauth::{Family, get_auth}};
    let number: u16 = display.strip_prefix(':').context("non-local display")?.parse()?;
    let (name, data) = tokio::task::spawn_blocking(move || {
        get_auth(Family::LOCAL, gethostname::gethostname().as_encoded_bytes(), number)
    }).await??.context("no session authorization for the verified display")?;
    let (mut setup, request) = Connect::with_authorization(name, data);
    let mut socket = UnixStream::from_std(stream.try_clone()?)?;
    socket.write_all(&zeroize::Zeroizing::new(request)).await?;
    loop {
        let count = socket.read(setup.buffer()).await?;
        ensure!(count > 0, "X server closed during setup");
        if setup.advance(count) { break; }
    }
    let display = setup.into_setup().map_err(|_| anyhow::anyhow!("X server refused setup"))?;
    ScreenCapture::new(socket, display, guard.clone())
}

enum Admission {
    Warm(Message),
    Started,
}

async fn retain(workspace: Workspace<'_>, stream: &StdStream, capture: ScreenCapture,
    channel: &UnixStream, admission: Admission, guest: &Guest, link: &Link) -> Result<()>
{
    use nix::sys::epoll::{Epoll, EpollCreateFlags, EpollEvent, EpollFlags};
    use tokio::io::{Interest, unix::AsyncFd};
    let candidate = &workspace.candidate;
    let guard = workspace.guard();
    let deadline = candidate.joined.deadline;
    // A close must revoke even while admission or browser delivery is blocked.
    // The epoll descriptor watches only hangup/error, leaving every X11 byte to capture.
    let end = Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC)?;
    end.add(stream, EpollEvent::new(EpollFlags::EPOLLRDHUP, 0))?;
    let native_end = AsyncFd::with_interest(end.0, Interest::READABLE)?;
    let mut changes = timeout_at(deadline, bus::workspace_changes(guest, candidate)).await??;
    let lifetime = async {
        let proof = timeout_at(deadline, async {
            link.check(guest).await?;
            workspace.revalidate().await
        }).await?;
        let generation = match proof {
            Ok(id) => id,
            Err(error) => {
                if matches!(admission, Admission::Warm(_)) {
                    unavailable(&candidate.joined.guard, deadline).await;
                }
                return Err(error);
            }
        };
        with_channel(channel, async {
            match admission {
                Admission::Warm(request) => {
                    ensure!(report(&candidate.joined.guard, deadline, DesktopReport::Existing(generation)).await?
                        == DesktopDecision::Allowed, "workspace not accepted");
                    ensure_prepare(guard, deadline)?;
                    timeout_at(deadline, guest.bus.connection.reply(&request.header(), &())).await??;
                    drop(request);
                    activated(guard).await?;
                }
                Admission::Started => {
                    let ready = DesktopCommand::Ready { job: guard.operation_id(), generation };
                    ensure!(command(&candidate.joined.guard, deadline, ready).await?
                        == DesktopDecision::Allowed, "workspace not accepted");
                    timeout_at(deadline, channel.writable()).await??;
                    ensure!(channel.try_write(&[READY])? == 1, "failed to signal workspace");
                }
            }
            Ok::<_, anyhow::Error>(())
        }).await?;
        let display = candidate.x_display().context("missing verified display")?;
        // One changed() consumer per guard. A downgrade must also wake an
        // otherwise idle input owner, without cancelling valid view access.
        let withdrawn = tokio::sync::Notify::new();
        let revoked = async {
            while let Ok(status) = guard.changed().await {
                match status.phase {
                    DesktopPhase::ActiveControl => {}
                    DesktopPhase::ActiveView => withdrawn.notify_one(),
                    _ => break,
                }
            }
        };
        tokio::select! {
            biased;
            _ = revoked => Ok(()),
            result = super::stream::run_agent_with_capture(channel, display, Some((capture, &withdrawn))) => result,
        }
    };
    tokio::select! {
        biased;
        _ = native_end.readable() => bail!("native stream closed"),
        _ = bus::workspace_lost(&mut changes, guest) => bail!("workspace changed or locked"),
        _ = async {
            if let Some(manager) = &candidate.managed {
                manager.owner.process.exited().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => bail!("desktop manager exited"),
        _ = candidate.leader.exited() => bail!("session leader exited"),
        _ = workspace.process.exited() => bail!("display server exited"),
        _ = candidate.user_manager.process.exited() => bail!("session manager exited"),
        result = lifetime => result,
    }
}

async fn bind(candidate: Candidate, channel: &UnixStream, admission: Admission, guest: &Guest, link: &Link) -> Result<()> {
    let guard = candidate.joined.guard.clone();
    let deadline = candidate.joined.deadline;
    let stream = match with_channel(channel, native(&candidate)).await {
        Ok(stream) => stream,
        Err(error) => {
            if matches!(admission, Admission::Warm(_)) { unavailable(&guard, deadline).await; }
            return Err(error);
        }
    };
    let workspace = match with_channel(channel, candidate.bind(NativePeer::X11(&stream))).await {
        Ok(workspace) => workspace,
        Err(error) => {
            if matches!(admission, Admission::Warm(_)) { unavailable(&guard, deadline).await; }
            return Err(error);
        }
    };
    let setup = workspace.candidate.joined.during_admission(async {
        let display = workspace.candidate.x_display().context("missing verified display")?;
        authenticate_display(&stream, display, &guard).await
    });
    let capture = match with_channel(channel, setup).await {
        Ok(capture) => capture,
        Err(error) => {
            if matches!(admission, Admission::Warm(_)) { unavailable(&guard, deadline).await; }
            return Err(error);
        }
    };
    retain(workspace, &stream, capture, channel, admission, guest, link).await
}

fn stage(name: &str) {
    use std::{
        io::{Seek, SeekFrom, Write},
        sync::{LazyLock, Mutex},
    };
    static STAGE: LazyLock<Option<Mutex<std::fs::File>>> = LazyLock::new(|| {
        let path = format!("/tmp/desktop-agent-stage-{}", std::process::id());
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(path).ok().map(Mutex::new)
    });
    if let Some(slot) = STAGE.as_ref()
        && let Ok(mut file) = slot.lock()
    {
        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = file.write_all(name.as_bytes());
        let _ = file.flush();
    }
}

async fn serve(request: Message, guest: &Guest, link: &Link, channel: &mut UnixStream,
    fd: OwnedFd, deadline: Instant) -> Result<()>
{
    stage("resolve");
    let resolution = with_channel(channel, super::resolve(fd, deadline)).await?;
    stage("resolved");
    let mut joined = match resolution {
        Resolution::Candidate(mut candidate) => {
            // `resolve` clamps its own discovery budget; warm binding and the
            // Existing report are the rest of the original Prepare deadline.
            candidate.joined.deadline = deadline;
            return bind(candidate, channel, Admission::Warm(request), guest, link).await;
        }
        Resolution::NoGraphicalLogin(joined) => joined,
    };
    // `resolve` clamps its own discovery budget; the cold launch and consent
    // path is the rest of the original handoff, not that two-second cap.
    joined.deadline = deadline;
    stage("cold_request");
    let (mut jobs, ticket) = joined.during_admission(async {
        let jobs = launch::Jobs::arm(guest).await?;
        link.check(guest).await?;
        stage("cold_send");
        channel.write_u8(COLD).await?;
        let mut bytes = [0; 20];
        channel.read_exact(&mut bytes).await?;
        Ok((jobs, launch::Ticket::decode(bytes)?))
    }).await?;
    stage("cold_ticket");
    ensure_prepare(&joined.guard, deadline)?;
    timeout_at(deadline, guest.bus.connection.reply(&request.header(), &())).await??;
    stage("attach_replied");
    drop(request);
    let candidate = with_channel(channel, async {
        stage("wait_activated");
        activated(&joined.guard).await?;
        stage("activated");
        joined.initial = joined.guard.status()?;
        ensure!(matches!(joined.initial.phase, DesktopPhase::ActiveView | DesktopPhase::ActiveControl),
            "lost launch authority");
        joined.deadline = opening_deadline(deadline);
        stage("wait_job");
        let expected = joined.during_admission(jobs.completed(ticket, guest)).await?;
        stage("job_done");
        tokio::select! {
            biased;
            _ = jobs.replaced() => bail!("guest job replaced"),
            result = async {
                let resolved = super::resolve_joined(joined, UID, Some(expected)).await;
                match resolved {
                    Ok(Resolution::Candidate(candidate)) => Ok(candidate),
                    Ok(Resolution::NoGraphicalLogin(_)) => {
                        stage("missing_launched_login");
                        bail!("missing launched login")
                    }
                    Err(error) => {
                        stage("resolve_launch_error");
                        Err(error)
                    }
                }
            } => result,
        }
    }).await?;
    stage("resolved_launch");
    bind(candidate, channel, Admission::Started, guest, link).await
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

async fn with_channel<T>(channel: &UnixStream, attachment: impl Future<Output = Result<T>>) -> Result<T> {
    let interrupted = async {
        // A consumed ticket may leave a cached readiness notification.
        // try_read clears that edge without reading any further protocol.
        loop {
            channel.readable().await?;
            match channel.try_read(&mut [0u8]) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                _ => bail!("closed or unexpected guest channel data"),
            }
        }
    };
    tokio::select! {
        biased;
        error = interrupted => error,
        result = attachment => result,
    }
}

async fn session() -> Result<()> {
    let (guest, request, link, transfer) = tokio::time::timeout(PREPARE, receive()).await??;
    let peer = Process::socket(&transfer.socket, 0)?;
    ensure!(peer.pid == link.door_pid(), "substituted socket creator");
    let mut channel = UnixStream::from_std(transfer.socket)?;
    link.monitor(&guest, async |link| {
        tokio::select! {
            biased;
            _ = peer.exited() => bail!("guest socket owner lost"),
            result = serve(request, &guest, link, &mut channel, transfer.guard,
                transfer.deadline) => result,
        }
    }).await
}

/// Watch the managed session from the door and report its exit while no viewer
/// is attached. A missing session at startup is not an exit.
pub fn watch_detached_exit(file: std::fs::File) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let guest = bus::local(Role::Door).await?;
        let mut seen = managed_invocation(&guest).await?;
        let rule = zbus::MatchRule::builder().msg_type(zbus::message::Type::Signal)
            .sender(guest.login.unique.as_str())?.path("/org/freedesktop/login1")?
            .interface("org.freedesktop.login1.Manager")?.member("SessionRemoved")?.build();
        let mut removed = zbus::MessageStream::for_match_rule(rule, &guest.bus.connection, Some(8)).await?;
        while removed.next().await.transpose()?.is_some() {
            let now = managed_invocation(&guest).await.unwrap_or(None);
            if let Some(previous) = seen {
                if now != Some(previous) {
                    let _ = exit_ioctl(&file, previous);
                    seen = now;
                }
            } else {
                seen = now;
            }
        }
        Ok(())
    })
}

async fn managed_invocation(guest: &super::Guest) -> Result<Option<Uuid>> {
    let name = super::account(guest.uid).await?;
    Ok(guest.external(&name).await?.filter(|owner| owner.pam == super::launch::PAM).map(|owner| owner.invocation))
}

fn exit_ioctl(file: &std::fs::File, generation: Uuid) -> std::io::Result<()> {
    let rc = unsafe {
        libc::ioctl(file.as_raw_fd(), _3tched_fs::mounted::stop::EXIT as libc::c_ulong, generation.as_bytes().as_ptr())
    };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// The door process only. No uid switch, no StopUnit, and a logout reply is
/// not completion. Anything uncertain stays pending.
pub(crate) fn stop_for_target(target: StopTarget) -> StopResult {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
        return StopResult::Pending;
    };
    runtime.block_on(stop_managed(target)).unwrap_or(StopResult::Pending)
}

async fn stop_managed(target: StopTarget) -> Result<StopResult> {
    let guest = bus::local(Role::Door).await?;
    match target {
        // The charged id is the open operation, not a systemd invocation.
        // An uncorrelated start never becomes a logout target.
        StopTarget::Starting(_) => Ok(StopResult::Pending),
        StopTarget::AbsentOnly => Ok(if proven_clear(&guest).await? { StopResult::Gone } else { StopResult::Pending }),
        StopTarget::Running(generation) => stop_running(&guest, generation).await,
    }
}

async fn stop_running(guest: &super::Guest, generation: Uuid) -> Result<StopResult> {
    if proven_clear(guest).await? { return Ok(StopResult::Gone); }
    let Some(login) = guest.snapshot().await? else { return Ok(StopResult::Pending); };
    let live = login.external.as_ref().map(|owner| (owner.pam, owner.invocation));
    if !super::exact_session(Some(generation), live) { return Ok(StopResult::Pending); }
    logout(guest, &login).await?;
    Ok(if proven_clear(guest).await? { StopResult::Gone } else { StopResult::Pending })
}

async fn logout(guest: &super::Guest, login: &super::Login) -> Result<()> {
    let bus = super::Bus::observe_user_bus(guest.uid).await?;
    let owner = super::Owner::pin(&bus, "org.xfce.SessionManager", guest.uid).await?;
    ensure!(guest.manager().await?.session_by_pid(owner.process.pid).await? == login.path,
        "manager outside the managed login");
    use std::os::unix::fs::MetadataExt;
    let binary = std::fs::metadata("/usr/bin/xfce4-session")?;
    let running = std::fs::metadata(format!("/proc/{}/exe", owner.process.pid))?;
    ensure!((binary.dev(), binary.ino()) == (running.dev(), running.ino()), "unexpected session manager");
    let proxy = zbus::Proxy::new(&bus.connection, owner.unique.as_str(),
        "/org/xfce/SessionManager", "org.xfce.Session.Manager").await?;
    let inhibited: bool = proxy.call_with_flags(
        "IsInhibited", zbus::proxy::MethodFlags::NoAutoStart.into(), &(1u32,),
    ).await?.context("inhibition unknown")?;
    if inhibited { bail!("logout inhibited"); }
    owner.check(&bus, guest.uid).await?;
    proxy.call_with_flags::<_, _, ()>(
        "Logout", zbus::proxy::MethodFlags::NoAutoStart.into(), &(false, true),
    ).await?.context("logout refused")?;
    Ok(())
}

async fn proven_clear(guest: &super::Guest) -> Result<bool> {
    if !unit_quiet(guest, AGENT_UNIT).await? || !unit_quiet(guest, super::launch::UNIT).await? {
        return Ok(false);
    }
    if guest.snapshot().await?.is_some() { return Ok(false); }
    let bus = super::Bus::observe_user_bus(guest.uid).await?;
    let daemon = zbus::fdo::DBusProxy::new(&bus.connection).await?;
    Ok(!daemon.name_has_owner("org.xfce.SessionManager".try_into()?).await?)
}

async fn unit_quiet(guest: &super::Guest, name: &str) -> Result<bool> {
    let path = match guest.services().await?.get_unit(name).await {
        Ok(path) => path,
        Err(zbus::Error::MethodError(error, _, _))
            if error.as_str() == "org.freedesktop.systemd1.NoSuchUnit" => return Ok(true),
        Err(error) => return Err(error.into()),
    };
    let unit: super::Unit = guest.system.properties(&guest.bus, &path).await?;
    let service = guest.service(&path).await?;
    let main = service.main_pid().await?;
    let control: u32 = service.inner().get_property("ControlPID").await?;
    Ok(super::quiet(&unit, name, main, control))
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
    async fn the_door_rejects_an_extra_cold_request_or_a_command_instead_of_one_request() {
        for bytes in [&[COLD, COLD][..], b"launch".as_slice(), b"\0".as_slice()] {
            let (mut door, peer) = channel().unwrap();
            let mut agent = UnixStream::from_std(peer).unwrap();
            agent.write_all(bytes).await.unwrap();
            assert!(cold_request(&mut door).await.is_err());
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
