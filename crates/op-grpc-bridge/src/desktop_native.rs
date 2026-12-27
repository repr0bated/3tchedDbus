//! RemoteMount's private desktop stream. Keep the guard and guest socket in
//! handoff's scope, independently of HTTP/2 demand for another display record.

use std::{sync::{Arc, Weak}, time::Duration};

use _3tched_fs::mounted::{DesktopCommand, DesktopDecision, DesktopGuard, DesktopPhase, DesktopRight};
use anyhow::{Context, Result, bail, ensure};
use op_linux_desktop::mount::proto::WireRecord;
use tokio::{sync::mpsc, time::{self, Instant}};
use tonic::{Status, Streaming};

use crate::{
    desktop_wire::{Display, Error, HEADER, Limits, State, Tab, Wire},
    desktop_workspace::{agent, stream},
    tls_door::MountedBrowser,
};
use super::desktop_turn::{agent_record, handoff};

pub(super) const PATH: &str = "/threetched.mount.v1.RemoteMount/Desktop";
const OPEN: Duration = Duration::from_secs(30);
const ROUND_TRIP: Duration = Duration::from_secs(8);
const HEARTBEAT: Duration = Duration::from_secs(2);

struct GuestRecord {
    tag: u8,
    payload: Vec<u8>,
    guard: Weak<DesktopGuard>,
}

struct Outbound {
    record: Vec<u8>,
    fence: Option<Weak<DesktopGuard>>,
    begin: Option<u64>,
    grant: bool,
}

impl Outbound {
    fn status(wire: &mut Wire, display: Display<'_>) -> Result<Self> {
        let mut record = Vec::new();
        wire.encode(wire.epoch(), display, &mut record)?;
        Ok(Self { record, fence: None, begin: None, grant: false })
    }

    // Recheck at the point tonic asks for the message, not when it was
    // queued. The queue never owns the viewer claim. Only a control-only
    // downgrade can change an active revision without ending this guard.
    async fn deliver(&mut self, revision: &mut Option<u64>) -> Result<()> {
        let Some(fence) = &self.fence else { return Ok(()) };
        let guard = fence.upgrade().context("desktop ended")?;
        let mut checked = *revision;
        loop {
            let status = agent::guard_worker(&guard, |g| Ok(g.status()?)).await?;
            ensure!(matches!(status.phase, DesktopPhase::ActiveControl | DesktopPhase::ActiveView),
                "desktop no longer active");
            if self.grant && status.phase != DesktopPhase::ActiveControl {
                // A queued grant lost the race. Preserve its sequence/token
                // as a negative acknowledgement before the ViewOnly record.
                self.record[HEADER] = 0;
            }
            let Some(captured) = self.begin.or(checked) else { break };
            if self.begin.is_none() && status.revision == captured { break; }
            ensure!(status.revision == captured || (status.phase == DesktopPhase::ActiveView
                && captured.checked_add(1) == Some(status.revision)), "stale desktop frame");
            let current = status.revision;
            let decision = agent::guard_worker(&guard, move |g| {
                Ok(g.request(DesktopCommand::Check(DesktopRight::Deliver, current))?)
            }).await?;
            match decision {
                DesktopDecision::Allowed => { checked = Some(current); break; }
                // Capture and input share the single guarded command slot.
                DesktopDecision::Busy => time::sleep(Duration::from_millis(1)).await,
                DesktopDecision::Denied if status.phase == DesktopPhase::ActiveControl => {
                    let next = agent::guard_worker(&guard, |g| Ok(g.status()?)).await?;
                    ensure!(next.phase == DesktopPhase::ActiveView && current.checked_add(1) == Some(next.revision),
                        "desktop delivery refused");
                }
                _ => bail!("desktop delivery refused"),
            }
        }
        *revision = checked;
        Ok(())
    }
}

pub(super) fn open(
    browser: MountedBrowser, input: Streaming<WireRecord>, opened: Instant,
) -> Result<impl futures::Stream<Item = Result<WireRecord, Status>> + Send + 'static, Status> {
    let limits = Limits::from_sealed(browser.limits())
        .map_err(|_| Status::failed_precondition("desktop carrier limits unavailable"))?;
    let mut wire = Wire::new(limits);
    let first = Outbound::status(&mut wire, Display::State(State::Starting))
        .map_err(|_| Status::internal("desktop stream unavailable"))?;
    Ok(async_stream::stream! {
        let (output, mut responses) = mpsc::channel(1);
        tokio::spawn(async move {
            let (display, mut frames) = mpsc::channel(1);
            let (controls, mut commands) = mpsc::channel(16);
            let mut shutdown = browser.clone();
            let mut ready = false;
            let end = tokio::select! {
                biased;
                _ = output.closed() => return,
                _ = shutdown.cancelled() => return,
                end = handoff(browser, opened, None, async |attachment| {
                    relay(attachment, &display, &mut commands).await
                }) => end,
                result = pump(&mut wire, opened, input, &mut frames, &controls, &output, &mut ready) => {
                    match result {
                        Ok(()) => State::Disconnected,
                        Err(_) if ready => State::Unavailable,
                        Err(_) => State::OutcomeUnknown,
                    }
                }
            };
            // Handoff (including its guard) has been dropped. Never wait for
            // a stalled receiver to drain before releasing the viewer.
            if let Ok(end) = Outbound::status(&mut wire, Display::State(end)) {
                let _ = time::timeout(Duration::from_secs(1), output.send(end)).await;
            }
        });
        yield Ok(WireRecord { record: first.record });
        let mut revision = None;
        while let Some(mut item) = responses.recv().await {
            if !matches!(time::timeout(Duration::from_secs(1), item.deliver(&mut revision)).await, Ok(Ok(()))) {
                responses.close();
                yield Err(Status::unavailable("desktop delivery ended"));
                break;
            }
            yield Ok(WireRecord { record: item.record });
        }
    })
}

// A delivery check on the response task can briefly own a strong reference.
// Retire its authority immediately, even when that task is no longer polled.
struct CloseOnExit<'a>(&'a DesktopGuard);

impl Drop for CloseOnExit<'_> {
    fn drop(&mut self) {
        let _ = self.0.close();
    }
}

async fn relay(
    attachment: agent::Attachment<'_>, display: &mpsc::Sender<GuestRecord>,
    commands: &mut mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let _close = CloseOnExit(attachment.guard);
    let channel = attachment.channel;
    let Some((stream::TAG_STREAM_READY, payload)) = stream::read_frame(channel).await? else {
        bail!("missing desktop readiness");
    };
    ensure!(payload.is_empty(), "invalid desktop readiness");
    stream::write_frame(channel, stream::TAG_NATIVE, &[]).await?;
    let send = |tag, payload| display.send(GuestRecord { tag, payload, guard: Arc::downgrade(attachment.guard) });
    send(stream::TAG_STREAM_READY, payload).await.map_err(|_| anyhow::anyhow!("desktop ended"))?;
    // The guest must receive release and presentation even when a tile is
    // blocked on client credit. Never cancel and restart a partial IPC read.
    let read = async {
        while let Some((tag, payload)) = stream::read_frame(channel).await? {
            ensure!(matches!(tag, stream::TAG_SCREEN_BEGIN | stream::TAG_SCREEN_TILE | stream::TAG_SCREEN_END
                | stream::TAG_FOCUS | stream::TAG_VIEW_ONLY), "unexpected native desktop record");
            if send(tag, payload).await.is_err() { break; }
        }
        Ok(())
    };
    let write = async {
        while let Some(record) = commands.recv().await {
            time::timeout(Duration::from_secs(1), stream::write_frame(channel, stream::TAG_CONTROL, &record)).await??;
        }
        Ok(())
    };
    tokio::select! { result = read => result, result = write => result }
}

impl GuestRecord {
    fn encode(&self, wire: &mut Wire, frame: &mut u32) -> Result<Option<Outbound>, Error> {
        let payload = self.payload.as_slice();
        let mut next = *frame;
        let epoch = wire.epoch();
        let (epoch, display) = match self.tag {
            stream::TAG_STREAM_READY => (epoch, Display::State(State::Ready)),
            stream::TAG_VIEW_ONLY => {
                if !payload.is_empty() { return Err(Error::Invalid); }
                if wire.view_only() { return Ok(None); }
                (epoch, Display::State(State::ViewOnly))
            }
            stream::TAG_FOCUS => {
                let &[accepted @ 0..=1, a, b, c, d] = payload else { return Err(Error::Invalid) };
                let token = u32::from_be_bytes([a, b, c, d]);
                let Some(reply) = wire.focus_reply(accepted == 1, token) else { return Ok(None) };
                (epoch, reply)
            }
            tag => agent_record(epoch, &mut next, tag, payload, true).map_err(|_| Error::Invalid)?,
        };
        let mut record = Vec::new();
        wire.encode(epoch, display, &mut record)?;
        *frame = next;
        let begin = if self.tag == stream::TAG_SCREEN_BEGIN {
            Some(u64::from_be_bytes(payload[7..15].try_into().map_err(|_| Error::Invalid)?))
        } else { None };
        Ok(Some(Outbound {
            record, fence: Some(self.guard.clone()), begin,
            grant: matches!(display, Display::Focus { accepted: true, .. }),
        }))
    }
}

async fn pump(
    wire: &mut Wire, opened: Instant, mut input: Streaming<WireRecord>, frames: &mut mpsc::Receiver<GuestRecord>,
    controls: &mpsc::Sender<Vec<u8>>, output: &mpsc::Sender<Outbound>, ready: &mut bool,
) -> Result<()> {
    let mut heartbeat = time::interval_at(opened + HEARTBEAT, HEARTBEAT);
    heartbeat.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    let mut pong_deadline = opened + ROUND_TRIP;
    let mut first = true;
    let mut painting = false;
    let mut frame_deadline = opened + OPEN;
    let mut frame = 0;
    let mut pending: Option<GuestRecord> = None;
    let mut blocked = false;
    let mut ping = false;
    loop {
        tokio::select! {
            biased;
            _ = time::sleep_until(pong_deadline) => bail!("desktop round trip expired"),
            _ = time::sleep_until(frame_deadline), if first || blocked || painting => {
                bail!("desktop presentation expired");
            }
            _ = heartbeat.tick() => ping = true,
            slot = output.reserve(), if ping || (pending.is_some() && !blocked) => {
                let slot = slot.context("desktop closed")?;
                if ping {
                    ping = false;
                    let request = wire.next_ping()?;
                    slot.send(Outbound::status(wire, request)?);
                    continue;
                }
                let item = pending.take().context("missing desktop record")?;
                match item.encode(wire, &mut frame) {
                    Ok(Some(record)) => {
                        if item.tag == stream::TAG_STREAM_READY { *ready = true; }
                        if matches!(item.tag, stream::TAG_SCREEN_BEGIN | stream::TAG_SCREEN_TILE | stream::TAG_SCREEN_END) {
                            painting = true;
                            if !first { frame_deadline = Instant::now() + ROUND_TRIP; }
                        }
                        slot.send(record);
                    }
                    Ok(None) => {}
                    Err(Error::Credit) => {
                        // Hold exactly this record. Continue reading the other
                        // direction, including release, while waiting for ACKs.
                        if !first { frame_deadline = Instant::now() + ROUND_TRIP; }
                        pending = Some(item);
                        blocked = true;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            incoming = input.message() => {
                let Some(message) = incoming.map_err(|_| anyhow::anyhow!("desktop input ended"))? else {
                    return Ok(());
                };
                let Some(tab) = wire.decode_native(&message.record)? else { continue };
                match tab {
                    Tab::Disconnect | Tab::Resync => return Ok(()),
                    Tab::Pong(_) => pong_deadline = Instant::now() + ROUND_TRIP,
                    Tab::Credit(_) => blocked = false,
                    Tab::Presented(_) | Tab::FocusRequest { .. } | Tab::Release(_) | Tab::Input { .. } => {
                        if matches!(tab, Tab::Presented(_)) {
                            first = false;
                            painting = false;
                        }
                        controls.try_send(message.record).map_err(|_| anyhow::anyhow!("desktop input stalled"))?;
                    }
                    Tab::Action(_) => bail!("unexpected desktop action"),
                }
            }
            incoming = frames.recv(), if pending.is_none() => {
                pending = Some(incoming.context("desktop source closed")?);
            }
        }
    }
}
