//! One admitted workspace per desktop-only AI SDK response. The session owns
//! layout, heartbeat and actions. Each viewport has its own frame sequence,
//! credit and paint receipts within a single bounded carrier budget.

use std::{
    collections::{HashMap, hash_map::Entry},
    sync::{Arc, LazyLock, Mutex},
};

use anyhow::{Context as _, ensure};
use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{json, Value};
use tokio::{sync::mpsc, time::Instant};

use _3tched_fs::mounted::{BrowserCarrier, DesktopCommand, DesktopDecision, DesktopPhase, DesktopRight};
use crate::{
    desktop_workspace::{agent, stream},
    desktop_wire::{CursorMode, Display, Limits, Pixels, State, Tab, Wire},
    tls_door::MountedBrowser,
};
use super::DesktopChunks as Chunks;

const MAX_ACTION: usize = 4096;
const FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

struct Return {
    viewport: Option<u32>,
    bytes: Vec<u8>,
}

#[derive(Clone)]
struct Attachment {
    viewer: BrowserCarrier,
    actions: mpsc::Sender<Return>,
}

type TurnKey = (uuid::Uuid, String);

static ATTACHMENTS: LazyLock<Mutex<HashMap<TurnKey, Attachment>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn locked() -> std::sync::MutexGuard<'static, HashMap<TurnKey, Attachment>> {
    ATTACHMENTS.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// Only this owner removes the entry. A concurrent open cannot replace its
// sender, and cancellation releases the entry before a later open reuses it.
struct Registration(TurnKey);

impl Registration {
    fn claim(turn: String, viewer: &BrowserCarrier, actions: mpsc::Sender<Return>) -> Option<Self> {
        let key = (viewer.mount_instance(), turn);
        match locked().entry(key.clone()) {
            Entry::Occupied(_) => None,
            Entry::Vacant(slot) => {
                slot.insert(Attachment { viewer: viewer.clone(), actions });
                Some(Self(key))
            }
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        locked().remove(&self.0);
    }
}

/// One action tab from the browser for the turn's live attachment.
async fn action(browser: MountedBrowser, turn: &str, tab: &str, viewport: Option<u32>) -> Result<(), StatusCode> {
    if tab.len() > MAX_ACTION.div_ceil(3) * 4 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let Ok(bytes) = STANDARD.decode(tab) else { return Err(StatusCode::BAD_REQUEST) };
    if bytes.is_empty() || bytes.len() > MAX_ACTION {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let returning = browser.desktop_action_carrier().map_err(|_| StatusCode::GONE)?.clone();
    let key = (returning.mount_instance(), turn.to_owned());
    let Attachment { viewer, actions } = locked().get(&key).cloned().ok_or(StatusCode::GONE)?;
    // Select the viewer first, then check the return and original carriers.
    // Keep this sender if a new registration races the checks. No request
    // may move to a later attachment that happens to reuse the same turn ID.
    let current = tokio::time::timeout(FRAME_TIMEOUT,
        tokio::task::spawn_blocking(move || viewer.check_desktop_return(&returning))
    ).await;
    if !matches!(current, Ok(Ok(Ok(())))) { return Err(StatusCode::GONE); }
    actions.try_send(Return { viewport, bytes }).map_err(|error| match error {
        mpsc::error::TrySendError::Full(_) => StatusCode::TOO_MANY_REQUESTS,
        mpsc::error::TrySendError::Closed(_) => StatusCode::GONE,
    })
}

pub(super) async fn attach(turn: String, browser: MountedBrowser, chunks: Chunks) {
    let sealed = browser.limits();
    let Ok(limits) = Limits::from_sealed(sealed) else { return };
    let mut wire = Wire::new(limits);
    let (actions, mut inputs) = mpsc::channel(16);
    let Some(registration) = browser.desktop_action_carrier().ok()
        .and_then(|viewer| Registration::claim(turn, viewer, actions)) else {
        let _ = status(&chunks, &mut wire, Display::State(State::Unavailable)).await;
        return;
    };
    let end = handoff(browser, Instant::now(), None, async |attachment| {
        let mut windows = Windows {
            limits, budget: sealed.1.min(512 * 1024), views: HashMap::new(), awaiting_tree: true,
        };
        hold(attachment, &mut wire, &chunks, &mut inputs, &mut windows).await
    }).await;
    inputs.close();
    drop(registration);
    let _ = status(&chunks, &mut wire, Display::State(end)).await;
}

/// Both transports use the identical carrier-bound operation. The guard owns
/// progress and cancellation; only a confirmed terminal receipt can invoke
/// the transport's consumer with the guest descriptors.
pub(super) async fn handoff(
    browser: MountedBrowser, opened: Instant,
    admitted: Option<tokio::sync::oneshot::Sender<()>>,
    consume: impl for<'a> AsyncFnOnce(agent::Attachment<'a>) -> anyhow::Result<()>,
) -> State {
    let Ok(Ok((call, guard))) = tokio::task::spawn_blocking(move || browser.bind_desktop()).await else {
        return State::Unavailable;
    };
    let worker = tokio::task::spawn_blocking(move || call.submit());
    let worked = agent::handoff(
        guard, opened, async move { worker.await.context("desktop open worker lost")? }, consume, admitted,
    ).await;
    match worked {
        Ok(()) | Err(agent::OpenEnd::Disconnected) => State::Disconnected,
        Err(agent::OpenEnd::Unavailable) => State::Unavailable,
        Err(agent::OpenEnd::Refused(reason)) => State::from(reason),
        Err(agent::OpenEnd::Unknown) => State::OutcomeUnknown,
    }
}

struct Viewport {
    window_id: String,
    wire: Wire,
    frame: u32,
}

struct Windows {
    limits: Limits,
    budget: u64,
    views: HashMap<u32, Viewport>,
    awaiting_tree: bool,
}

impl Windows {
    fn update(&mut self, payload: &[u8]) -> anyhow::Result<()> {
        ensure!(payload.len().is_multiple_of(8), "invalid viewport list");
        let mut active = HashMap::new();
        for pair in payload.chunks_exact(8) {
            let generation = u32::from_be_bytes(pair[..4].try_into()?);
            let xid = u32::from_be_bytes(pair[4..].try_into()?);
            let window_id = format!("0x{xid:08x}");
            ensure!(generation != 0 && xid != 0 && !active.contains_key(&generation));
            let view = self.views.remove(&generation).unwrap_or_else(|| Viewport {
                window_id: window_id.clone(), wire: Wire::new(self.limits), frame: 0,
            });
            ensure!(view.window_id == window_id);
            active.insert(generation, view);
        }
        self.views = active;
        Ok(())
    }

    fn available(&self) -> u64 {
        self.budget.saturating_sub(self.views.values().map(|view| view.wire.outstanding_bytes()).sum())
    }
}

async fn hold(
    attachment: agent::Attachment<'_>, wire: &mut Wire, chunks: &Chunks,
    inputs: &mut mpsc::Receiver<Return>, windows: &mut Windows,
) -> anyhow::Result<()> {
    if status(chunks, wire, Display::State(State::Ready)).await.is_err() { return Ok(()); }
    if attachment.guard.status()?.phase == DesktopPhase::ActiveView {
        status(chunks, wire, Display::State(State::ViewOnly)).await
            .map_err(|_| anyhow::anyhow!("desktop response closed"))?;
    }
    let (progress, mut pongs) = tokio::sync::watch::channel(0u32);
    let liveness = async {
        loop {
            tokio::time::timeout(std::time::Duration::from_secs(8), pongs.changed()).await
                .context("desktop round trip timed out")??;
        }
    };
    tokio::select! {
        result = liveness => result,
        result = send_workspace(attachment, wire, chunks, inputs, windows, &progress) => result,
    }
}

async fn deliver(
    chunks: &Chunks, attachment: &agent::Attachment<'_>, revision: u64, part: Value,
) -> anyhow::Result<()> {
    let closed = json!({ "type":"data-xfce-status", "id":"session", "data":{"state":"disconnected"} });
    tokio::time::timeout(FRAME_TIMEOUT, chunks.send_record(part, attachment.guard, revision, closed))
        .await?.map_err(|_| anyhow::anyhow!("desktop response closed"))
}

async fn send_workspace(
    attachment: agent::Attachment<'_>, wire: &mut Wire, chunks: &Chunks,
    inputs: &mut mpsc::Receiver<Return>, windows: &mut Windows,
    progress: &tokio::sync::watch::Sender<u32>,
) -> anyhow::Result<()> {
    let period = std::time::Duration::from_secs(2);
    let mut heartbeat = tokio::time::interval_at(Instant::now() + period, period);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut out = Vec::new();
    let mut current = None;
    let input = stream::read_frame(attachment.channel);
    tokio::pin!(input);
    loop {
        tokio::select! {
            biased;
            _ = chunks.closed() => return Ok(()),
            _ = heartbeat.tick() => {
                let ping = wire.next_ping()?;
                if status(chunks, wire, ping).await.is_err() { return Ok(()); }
            }
            incoming = inputs.recv() => {
                let Some(message) = incoming else { return Ok(()); };
                if !handle_input(&attachment, wire, windows, message, progress).await? { return Ok(()); }
            }
            frame = &mut input => {
                input.set(stream::read_frame(attachment.channel));
                let Some((tag, payload)) = frame? else { return Ok(()); };
                match tag {
                    stream::TAG_STREAM_READY => {
                        ensure!(payload.is_empty(), "invalid desktop readiness record");
                        stream::write_frame(attachment.channel, stream::TAG_SCREEN_NEXT, &[]).await?;
                        continue;
                    }
                    stream::TAG_VIEWPORTS => {
                        windows.update(&payload)?;
                        continue;
                    }
                    stream::TAG_PATCH => {
                        let part: Value = serde_json::from_slice(&payload)?;
                        match part["type"].as_str() {
                            Some("data-xfce-tree") => windows.awaiting_tree = false,
                            Some("data-xfce-patch") if windows.awaiting_tree => continue,
                            Some("data-xfce-patch") => {}
                            _ => anyhow::bail!("unexpected workspace layout record"),
                        }
                        deliver(chunks, &attachment, attachment.guard.status()?.revision, part).await?;
                        continue;
                    }
                    stream::TAG_SCREEN_BEGIN if payload.len() == 19 => {
                        ensure!(current.is_none());
                        current = Some((u32::from_be_bytes(payload[15..].try_into()?),
                            u64::from_be_bytes(payload[7..15].try_into()?)));
                    }
                    stream::TAG_SCREEN_TILE | stream::TAG_SCREEN_END => {}
                    _ => anyhow::bail!("unexpected desktop record"),
                }
                let (generation, revision) = current.context("missing viewport begin")?;
                if tag == stream::TAG_SCREEN_END { current = None; }
                // A window can disappear while its last tiles are still in IPC.
                if windows.awaiting_tree || !windows.views.contains_key(&generation) { continue; }
                let bytes = if tag == stream::TAG_SCREEN_BEGIN {
                    let guard = Arc::clone(attachment.guard);
                    tokio::time::timeout(FRAME_TIMEOUT, async {
                        loop {
                            let decision = agent::guard_worker(&guard, move |g| {
                                Ok(g.request(DesktopCommand::Check(DesktopRight::Deliver, revision))?)
                            }).await?;
                            match decision {
                                DesktopDecision::Allowed => return Ok::<(), anyhow::Error>(()),
                                DesktopDecision::Busy => tokio::time::sleep(std::time::Duration::from_millis(1)).await,
                                _ => anyhow::bail!("desktop delivery no longer admitted"),
                            }
                        }
                    }).await??;
                    &payload[..15]
                } else { &payload[..] };
                let required = match tag {
                    stream::TAG_SCREEN_BEGIN => 28,
                    stream::TAG_SCREEN_END => 16,
                    _ => 12 + bytes.len() as u64,
                };
                ensure!(required <= windows.budget, "desktop tile exceeds carrier credit");
                let deadline = Instant::now() + FRAME_TIMEOUT;
                while windows.available() < required {
                    let next = tokio::select! {
                        _ = chunks.closed() => return Ok(()),
                        _ = heartbeat.tick() => {
                            let ping = wire.next_ping()?;
                            if status(chunks, wire, ping).await.is_err() { return Ok(()); }
                            continue;
                        }
                        msg = tokio::time::timeout_at(deadline, inputs.recv()) => msg?,
                    };
                    let Some(message) = next else { return Ok(()); };
                    if !handle_input(&attachment, wire, windows, message, progress).await? { return Ok(()); }
                }
                // A resync received while awaiting credit retires this frame.
                let Some(view) = windows.views.get_mut(&generation) else { continue };
                if view.frame == 0 {
                    view.wire.encode(0, Display::State(State::Ready), &mut out)?;
                    deliver(chunks, &attachment, revision, json!({
                        "type":"data-xfce-status", "id":format!("viewport-{generation}"),
                        "data":{"generation":generation, "windowId":view.window_id, "tab":STANDARD.encode(&out)}
                    })).await?;
                }
                let (epoch, record) = agent_record(view.wire.epoch(), &mut view.frame, tag, bytes, true)?;
                view.wire.encode(epoch, record, &mut out)?;
                // A raw 128-square RGB tile expands past 64 KiB in base64.
                const FRAGMENT: usize = 42 * 1024;
                for (index, fragment) in out.chunks(FRAGMENT).enumerate() {
                    deliver(chunks, &attachment, revision, json!({
                        "type":"data-xfce-pixel", "transient":true,
                        "data":{"generation":generation, "windowId":view.window_id,
                            "frame":view.frame, "index":index, "count":out.len().div_ceil(FRAGMENT),
                            "tab":STANDARD.encode(fragment)}
                    })).await?;
                }
            }
        }
    }
}

pub(super) fn agent_record<'a>(
    epoch: u32, frame: &mut u32, tag: u8, payload: &'a [u8], native_screen: bool,
) -> anyhow::Result<(u32, Display<'a>)> {
    if tag == stream::TAG_PATCH { return Ok((epoch, Display::Patch(payload))); }
    anyhow::ensure!(native_screen, "unexpected native screen record");
    let pair = |i: usize| u16::from_be_bytes([payload[i], payload[i + 1]]);
    match tag {
        stream::TAG_SCREEN_BEGIN if payload.len() == 15 && payload[0] <= 1 => {
            let full = payload[0] == 1;
            let base = if full { 0 } else { *frame };
            *frame = base.checked_add(1).context("desktop frame number exhausted")?;
            let next_epoch = epoch.checked_add(u32::from(full)).context("desktop epoch exhausted")?;
            Ok((next_epoch, Display::Begin {
                frame: *frame, base, full, width: pair(1), height: pair(3), tiles: pair(5),
                cursor: CursorMode::Embedded,
            }))
        }
        stream::TAG_SCREEN_TILE if payload.len() > 9 => {
            let pixels = match payload[8] {
                1 => Pixels::Rgb24(&payload[9..]),
                2 => Pixels::Png(&payload[9..]),
                _ => anyhow::bail!("unknown desktop tile encoding"),
            };
            Ok((epoch, Display::Tile { x: pair(0), y: pair(2), width: pair(4), height: pair(6), pixels }))
        }
        stream::TAG_SCREEN_END if payload.is_empty() => Ok((epoch, Display::End(*frame))),
        _ => anyhow::bail!("invalid native desktop record"),
    }
}

async fn handle_input(
    attachment: &agent::Attachment<'_>, wire: &mut Wire, windows: &mut Windows,
    message: Return, progress: &tokio::sync::watch::Sender<u32>,
) -> anyhow::Result<bool> {
    let bytes = tokio_tungstenite::tungstenite::Message::Binary(message.bytes.into());
    if let Some(generation) = message.viewport {
        let Some(view) = windows.views.get_mut(&generation) else { return Ok(true); };
        match view.wire.decode(&bytes)? {
            Tab::Credit(_) => {}
            Tab::Presented(_) => {
                stream::write_frame(attachment.channel, stream::TAG_SCREEN_NEXT, &generation.to_be_bytes()).await?;
            }
            _ => anyhow::bail!("invalid viewport return"),
        }
        return Ok(true);
    }
    match wire.decode(&bytes)? {
        Tab::Disconnect => return Ok(false),
        Tab::Pong(challenge) => { progress.send_replace(challenge); }
        Tab::Action(payload) => {
            let phase = attachment.guard.status()?.phase;
            let resync = stream::is_readonly_action(&payload);
            if phase == DesktopPhase::ActiveControl || (phase == DesktopPhase::ActiveView && resync) {
                if resync {
                    windows.views.clear();
                    windows.awaiting_tree = true;
                }
                stream::write_frame(attachment.channel, stream::TAG_ACTION, &payload).await?;
            }
        }
        _ => anyhow::bail!("invalid desktop return"),
    }
    Ok(true)
}

async fn status(chunks: &Chunks, wire: &mut Wire, display: Display<'_>) -> Result<(), ()> {
    let mut bytes = Vec::new();
    wire.encode(wire.epoch(), display, &mut bytes).map_err(|_| ())?;
    let id = if matches!(display, Display::Ping { .. }) { "heartbeat" } else { "session" };
    chunks.send_status(json!({
        "type":"data-xfce-status", "id":id, "data":{ "tab":STANDARD.encode(bytes) }
    })).await
}

/// A return POST must match the original viewer on this guest's mount.
pub(super) async fn action_turn(
    browser: Option<MountedBrowser>, body: Value,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Some(browser) = browser else {
        return (StatusCode::FORBIDDEN, "desktop requires the mounted browser connection").into_response();
    };
    let id = body["id"].as_str().unwrap_or_default();
    let tab = body["action"].as_str().unwrap_or_default();
    let viewport = match body.get("viewport") {
        None => None,
        Some(value) => match value.as_u64().and_then(|v| u32::try_from(v).ok()) {
            Some(generation) if generation != 0 => Some(generation),
            _ => return StatusCode::BAD_REQUEST.into_response(),
        }
    };
    match action(browser, id, tab, viewport).await {
        Ok(()) => crate::container_ui_door::done_stream(),
        Err(status) => (status, axum::Json(json!({ "error": "no desktop attachment" }))).into_response(),
    }
}
