//! The desktop rides the chat turn it was opened from. Its binary tab stream
//! is carried one data part per tab inside the same chunked fetch body, and
//! its actions return on the same URL as an `action` body keyed by the turn's
//! chat id. No upgrade, no second stream.
//!
//! Native screen tiles and catalog patches share the admitted attachment.
//! The browser returns display credit, presentation receipts and catalog actions.

use std::{
    collections::{HashMap, hash_map::Entry},
    sync::{Arc, LazyLock, Mutex, atomic::{AtomicBool, Ordering}},
};

use anyhow::Context as _;
use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{json, Value};
use tokio::{sync::mpsc, task::JoinHandle, time::Instant};

use _3tched_fs::mounted::{BrowserCarrier, DesktopCommand, DesktopDecision, DesktopPhase, DesktopRight};
use crate::{
    desktop_workspace::{agent, stream},
    desktop_wire::{CursorMode, Display, Error as WireError, Limits, Pixels, State, Tab, Wire},
    tls_door::MountedBrowser,
};
use super::DesktopChunks as Chunks;

const MAX_ACTION: usize = 4096;
const FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Clone)]
struct Attachment {
    viewer: BrowserCarrier,
    actions: mpsc::Sender<Vec<u8>>,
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
    fn claim(turn: String, viewer: &BrowserCarrier, actions: mpsc::Sender<Vec<u8>>) -> Option<Self> {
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
async fn action(browser: MountedBrowser, turn: &str, tab: &str) -> Result<(), StatusCode> {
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
    actions.try_send(bytes).map_err(|error| match error {
        mpsc::error::TrySendError::Full(_) => StatusCode::TOO_MANY_REQUESTS,
        mpsc::error::TrySendError::Closed(_) => StatusCode::GONE,
    })
}

/// Attach the desktop for one turn and emit its tabs into the body until
/// either side leaves. Awaited after the turn's own chunks so the body stays
/// open exactly as long as the desktop does.
pub(super) fn attach(
    turn: String,
    browser: MountedBrowser,
    chunks: Chunks,
    admitted: Option<tokio::sync::oneshot::Sender<()>>,
    native_screen: bool,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(limits) = Limits::from_sealed(browser.limits()) else { return };
        let mut wire = Wire::new(limits);
        let opened = Instant::now();
        let (actions, mut inputs) = mpsc::channel::<Vec<u8>>(16);
        let Some(registration) = browser.desktop_action_carrier().ok()
            .and_then(|viewer| Registration::claim(turn, viewer, actions)) else {
            let _ = tab(&chunks, &mut wire, Display::State(State::Unavailable)).await;
            return;
        };
        let Ok(joined) = tokio::task::spawn_blocking({
            let browser = browser.clone();
            move || browser.bind_desktop()
        }).await else { return };
        let Ok((call, guard)) = joined else {
            drop(registration);
            let _ = tab(&chunks, &mut wire, Display::State(State::Unavailable)).await;
            return;
        };
        tracing::info!("desktop bind_desktop succeeded");
        let cancel = Arc::new(AtomicBool::new(false));
        let _stop = CancelOnDrop(cancel.clone());
        let flag = cancel.clone();
        let worker = tokio::task::spawn_blocking(move || call.submit_until(&flag));
        let worked = agent::handoff(
            guard,
            opened,
            async move { worker.await.context("desktop open worker lost")? },
            async |attachment| hold(attachment, &mut wire, &chunks, &mut inputs, native_screen).await,
            admitted,
        ).await;
        let end = match worked {
            Ok(()) | Err(agent::OpenEnd::Disconnected) => State::Disconnected,
            Err(agent::OpenEnd::Unavailable) => State::Unavailable,
            Err(agent::OpenEnd::Refused(reason)) => State::from(reason),
            Err(agent::OpenEnd::Unknown) => State::OutcomeUnknown,
        };
        inputs.close();
        drop(registration);
        let _ = tab(&chunks, &mut wire, Display::State(end)).await;
    })
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

async fn hold(
    attachment: agent::Attachment<'_>,
    wire: &mut Wire,
    chunks: &Chunks,
    inputs: &mut mpsc::Receiver<Vec<u8>>,
    native_screen: bool,
) -> anyhow::Result<()> {
    if report(chunks, wire, State::Ready).await.is_err() {
        return Ok(());
    }
    let (progress, mut pongs) = tokio::sync::watch::channel(0u32);
    let liveness = async {
        // A queue blocked on browser output also drops the viewer claim.
        // Only a valid reply to a challenge proves the return path is live.
        loop {
            tokio::time::timeout(std::time::Duration::from_secs(8), pongs.changed()).await
                .context("desktop round trip timed out")??;
        }
    };
    tokio::select! {
        result = liveness, if native_screen => result,
        result = send_workspace(attachment, wire, chunks, inputs, native_screen, &progress) => result,
    }
}

async fn send_workspace(
    attachment: agent::Attachment<'_>, wire: &mut Wire, chunks: &Chunks,
    inputs: &mut mpsc::Receiver<Vec<u8>>, native_screen: bool,
    progress: &tokio::sync::watch::Sender<u32>,
) -> anyhow::Result<()> {
    let period = std::time::Duration::from_secs(2);
    let mut heartbeat = tokio::time::interval_at(Instant::now() + period, period);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut out = Vec::new();
    let mut first_patch = true;
    let mut first_presentation = true;
    let mut frame_number = 0u32;
    let mut capture_revision = None;
    let first_screen_deadline = Instant::now() + std::time::Duration::from_secs(90);
    let presentation_timeout = tokio::time::sleep(FRAME_TIMEOUT);
    tokio::pin!(presentation_timeout);
    let input = stream::read_frame(attachment.channel);
    tokio::pin!(input);
    loop {
        tokio::select! {
            biased;
            // The browser left: release the attachment instead of waiting for
            // the next agent tick.
            _ = chunks.closed() => return Ok(()),
            _ = tokio::time::sleep_until(first_screen_deadline), if native_screen && first_presentation => {
                anyhow::bail!("first native desktop image timed out");
            }
            _ = &mut presentation_timeout, if wire.awaiting_presentation() => {
                anyhow::bail!("desktop presentation timed out");
            }
            _ = heartbeat.tick(), if native_screen => {
                let ping = wire.next_ping()?;
                if tab(chunks, wire, ping).await.is_err() { return Ok(()); }
            }
            incoming = inputs.recv() => {
                let Some(message) = incoming else { return Ok(()); };
                if !handle_input(&attachment, wire, message, &mut first_presentation, progress).await? { return Ok(()); }
            }
            frame = &mut input => {
                input.set(stream::read_frame(attachment.channel));
                let Some((tag, payload)) = frame? else { return Ok(()); };
                if tag == stream::TAG_SCREEN_ERROR && native_screen {
                    let [stage] = payload.as_slice() else { anyhow::bail!("invalid capture failure record") };
                    let stage = stream::CAPTURE_STAGES.get(usize::from(*stage)).context("invalid capture stage")?;
                    anyhow::bail!("guest desktop capture failed during {stage}");
                }
                if tag == stream::TAG_STREAM_READY {
                    anyhow::ensure!(payload.is_empty(), "invalid desktop readiness record");
                    if native_screen {
                        stream::write_frame(attachment.channel, stream::TAG_SCREEN_NEXT, &[]).await?;
                    }
                    continue;
                }
                let previous_epoch = wire.epoch();
                let (epoch, record) = agent_record(previous_epoch, &mut frame_number, tag, &payload, native_screen)?;
                let revision = if tag == stream::TAG_SCREEN_BEGIN {
                    let revision = u64::from_be_bytes(payload[7..15].try_into()?);
                    let guard = Arc::clone(attachment.guard);
                    let admitted = tokio::time::timeout(FRAME_TIMEOUT, tokio::task::spawn_blocking(move ||
                        guard.request(DesktopCommand::Check(DesktopRight::Deliver, revision))
                    )).await???;
                    anyhow::ensure!(admitted == DesktopDecision::Allowed, "desktop delivery no longer admitted");
                    if first_presentation {
                        tracing::info!(width = u16::from_be_bytes([payload[1], payload[2]]),
                            height = u16::from_be_bytes([payload[3], payload[4]]),
                            "first native XFCE frame admitted for browser delivery");
                    }
                    capture_revision = Some(revision);
                    revision
                } else if tag == stream::TAG_PATCH {
                    attachment.guard.status()?.revision
                } else {
                    capture_revision.context("missing captured screen revision")?
                };
                let credit_deadline = Instant::now() + FRAME_TIMEOUT;
                // A 1920x1080 native frame can exceed the whole credit window.
                // Hold just this tile while processing ACKs and disconnects.
                loop {
                    match wire.encode(epoch, record, &mut out) {
                        Ok(()) => break,
                        Err(WireError::Credit) => {
                            let next = tokio::select! {
                                _ = chunks.closed() => return Ok(()),
                                _ = heartbeat.tick(), if native_screen => {
                                    let ping = wire.next_ping()?;
                                    if tab(chunks, wire, ping).await.is_err() { return Ok(()); }
                                    continue;
                                }
                                msg = tokio::time::timeout_at(credit_deadline, inputs.recv()) => msg?,
                            };
                            let Some(message) = next else { return Ok(()); };
                            if !handle_input(&attachment, wire, message, &mut first_presentation, progress).await? { return Ok(()); }
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                let disconnected = part(&STANDARD.encode(wire.disconnected_in_place(previous_epoch)?));
                let send = chunks.send_record(part(&STANDARD.encode(&out)), attachment.guard, revision, disconnected);
                if tokio::time::timeout(FRAME_TIMEOUT, send).await?.is_err() { return Ok(()); }
                if tag == stream::TAG_SCREEN_END {
                    presentation_timeout.as_mut().reset(Instant::now() + FRAME_TIMEOUT);
                }
                if first_patch && tag == stream::TAG_PATCH {
                    first_patch = false;
                    tracing::info!("first desktop patch sent to browser response");
                }
            }
        }
    }
}

fn agent_record<'a>(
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
    attachment: &agent::Attachment<'_>, wire: &mut Wire, message: Vec<u8>,
    first_presentation: &mut bool, progress: &tokio::sync::watch::Sender<u32>,
) -> anyhow::Result<bool> {
    match wire.decode(&tokio_tungstenite::tungstenite::Message::Binary(message.into()))? {
        Tab::Disconnect | Tab::Resync => return Ok(false),
        Tab::Pong(challenge) => { progress.send_replace(challenge); }
        Tab::Presented(_) => {
            if *first_presentation {
                *first_presentation = false;
                tracing::info!("browser presented the first native XFCE screen");
            }
            stream::write_frame(attachment.channel, stream::TAG_SCREEN_NEXT, &[]).await?;
        }
        Tab::Action(payload) => {
            let phase = attachment.guard.status()?.phase;
            let allowed = phase == DesktopPhase::ActiveControl
                || (phase == DesktopPhase::ActiveView && stream::is_readonly_action(&payload));
            if allowed && payload.len() <= stream::MAX_IPC_PAYLOAD {
                stream::write_frame(attachment.channel, stream::TAG_ACTION, &payload).await?;
            }
        }
        _ => {}
    }
    Ok(true)
}

async fn report(chunks: &Chunks, wire: &mut Wire, state: State) -> Result<(), ()> {
    tab(chunks, wire, Display::State(state)).await
}

/// Encode one display record as a tab part.
async fn tab(chunks: &Chunks, wire: &mut Wire, display: Display<'_>) -> Result<(), ()> {
    let mut bytes = Vec::new();
    wire.encode(wire.epoch(), display, &mut bytes).map_err(|_| ())?;
    chunks.send_status(part(&STANDARD.encode(&bytes))).await
}

fn part(tab: &str) -> Value {
    json!({ "type": "data-xfce", "transient": true, "data": { "tab": tab } })
}

/// A closed stream answered by an action post.
pub(super) async fn action_turn(
    browser: Option<MountedBrowser>, headers: axum::http::HeaderMap, body: Value,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if let Err(status) = crate::container_ui_door::refuse_identity_for(&headers) {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({ "error": status.message() }))).into_response();
    }
    let Some(browser) = browser else {
        return (StatusCode::FORBIDDEN, "desktop requires the mounted browser connection").into_response();
    };
    let id = body["id"].as_str().unwrap_or_default();
    let tab = body["action"].as_str().unwrap_or_default();
    match action(browser, id, tab).await {
        Ok(()) => crate::container_ui_door::done_stream(),
        Err(status) => (status, axum::Json(json!({ "error": "no desktop attachment" }))).into_response(),
    }
}
