//! The desktop rides the chat turn it was opened from. Its binary tab stream
//! is carried one data part per tab inside the same chunked fetch body, and
//! its actions return on the same URL as an `action` body keyed by the turn's
//! chat id. No upgrade, no second stream.
//!
//! The tabs are the wire's own records: `Patch` frames move out, `Action`
//! frames come back. The agent is attached exactly as the upgrade path did.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex, atomic::{AtomicBool, Ordering}},
};

use anyhow::Context as _;
use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{json, Value};
use tokio::{sync::mpsc, task::JoinHandle, time::Instant};

use _3tched_fs::mounted::DesktopPhase;
use crate::{
    desktop_workspace::{agent, stream},
    desktop_wire::{Display, Limits, State, Tab, Wire},
    tls_door::MountedBrowser,
};

const MAX_ACTION: usize = 4096;
type Chunks = mpsc::Sender<Value>;

struct Attachment {
    actions: mpsc::Sender<Vec<u8>>,
}

static ATTACHMENTS: LazyLock<Mutex<HashMap<String, Attachment>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn locked() -> std::sync::MutexGuard<'static, HashMap<String, Attachment>> {
    ATTACHMENTS.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One action tab from the browser for the turn's live attachment.
pub(super) fn action(turn: &str, tab: &str) -> Result<(), StatusCode> {
    let Ok(bytes) = STANDARD.decode(tab) else { return Err(StatusCode::BAD_REQUEST) };
    if bytes.is_empty() || bytes.len() > MAX_ACTION {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let tap = locked().get(turn).map(|attachment| attachment.actions.clone());
    let Some(actions) = tap else { return Err(StatusCode::GONE) };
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
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(limits) = Limits::from_sealed(browser.limits()) else { return };
        let mut wire = Wire::new(limits);
        let opened = Instant::now();
        let Ok(joined) = tokio::task::spawn_blocking({
            let browser = browser.clone();
            move || browser.bind_desktop()
        }).await else { return };
        let Ok((call, guard)) = joined else {
            let _ = tab(&chunks, &mut wire, Display::State(State::Unavailable)).await;
            return;
        };
        tracing::info!("desktop bind_desktop succeeded");
        let cancel = Arc::new(AtomicBool::new(false));
        let _stop = CancelOnDrop(cancel.clone());
        let flag = cancel.clone();
        let worker = tokio::task::spawn_blocking(move || call.submit_until(&flag));
        let (actions, mut inputs) = mpsc::channel::<Vec<u8>>(16);
        locked().insert(turn.clone(), Attachment { actions });
        let worked = agent::handoff(
            guard,
            opened,
            async move { worker.await.context("desktop open worker lost")? },
            async |attachment| hold(attachment, &mut wire, &chunks, &mut inputs).await,
            admitted,
        ).await;
        let end = match worked {
            Ok(()) | Err(agent::OpenEnd::Disconnected) => State::Disconnected,
            Err(agent::OpenEnd::Unavailable) => State::Unavailable,
            Err(agent::OpenEnd::Refused(reason)) => State::from(reason),
            Err(agent::OpenEnd::Unknown) => State::OutcomeUnknown,
        };
        let _ = tab(&chunks, &mut wire, Display::State(end)).await;
        locked().remove(&turn);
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
) -> anyhow::Result<()> {
    if report(chunks, wire, State::Ready).await.is_err() {
        return Ok(());
    }
    let mut out = Vec::new();
    let mut first_patch = true;
    let input = stream::read_frame(attachment.channel);
    tokio::pin!(input);
    loop {
        tokio::select! {
            biased;
            // The browser left: release the attachment instead of waiting for
            // the next agent tick.
            _ = chunks.closed() => return Ok(()),
            incoming = inputs.recv() => {
                let Some(message) = incoming else { return Ok(()); };
                match wire.decode(&tokio_tungstenite::tungstenite::Message::Binary(message.into())) {
                    Ok(Tab::Disconnect) | Err(_) => return Ok(()),
                    Ok(Tab::Action(payload)) => {
                        let phase = attachment.guard.status()?.phase;
                        let allowed = phase == DesktopPhase::ActiveControl
                            || (phase == DesktopPhase::ActiveView && stream::is_readonly_action(&payload));
                        if allowed && payload.len() <= stream::MAX_IPC_PAYLOAD {
                            stream::write_frame(attachment.channel, stream::TAG_ACTION, &payload).await?;
                        }
                    }
                    Ok(_) => {}
                }
            }
            frame = &mut input => {
                input.set(stream::read_frame(attachment.channel));
                match frame? {
                    Some((stream::TAG_PATCH, payload)) => {
                        out.clear();
                        wire.encode(0, Display::Patch(&payload), &mut out)?;
                        if chunks.send(part(&STANDARD.encode(&out))).await.is_err() { return Ok(()); }
                        if first_patch {
                            first_patch = false;
                            tracing::info!("first desktop patch sent to browser response");
                        }
                    }
                    Some(_) => {}
                    None => return Ok(()),
                }
            }
        }
    }
}

async fn report(chunks: &Chunks, wire: &mut Wire, state: State) -> Result<(), ()> {
    tab(chunks, wire, Display::State(state)).await
}

/// Encode one display record as a tab part.
async fn tab(chunks: &Chunks, wire: &mut Wire, display: Display<'_>) -> Result<(), ()> {
    let mut bytes = Vec::new();
    wire.encode(0, display, &mut bytes).map_err(|_| ())?;
    chunks.send(part(&STANDARD.encode(&bytes))).await.map_err(|_| ())
}

fn part(tab: &str) -> Value {
    json!({ "type": "data-xfce", "transient": true, "data": { "tab": tab } })
}

/// A closed stream answered by an action post.
pub(super) async fn action_turn(headers: axum::http::HeaderMap, body: Value) -> axum::response::Response {
    use axum::response::IntoResponse;
    if let Err(status) = crate::container_ui_door::refuse_identity_for(&headers) {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({ "error": status.message() }))).into_response();
    }
    let id = body["id"].as_str().unwrap_or_default();
    let tab = body["action"].as_str().unwrap_or_default();
    match action(id, tab) {
        Ok(()) => crate::container_ui_door::done_stream(),
        Err(status) => (status, axum::Json(json!({ "error": "no desktop attachment" }))).into_response(),
    }
}
