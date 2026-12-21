//! Session end belongs to the sled, not to a particular chat client. Only
//! durable, schema-filtered tracker appends arm a worker. A chat switch ends
//! the preceding session promptly; tool-only sessions finish on idle too.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use serde_json::json;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::runtime::{Runtime, VerifiedCaller};

const DEFAULT_IDLE: Duration = Duration::from_secs(15 * 60);

#[derive(Default)]
pub(crate) struct Sessions(Mutex<HashMap<String, Pending>>);

#[derive(Default)]
struct Pending {
    chat: Option<String>,
    deadline: Option<Instant>,
    dirty_since: Option<Instant>,
    switch: bool,
    worker: Option<Arc<Notify>>,
}

fn idle_limit() -> Duration {
    std::env::var("OPDBUS_CHAT_IDLE_END_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_IDLE)
}

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Pending>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(crate) fn activity(runtime: &Runtime, caller: &VerifiedCaller, chat_id: &str) {
    let mut sessions = runtime.sessions().lock();
    let state = sessions.entry(caller.session_id.clone()).or_default();
    if state.chat.as_deref().is_some_and(|old| old != chat_id) && state.dirty_since.is_some() {
        state.switch = true;
        if let Some(worker) = &state.worker {
            worker.notify_one();
        }
    }
    state.chat = Some(chat_id.to_owned());
    state.deadline = Some(Instant::now() + idle_limit());
    start_worker(runtime, &caller.session_id, state);
}

/// Reads are recorded too, but background status reads must not keep a
/// completed work session alive indefinitely. One timer per active identity.
pub(crate) fn committed(runtime: &Runtime, session: String, mutation: bool) {
    schedule(runtime, session, idle_limit(), mutation);
}

fn schedule(runtime: &Runtime, session: String, delay: Duration, reset: bool) {
    let mut sessions = runtime.sessions().lock();
    let state = sessions.entry(session.clone()).or_default();
    let now = Instant::now();
    let since = *state.dirty_since.get_or_insert(now);
    if reset || state.deadline.is_none() {
        // Continuously mutating services also need a session boundary.
        // Never split an active conversation to enforce a service window.
        let deadline = now + delay;
        state.deadline = Some(if state.chat.is_none() {
            deadline.min(since + Duration::from_secs(3600).max(delay))
        } else {
            deadline
        });
    }
    start_worker(runtime, &session, state);
}

fn start_worker(runtime: &Runtime, session: &str, state: &mut Pending) {
    if state.worker.is_none() {
        let wake = Arc::new(Notify::new());
        state.worker = Some(wake.clone());
        tokio::spawn(run(runtime.clone(), session.to_owned(), wake));
    }
}

pub(crate) async fn recover(runtime: &Runtime) -> anyhow::Result<()> {
    let store = runtime.identity_store().clone();
    let pending =
        tokio::task::spawn_blocking(move || crate::runtime_sled_ledger::pending_sessions(&store))
            .await??;
    for (session, age) in pending {
        // Give startup time to publish the service mount before dispatch.
        schedule(
            runtime,
            session,
            idle_limit()
                .saturating_sub(age)
                .max(Duration::from_secs(15)),
            false,
        );
    }
    Ok(())
}

async fn run(runtime: Runtime, session: String, wake: Arc<Notify>) {
    loop {
        let wait = {
            let mut sessions = runtime.sessions().lock();
            let state = sessions.get_mut(&session).expect("worker owns its session");
            let Some(deadline) = state.deadline else {
                sessions.remove(&session);
                return;
            };
            if state.switch || deadline <= Instant::now() {
                if state.dirty_since.take().is_none() {
                    sessions.remove(&session);
                    return;
                }
                if !state.switch {
                    state.chat = None;
                }
                state.switch = false;
                state.deadline = None;
                None
            } else {
                Some(deadline)
            }
        };
        if let Some(deadline) = wait {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => (),
                _ = wake.notified() => (),
            }
            continue;
        }
        // Never keep a browser token, expired mount or a previous caller's
        // authority alive to run an automated operation after disconnect.
        if let Err(error) = finalize(&runtime, &session).await {
            tracing::warn!(%error, session_id = %session, "session segments retained for recovery");
            let mut sessions = runtime.sessions().lock();
            let state = sessions.get_mut(&session).expect("worker owns its session");
            state.dirty_since.get_or_insert_with(Instant::now);
            state
                .deadline
                .get_or_insert_with(|| Instant::now() + idle_limit().max(Duration::from_secs(60)));
        }
    }
}

async fn finalize(runtime: &Runtime, session: &str) -> anyhow::Result<()> {
    let caller = crate::runtime_fuse::resolve_chatbot_caller(runtime)
        .await
        .context("control-plane binding unavailable")?;
    let done = runtime
        .call_nested(
            &caller,
            "identity_sled",
            "finalize_session",
            json!({"session_id": session}),
        )
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    tracing::info!(session_id = %session, vectorized = %done.result["vectorized"],
        "session ledger vectorized");
    Ok(())
}
