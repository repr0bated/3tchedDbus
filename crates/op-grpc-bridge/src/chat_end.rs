//! The end of a chat is the point a session's Snowball ledger is vectorized.
//!
//! Owner rule (2026-12-14): a whole chat is one mutation. It is not vectorized
//! per turn and not at logout (the identity may keep working elsewhere in the
//! system). A chat ends when the same session starts another chat, or when it
//! has had no turn for the idle limit, which also covers a user who closed the
//! chat and left. The end calls `identity_sled.finalize_session` for the
//! session through the admitted runtime path, so the ledger's entries (every
//! tracked call of the identity since the last finalization, minus Personal and
//! soul content, which never reach the sled) are embedded once.
//!
//! The idle limit is `OPDBUS_CHAT_IDLE_END_SECS` in the bridge environment,
//! 900 seconds when unset. A finalization that fails leaves the ledger in place;
//! the next chat end of that session retries it with the new entries.
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde_json::json;

use crate::runtime::{Runtime, VerifiedCaller};

const IDLE_ENV: &str = "OPDBUS_CHAT_IDLE_END_SECS";
const DEFAULT_IDLE: Duration = Duration::from_secs(15 * 60);

struct OpenChat {
    chat_id: String,
    generation: u64,
    caller: VerifiedCaller,
}

/// The open chat of each session, keyed by session id.
static OPEN: LazyLock<Mutex<HashMap<String, OpenChat>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static GENERATION: AtomicU64 = AtomicU64::new(0);

fn idle_limit() -> Duration {
    std::env::var(IDLE_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_IDLE)
}

/// Record activity in `chat_id` for the caller's session. A different chat id
/// than the session's open chat ends that chat now; this chat's idle clock
/// restarts.
pub(crate) fn activity(runtime: &Runtime, caller: &VerifiedCaller, chat_id: &str) {
    let session = caller.session_id.clone();
    let generation = GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
    let ended = {
        let mut open = OPEN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        open.insert(
            session.clone(),
            OpenChat {
                chat_id: chat_id.to_owned(),
                generation,
                caller: caller.for_background(),
            },
        )
        .filter(|previous| previous.chat_id != chat_id)
    };
    if let Some(previous) = ended {
        tokio::spawn(finalize(runtime.clone(), previous, "new chat"));
    }
    let runtime = runtime.clone();
    let limit = idle_limit();
    tokio::spawn(async move {
        tokio::time::sleep(limit).await;
        let ended = {
            let mut open = OPEN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            match open.get(&session) {
                Some(chat) if chat.generation == generation => open.remove(&session),
                _ => None,
            }
        };
        if let Some(chat) = ended {
            finalize(runtime, chat, "idle").await;
        }
    });
}

async fn finalize(runtime: Runtime, chat: OpenChat, reason: &'static str) {
    let session_id = chat.caller.session_id.clone();
    match runtime
        .call_nested(
            &chat.caller,
            "identity_sled",
            "finalize_session",
            json!({ "session_id": session_id }),
        )
        .await
    {
        Ok(done) => tracing::info!(
            session_id,
            chat_id = %chat.chat_id,
            reason,
            vectorized = %done.result.get("vectorized").cloned().unwrap_or_default(),
            "chat ended; session ledger vectorized"
        ),
        Err(error) => tracing::warn!(
            %error,
            session_id,
            chat_id = %chat.chat_id,
            reason,
            "chat ended; session ledger not vectorized, kept for the next chat end"
        ),
    }
}
