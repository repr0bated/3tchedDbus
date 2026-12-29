//! The live state of one chat turn (`chat_sdk.Turn`), keyed by its operation
//! id: the typed AI SDK UI message stream parts it has produced so far, and
//! its cancel signal.
//!
//! `gateway_chat` maps each ZeroClaw `/ws/chat` frame to a part as it
//! arrives. A bridge-hosted 3tchedFS mount serves the parts to its own caller
//! through the turn's `call` file while the call runs
//! (`LocalExecutor::progress`), and cancels the turn when that caller asks on
//! the same descriptor (`LocalExecutor::cancel`). Nothing is pushed anywhere
//! and nothing outlives the call: the receipt is the turn's record.
//!
//! A text or reasoning delta is appended to the part before it when that part
//! has the same type, so only the last part grows and the document stays
//! close to the size of the text. The view is always a prefix of the turn:
//! once a part no longer fits, no later part is shown, and the reader takes
//! the rest of the answer from the receipt.
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use op_plugins::state_plugins::{chat_sdk::TrackedCall, cms::{BusinessDefinition, ControlReference}};
use tokio::sync::watch;
use uuid::Uuid;

/// Live turns kept at once; the oldest is dropped past this.
const LIVE_TURNS: usize = 256;
/// A turn left untouched longer than its lifetime is dropped (its call has
/// ended). This is the lifetime of a turn opened with `open`.
const STALE: Duration = Duration::from_secs(15 * 60);
/// Bound on one turn's parts as JSON, well under the 1 MiB a mount reads.
const LIVE_BYTES: usize = 256 * 1024;
/// Keep receipt references only. Tool payloads are not canvas elements.
const TURN_CALLS: usize = 64;
mod recall;
pub(crate) use recall::memory_result;
struct Turn {
    parts: Vec<Value>,
    bytes: usize,
    full: bool,
    publish: bool,
    revision: u64,
    touched: Instant,
    /// The document for `revision`, built on the first read after a change.
    document: Option<(u64, Vec<u8>)>,
    cancel: watch::Sender<bool>,
    calls: Vec<TrackedCall>,
    /// Only linked citations, never the source text or vectors. Not streamed.
    cms_controls: Vec<ControlReference>,
    /// Slots come only from the admitted user message. A claimed slot stays
    /// empty; URLs never enter the progress document or tool arguments.
    shared_links: Vec<Option<String>>,
    /// The gateway session and agent alias this turn talks to, set before
    /// its first frame. A shell command from that session belongs to it.
    gateway: Option<(String, String)>,
    /// How long the turn may stay untouched before it counts as ended: the
    /// turn's own run time, so a long tool call does not drop it.
    lifetime: Duration,
    /// The turn's `semantic_search` option: its tool calls may search
    /// vectors and embed text (`chat_sdk::semantic_search_method`).
    semantic_search: bool,
    /// Set only after an admitted, retained, non-personal response. It is not
    /// part of the stream, and goes away on guard drop, cancellation or use.
    record: Option<Box<crate::runtime_agents::chatbot::Packet>>,
    planned_search: Option<Duration>,
    handoff: Option<i8>,
    recall: Option<recall::Observation>,
}

static TURNS: LazyLock<Mutex<HashMap<Uuid, Turn>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// `OP_CHAT_STREAM=off|0|false|disabled` turns the live view off: the turn
/// publishes no parts while it runs and the receipt carries the answer.
pub(crate) fn enabled() -> bool {
    !std::env::var("OP_CHAT_STREAM").is_ok_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "off" | "0" | "false" | "disabled"
        )
    })
}

/// Open the live state of one turn; it closes when the guard drops. A turn
/// can be cancelled even when the live view is off.
pub(crate) fn open(operation: Uuid) -> TurnGuard {
    open_turn(operation, STALE, false)
}

/// `open` for a chat turn that may run for `lifetime` and whose tool calls
/// may search vectors when `semantic_search` is on.
pub(crate) fn open_turn(operation: Uuid, lifetime: Duration, semantic_search: bool) -> TurnGuard {
    let (cancel, cancelled) = watch::channel(false);
    if let Ok(mut turns) = TURNS.lock() {
        turns.retain(|_, turn| turn.touched.elapsed() < turn.lifetime);
        if turns.len() >= LIVE_TURNS
            && let Some(oldest) = turns
                .iter()
                .min_by_key(|(_, turn)| turn.touched)
                .map(|(id, _)| *id)
        {
            turns.remove(&oldest);
        }
        turns.insert(
            operation,
            Turn {
                parts: Vec::new(),
                bytes: 0,
                full: false,
                publish: enabled(),
                revision: 0,
                touched: Instant::now(),
                document: None,
                cancel,
                calls: Vec::new(),
                cms_controls: Vec::new(),
                shared_links: Vec::new(),
                gateway: None,
                lifetime: lifetime.max(STALE),
                semantic_search,
                record: None,
                planned_search: None,
                handoff: None,
                recall: None,
            },
        );
    }
    TurnGuard {
        operation,
        cancelled,
    }
}

pub(crate) struct TurnGuard {
    operation: Uuid,
    cancelled: watch::Receiver<bool>,
}

impl TurnGuard {
    /// Append one UI message stream part to the live view.
    pub(crate) fn push(&self, part: Value) {
        Self::push_to(self.operation, part);
    }

    fn push_to(operation: Uuid, part: Value) {
        let Ok(mut turns) = TURNS.lock() else { return };
        let Some(turn) = turns.get_mut(&operation) else {
            return;
        };
        if !turn.publish || turn.full {
            return;
        }
        let delta = match part["type"].as_str() {
            Some("text-delta" | "reasoning-delta") => part["delta"].as_str().map(str::to_owned),
            _ => None,
        };
        let size = match &delta {
            Some(delta) => escaped_len(delta),
            None => serde_json::to_string(&part).map_or(usize::MAX, |text| text.len()),
        };
        if turn.bytes.saturating_add(size) > LIVE_BYTES {
            turn.full = true;
            return;
        }
        turn.bytes += size;
        if let Some(delta) = &delta
            && let Some(last) = turn.parts.last_mut()
            && last["type"] == part["type"]
            && let Some(Value::String(text)) = last.get_mut("delta")
        {
            text.push_str(delta);
        } else {
            turn.parts.push(part);
        }
        turn.revision += 1;
        turn.touched = Instant::now();
    }

    /// Bind the gateway session and agent alias this turn talks to, so a
    /// shell command the agent runs in that session is run for this turn.
    pub(crate) fn bind_gateway(&self, session: &str, agent: &str) {
        let Ok(mut turns) = TURNS.lock() else { return };
        if let Some(turn) = turns.get_mut(&self.operation) {
            turn.gateway = Some((session.to_owned(), agent.to_owned()));
            turn.touched = Instant::now();
        }
    }

    pub(crate) fn observe_handoffs(&self) {
        if let Ok(mut turns) = TURNS.lock() && let Some(turn) = turns.get_mut(&self.operation) {
            turn.handoff = Some(0);
        }
    }

    pub(crate) fn handoff(&self) -> i8 {
        TURNS.lock().ok().and_then(|turns| turns.get(&self.operation)?.handoff).unwrap_or_default()
    }

    pub(crate) fn search_wait(&self, wait: Option<Duration>) {
        if let Ok(mut turns) = TURNS.lock() && let Some(turn) = turns.get_mut(&self.operation) {
            turn.planned_search = wait;
        }
    }

    pub(crate) fn stage_record(
        &self,
        mode: op_plugins::state_plugins::project::ChatMode,
        retained: bool,
        packet: crate::runtime_agents::chatbot::Packet,
    ) -> bool {
        if !retained || mode == op_plugins::state_plugins::project::ChatMode::Personal {
            return false;
        }
        let Ok(mut turns) = TURNS.lock() else { return false };
        let Some(turn) = turns.get_mut(&self.operation) else { return false };
        if turn.gateway.is_none() || turn.record.is_some() || *turn.cancel.borrow()
            || turn.touched.elapsed() >= turn.lifetime
        {
            return false;
        }
        turn.record = Some(Box::new(packet));
        true
    }

    pub(crate) fn bind_shared_links(&self, links: Vec<Option<String>>) {
        if let Ok(mut turns) = TURNS.lock()
            && let Some(turn) = turns.get_mut(&self.operation)
            && turn.shared_links.is_empty()
        {
            turn.shared_links = links;
        }
    }

    /// The calls the tracker ran for this turn so far, in completion order.
    pub(crate) fn calls(&self) -> Vec<TrackedCall> {
        TURNS
            .lock()
            .ok()
            .and_then(|turns| turns.get(&self.operation).map(|turn| turn.calls.clone()))
            .unwrap_or_default()
    }

    /// Resolves once the turn's caller cancels it.
    pub(crate) async fn cancelled(&self) {
        let mut cancelled = self.cancelled.clone();
        let evicted = cancelled
            .wait_for(|cancelled| *cancelled)
            .await
            .map(|_| ())
            .is_err();
        if evicted {
            // Evicted from the live table: nothing can cancel it any more.
            std::future::pending::<()>().await;
        }
    }
}

impl Drop for TurnGuard {
    fn drop(&mut self) {
        if let Ok(mut turns) = TURNS.lock() {
            turns.remove(&self.operation);
        }
    }
}

/// A delta's length as JSON string content: quotes, backslashes and control
/// characters are escaped (at most six bytes each).
fn escaped_len(text: &str) -> usize {
    text.len()
        + text
            .bytes()
            .filter(|byte| *byte < 0x20 || matches!(byte, b'"' | b'\\'))
            .count()
            * 5
}

/// Keep one completed tracked call on its running turn. `false` when no turn
/// with this operation id runs here or it already keeps `TURN_CALLS`.
pub(crate) fn record_call(turn: Uuid, record: TrackedCall) -> bool {
    let Ok(mut turns) = TURNS.lock() else {
        return false;
    };
    let Some(open) = turns.get_mut(&turn) else {
        return false;
    };
    if open.calls.len() >= TURN_CALLS {
        return false;
    }
    open.calls.push(record);
    open.touched = Instant::now();
    true
}

/// Search owns the Cozo walk. Only the tracked, named compliance result can
/// supply a control; unlinked hits remain useful search results, not citations.
pub(crate) fn remember_cms_controls(operation: Uuid, result: &Value) {
    let Some(hits) = result["hits"].as_array() else { return };
    let answered = result["looked_in"].as_array().is_some_and(|sources| {
        sources.iter().any(|source| source["source"] == "compliance" && source["state"] == "answered")
    });
    if !answered { return; }
    let candidates = hits.iter().filter_map(|hit| {
        if hit["source"] != "compliance" || !hit["links"].as_array()?.iter().any(|link| {
            ["relation", "target"].iter().all(|key| {
                link[*key].as_str().is_some_and(|s| !s.trim().is_empty())
            })
        }) { return None; }
        let evidence = &hit["evidence"];
        let control = ControlReference {
            framework: evidence["framework"].as_str()?.into(),
            control_id: evidence["control_id"].as_str()?.into(),
            source_uri: evidence["source_uri"].as_str()?.into(),
            source_sha256: evidence["source_sha256"].as_str()?.into(),
        };
        control.validate().ok()?;
        Some(control)
    }).take(128).collect::<Vec<_>>();
    let Ok(mut turns) = TURNS.lock() else { return };
    let Some(turn) = turns.get_mut(&operation) else { return };
    if !turn.semantic_search || *turn.cancel.borrow() { return; }
    for control in candidates {
        if turn.cms_controls.len() >= 128 { break; }
        if !turn.cms_controls.contains(&control) {
            turn.cms_controls.push(control);
        }
    }
}

/// Check the actual typed definition, including nested field mappings. A
/// blueprint without mappings is still usable when search is off or empty.
pub(crate) fn grounded_cms_controls(operation: Uuid, definition: &BusinessDefinition) -> bool {
    let Ok(turns) = TURNS.lock() else { return false };
    let Some(turn) = turns.get(&operation) else { return false };
    let fields = definition.content_types.iter().flat_map(|ty| &ty.fields);
    definition.control_references.iter()
        .chain(fields.flat_map(|field| &field.control_references))
        .all(|control| turn.cms_controls.contains(control))
}

/// Consume before any network effect, including on failure or cancellation.
pub(crate) fn take_shared_link(operation: Uuid, index: u8) -> Option<String> {
    let mut turns = TURNS.lock().ok()?;
    let turn = turns.get_mut(&operation)?;
    if *turn.cancel.borrow() || turn.touched.elapsed() >= turn.lifetime {
        return None;
    }
    turn.shared_links.get_mut(usize::from(index.checked_sub(1)?))?.take()
}

pub(crate) fn turn_agent(operation: Uuid) -> Option<String> {
    let turns = TURNS.lock().ok()?;
    let (_, alias) = turns.get(&operation)?.gateway.as_ref()?;
    Some(alias.clone())
}

/// The running turn bound to a gateway session, and its agent alias. `None`
/// when no turn or more than one turn is bound to it.
pub(crate) fn turn_for_session(session: &str) -> Option<(Uuid, String)> {
    let turns = TURNS.lock().ok()?;
    let mut bound = turns.iter().filter_map(|(id, turn)| {
        turn.gateway
            .as_ref()
            .filter(|(bound, _)| bound == session)
            .map(|(_, agent)| (*id, agent.clone()))
    });
    let first = bound.next()?;
    bound.next().is_none().then_some(first)
}

/// Whether a running turn's tool calls may search vectors and embed text.
/// Absent when the turn ended, expired, or received a cancellation.
pub(crate) fn turn_consent(operation: Uuid) -> Option<bool> {
    TURNS
        .lock()
        .ok()
        .and_then(|turns| {
            let turn = turns.get(&operation)?;
            (!*turn.cancel.borrow() && turn.touched.elapsed() < turn.lifetime)
                .then_some(turn.semantic_search)
        })
}

pub(crate) fn accepts_handoff(operation: Uuid) -> bool {
    TURNS.lock().ok().is_some_and(|turns| turns.get(&operation).is_some_and(|turn| {
        turn.handoff.is_some() && !*turn.cancel.borrow() && turn.touched.elapsed() < turn.lifetime
    }))
}

pub(crate) fn native_status(operation: Uuid, status: &'static str) {
    TurnGuard::push_to(operation, serde_json::json!({
        "type":"data-native-design",
        "data":{"status":status,"implemented":false,"message":"Canvas approximation only. Native implementation requires an authorized repository change."}
    }));
}

pub(crate) fn observe_agent(operation: Uuid, method: &str, value: &Value) {
    if !matches!(method, "submit_request" | "get_workstack" | "get_workstack_result") { return; }
    let Ok(mut turns) = TURNS.lock() else { return };
    let Some(turn) = turns.get_mut(&operation) else { return };
    if let Some(score) = turn.handoff.as_mut() {
        let event = crate::runtime_agents::chatbot::handoff_evidence(value);
        if event != 0 { *score = event; }
    }
}

pub(crate) fn planned_search_wait(parent: Option<&str>) -> Option<Duration> {
    let operation = parent?.parse::<Uuid>().ok()?;
    let turns = TURNS.lock().ok()?;
    let turn = turns.get(&operation)?;
    if !turn.semantic_search || *turn.cancel.borrow() || turn.touched.elapsed() >= turn.lifetime {
        return None;
    }
    turn.planned_search
}

pub(crate) fn turn_recordable(operation: Uuid) -> bool {
    TURNS.lock().ok().is_some_and(|turns| turns.get(&operation).is_some_and(|turn| {
        turn.record.is_some() && !*turn.cancel.borrow() && turn.touched.elapsed() < turn.lifetime
    }))
}

pub(crate) fn take_record(
    operation: Uuid,
    caller: &crate::runtime::VerifiedCaller,
) -> Option<crate::runtime_agents::chatbot::Packet> {
    let parent = caller.parent_operation_id()?.parse::<Uuid>().ok()?;
    if parent != operation { return None; }
    let mut turns = TURNS.lock().ok()?;
    let turn = turns.get_mut(&operation)?;
    let packet = turn.record.as_ref()?;
    if *turn.cancel.borrow() || turn.touched.elapsed() >= turn.lifetime
        || packet.principal != caller.principal_id || packet.session != caller.session_id
        || packet.genesis != caller.session_genesis
    {
        return None;
    }
    turn.record.take().map(|packet| *packet)
}

/// A child must stop even if the parent disappeared before it subscribed.
pub(crate) async fn cancelled_or_closed(operation: Uuid) {
    let receiver = TURNS.lock().ok().and_then(|turns| {
        turns.get(&operation).map(|turn| turn.cancel.subscribe())
    });
    if let Some(mut receiver) = receiver {
        // Removing the turn also drops its sole sender, waking this waiter.
        let _ = receiver.wait_for(|cancelled| *cancelled).await;
    }
}

/// Cancel a running turn. `false` when no turn with this operation id runs.
pub(crate) fn cancel(operation: Uuid) -> bool {
    let Ok(turns) = TURNS.lock() else {
        return false;
    };
    let Some(turn) = turns.get(&operation) else {
        return false;
    };
    turn.cancel.send_replace(true);
    true
}

/// The progress document a reader of the turn's `call` file sees while it
/// runs: `{"stream": {"revision", "parts"}}`.
pub(crate) fn snapshot(operation: Uuid) -> Option<Vec<u8>> {
    let mut turns = TURNS.lock().ok()?;
    let turn = turns.get_mut(&operation)?;
    if !turn.publish {
        return None;
    }
    if turn
        .document
        .as_ref()
        .is_none_or(|(revision, _)| *revision != turn.revision)
    {
        let document = serde_json::to_vec(&json!({
            "stream": { "revision": turn.revision, "parts": turn.parts }
        }))
        .ok()?;
        turn.document = Some((turn.revision, document));
    }
    turn.document.as_ref().map(|(_, document)| document.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(operation: Uuid) -> Value {
        let live: Value = serde_json::from_slice(&snapshot(operation).unwrap()).unwrap();
        live["stream"]["parts"].clone()
    }

    #[test]
    fn deltas_coalesce_and_the_turn_closes() {
        let operation = Uuid::new_v4();
        assert!(snapshot(operation).is_none());
        let turn = open(operation);
        turn.push(json!({"type": "text-delta", "delta": "Hel"}));
        turn.push(json!({"type": "text-delta", "delta": "lo"}));
        turn.push(json!({"type": "tool-input-available", "toolCallId": "t1", "toolName": "x", "input": {}}));
        turn.push(json!({"type": "text-delta", "delta": "!"}));
        let live = parts(operation);
        assert_eq!(live.as_array().unwrap().len(), 3);
        assert_eq!(live[0]["delta"], "Hello");
        assert_eq!(live[2]["delta"], "!");
        drop(turn);
        assert!(snapshot(operation).is_none());
        assert!(!cancel(operation));
    }

    #[test]
    fn the_view_stays_a_prefix_past_its_bound() {
        let operation = Uuid::new_v4();
        let turn = open(operation);
        turn.push(json!({"type": "text-delta", "delta": "a".repeat(LIVE_BYTES)}));
        turn.push(json!({"type": "text-delta", "delta": "b"}));
        turn.push(json!({"type": "finish"}));
        let live = parts(operation);
        assert_eq!(live.as_array().unwrap().len(), 1);
        assert!(!live[0]["delta"].as_str().unwrap().ends_with('b'));
    }

    #[test]
    fn calls_are_kept_on_their_turn_only() {
        let operation = Uuid::new_v4();
        let record = |id: &str| TrackedCall {
            operation_id: id.into(),
            tool: "incus.list".into(),
            outcome: "completed".into(),
            event_hash: "ab".repeat(32),
        };
        assert!(!record_call(operation, record("a")));
        let turn = open(operation);
        assert!(record_call(operation, record("a")));
        assert!(record_call(operation, record("b")));
        let calls = turn.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].operation_id, "a");
        assert_eq!(calls[1].operation_id, "b");
        drop(turn);
        assert!(!record_call(operation, record("c")));
    }

    #[test]
    fn a_gateway_session_names_one_running_turn() {
        let session = format!("op-{}", Uuid::new_v4());
        assert_eq!(turn_for_session(&session), None);
        let operation = Uuid::new_v4();
        let turn = open(operation);
        turn.bind_gateway(&session, "identity_ab");
        assert_eq!(turn_for_session(&session), Some((operation, "identity_ab".into())));
        let second = open(Uuid::new_v4());
        second.bind_gateway(&session, "identity_ab");
        assert_eq!(turn_for_session(&session), None);
        drop(second);
        drop(turn);
        assert_eq!(turn_for_session(&session), None);
    }

    #[test]
    fn semantic_search_is_the_running_turns_own_option() {
        let on = Uuid::new_v4();
        let off = Uuid::new_v4();
        let on_turn = open_turn(on, Duration::from_secs(6 * 60 * 60), true);
        let off_turn = open(off);
        assert_eq!(turn_consent(on), Some(true));
        assert_eq!(turn_consent(off), Some(false));
        drop(on_turn);
        drop(off_turn);
        assert_eq!(turn_consent(on), None);
    }

    #[tokio::test]
    async fn cancel_reaches_the_running_turn() {
        let operation = Uuid::new_v4();
        let turn = open(operation);
        assert!(cancel(operation));
        tokio::time::timeout(Duration::from_secs(1), turn.cancelled())
            .await
            .unwrap();
    }
}
