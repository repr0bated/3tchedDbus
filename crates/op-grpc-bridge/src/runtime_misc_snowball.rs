//! Snowball's current owner model is the append-only session ledger.
//! Query and verification read BridgeCore's durable chain. Semantic scores come
//! only from the existing Voyage/Qdrant owner and are checked against that chain.
//! The still-sealed snapshot/DR/retention contracts are explicitly incompatible;
//! they are not approximated with journal pages or new Btrfs operations.
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use op_plugins::state_plugins::{
    project::{ChatMode, ResolvedChatContext},
    snowball_plugin::{
        AuditEventRecord, CommentSealInput, EvidenceMatch, ListSealsInput, ListSealsOutput, QueryEventsInput,
        QueryEventsOutput, SEAL_FIELD_LIMIT, SEAL_TEXT_LIMIT, SearchOwnEventsInput,
        SearchOwnEventsOutput, Seal, SEAL_COMMENT_LIMIT, SealComment, SealReceipt, SealReport, SealSignature, SealToolCall,
        SealedEntry, SealedRun, SignatureStatus, SnowballPlugin, VerifyChainInput,
        VerifyChainOutput,
    },
};
use serde_json::{Value, json};

use crate::{
    core::{BackendStateUpdate, JournalEvent},
    proto::Decision,
    runtime::{BackendContext, BackendOutcome, RuntimeError},
};

pub(super) fn supports(method: &str) -> bool {
    matches!(
        method,
        "query_events"
            | "verify_chain"
            | "search_own_events"
            | "seal_report"
            | "seal_tool_call"
            | "list_seals"
            | "comment_seal"
    )
}

const SEAL_METHODS: [&str; 2] = ["seal_report", "seal_tool_call"];

pub(super) async fn dispatch(
    ctx: &BackendContext<'_>,
    method: &str,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let (result, state) = match method {
        "query_events" => (query(ctx, decode(args)?).await?, BackendStateUpdate::Unchanged),
        "verify_chain" => (verify(ctx, decode(args)?).await?, BackendStateUpdate::Unchanged),
        "search_own_events" => (search(ctx, decode(args)?).await?, BackendStateUpdate::Unchanged),
        "seal_report" => seal(ctx, Seal::Report(checked_report(decode(args)?)?)).await?,
        "seal_tool_call" => seal(ctx, Seal::ToolCall(checked_tool_call(decode(args)?)?)).await?,
        "list_seals" => (list_seals(ctx, decode(args)?).await?, BackendStateUpdate::Unchanged),
        // A comment is not part of any seal: it changes no published state.
        "comment_seal" => (comment_seal(ctx, decode(args)?).await?, BackendStateUpdate::Unchanged),
        _ => return Err(RuntimeError::unsupported("undeclared Snowball method")),
    };
    super::revalidate(ctx).await?;
    // Reads are durable ledger observations. A seal is this call's state
    // publication: the commit path chains it into the ledger, bound to the
    // caller, exactly like any other method's state.
    Ok(super::private_result(ctx, result, state))
}

fn text(field: &str, value: &str, limit: usize) -> Result<(), RuntimeError> {
    if value.trim().is_empty() || value.len() > limit {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "{field} must be 1..={limit} bytes"
        )));
    }
    Ok(())
}

fn run_id(value: &str) -> Result<(), RuntimeError> {
    text("run_id", value, 128)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "run_id may hold only ASCII letters, digits and - _ . :"
        )));
    }
    Ok(())
}

fn checked_report(report: SealReport) -> Result<SealReport, RuntimeError> {
    run_id(&report.run_id)?;
    text("agent", &report.agent, SEAL_FIELD_LIMIT)?;
    text("task", &report.task, SEAL_TEXT_LIMIT)?;
    text("summary", &report.summary, SEAL_TEXT_LIMIT)?;
    if !matches!(report.status.as_str(), "done" | "blocked" | "partial") {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "status must be done, blocked or partial"
        )));
    }
    if report.commits.len() > 64 {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "at most 64 commits per report"
        )));
    }
    for commit in &report.commits {
        text("commit", commit, SEAL_FIELD_LIMIT)?;
    }
    if let Some(next) = &report.next {
        text("next", next, SEAL_TEXT_LIMIT)?;
    }
    Ok(report)
}

fn checked_tool_call(call: SealToolCall) -> Result<SealToolCall, RuntimeError> {
    run_id(&call.run_id)?;
    text("agent", &call.agent, SEAL_FIELD_LIMIT)?;
    text("tool", &call.tool, SEAL_FIELD_LIMIT)?;
    text("input", &call.input, SEAL_TEXT_LIMIT)?;
    text("outcome", &call.outcome, SEAL_TEXT_LIMIT)?;
    Ok(call)
}

type DecoyTrust = HashMap<String, ed25519_dalek::VerifyingKey>;

fn decoy_trust() -> Result<DecoyTrust> {
    let path = std::env::var("OP_DECOY_TRUST_STORE")
        .unwrap_or_else(|_| crate::oracle_assertion::DEFAULT_DECOY_TRUST_STORE.into());
    op_identity::issued_identity::parse_trust_store(
        &std::fs::read(&path).with_context(|| format!("reading {path}"))?,
    )
}

/// The control plane's (Malkovich's) WireGuard public key, or `None` when this
/// host has no control plane configured.
fn control_plane_wireguard() -> Result<Option<String>> {
    let path = std::env::var("OP_CHATBOT_WIREGUARD_PUBKEY_FILE")
        .unwrap_or_else(|_| "/etc/op-dbus/env/op-chatbot-wireguard-pubkey".into());
    let key = match std::fs::read_to_string(&path) {
        Ok(key) => key.trim().to_owned(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(anyhow::Error::new(error).context(format!("reading {path}"))),
    };
    ensure!(!key.is_empty(), "control-plane WireGuard key is empty");
    Ok(Some(key))
}

/// The caller's own WireGuard identity: its identity volume and WireGuard
/// public key. `None` when the caller has no Decoy-issued identity of its own.
fn wireguard_identity(session: &str) -> Result<Option<(std::path::PathBuf, String)>> {
    if uuid::Uuid::parse_str(session).map_or(true, |id| id.to_string() != session) {
        return Ok(None);
    }
    let volume = match crate::runtime_cognitive::identity_volume(session) {
        Ok(volume) => volume,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let wireguard = match std::fs::read_to_string(volume.join("wireguard_pubkey")) {
        Ok(key) => key.trim().to_owned(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(anyhow::Error::new(error).context("reading wireguard_pubkey")),
    };
    ensure!(
        op_identity::session::derive_session_id(&wireguard) == session,
        "identity volume WireGuard key does not derive its session"
    );
    Ok(Some((volume, wireguard)))
}

/// The identity's perspective key, `None` until it has been handed over. A key
/// that is present but does not verify is an error, never an unsigned seal.
fn load_perspective(
    volume: &std::path::Path,
    wireguard: &str,
) -> Result<Option<op_identity::perspective::Perspective>> {
    use op_identity::perspective::{BINDING_FILE, KEY_FILE, load};
    if !volume.join(KEY_FILE).try_exists()? && !volume.join(BINDING_FILE).try_exists()? {
        return Ok(None);
    }
    load(volume, &decoy_trust()?, wireguard)?
        .context("perspective key disappeared while signing")
        .map(Some)
}

/// The control plane's (Malkovich's) perspective key, which the host bridge
/// signs with for itself. `None` until it has been handed over.
pub(crate) fn control_plane_perspective() -> Result<Option<op_identity::perspective::Perspective>> {
    let Some(control) = control_plane_wireguard()? else {
        return Ok(None);
    };
    let Some((volume, wireguard)) = wireguard_identity(&op_identity::session::derive_session_id(&control))? else {
        return Ok(None);
    };
    ensure!(wireguard == control, "control-plane identity volume holds another key");
    load_perspective(&volume, &wireguard)
}

/// An identity's Decoy-signed perspective binding, to check what it signed.
/// `None` for a caller with no WireGuard identity or no key handed over.
pub(crate) fn identity_perspective_binding(
    session: &str,
) -> Result<Option<op_identity::perspective::PerspectiveBinding>> {
    let Some((volume, wireguard)) = wireguard_identity(session)? else {
        return Ok(None);
    };
    op_identity::perspective::load_binding(&volume, &decoy_trust()?, &wireguard)
}

/// What the control plane signs for a caller with no WireGuard identity: that
/// caller and the seal together, so the signature names whom it was made for.
fn on_behalf_payload(actor_id: &str, seal: &Seal) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&json!({ "on_behalf_of": actor_id, "seal": seal }))?)
}

/// Sign with the caller's own perspective key. A caller with no WireGuard
/// identity (a host session, an outside agent) is signed with the control
/// plane's (Malkovich's) perspective key, for that caller; the seal's `agent`
/// still names who made it. `None` while the signing key is not yet handed over.
fn sign_seal(
    session: &str,
    actor_id: &str,
    operation_id: &str,
    seal: &Seal,
) -> Result<Option<SealSignature>> {
    let (perspective, on_behalf_of) = match wireguard_identity(session)? {
        Some((volume, wireguard)) => (load_perspective(&volume, &wireguard)?, None),
        None => (control_plane_perspective()?, Some(actor_id.to_owned())),
    };
    let Some(perspective) = perspective else {
        return Ok(None);
    };
    let payload = match &on_behalf_of {
        Some(actor) => on_behalf_payload(actor, seal)?,
        None => serde_json::to_vec(seal)?,
    };
    let signature = perspective.sign(operation_id, &payload)?;
    Ok(Some(SealSignature {
        binding: perspective.binding.to_base64()?,
        operation_id: operation_id.to_owned(),
        signature: base64::engine::general_purpose::STANDARD.encode(signature),
        on_behalf_of,
    }))
}

/// Check a listed seal's signature against the Decoy trust store, the ledger
/// operation it was published under and the identity that sealed it.
fn signature_status(
    state: &Value,
    seal: &Seal,
    operation_id: &str,
    actor_id: &str,
    trust: &Result<DecoyTrust, String>,
    control_plane: &Result<Option<String>, String>,
) -> SignatureStatus {
    let Some(value) = state.get("seal_signature").filter(|value| !value.is_null()) else {
        return SignatureStatus::Unsigned;
    };
    let check = || -> Result<SignatureStatus> {
        let signed: SealSignature =
            serde_json::from_value(value.clone()).context("seal signature is malformed")?;
        let trust = trust.as_ref().map_err(|error| anyhow::anyhow!("{error}"))?;
        let binding =
            op_identity::perspective::PerspectiveBinding::verify_signed_base64(&signed.binding, trust)?;
        ensure!(
            signed.operation_id == operation_id,
            "signed for another ledger operation"
        );
        let signature = base64::engine::general_purpose::STANDARD
            .decode(signed.signature.as_bytes())
            .context("seal signature is not standard base64")?;
        let perspective_pubkey = binding.perspective_pubkey_base64();
        match &signed.on_behalf_of {
            None => {
                ensure!(
                    op_identity::session::derive_principal_id(&binding.wireguard_pubkey) == actor_id,
                    "the perspective key belongs to another identity than the one that sealed it"
                );
                op_identity::perspective::verify_seal(
                    &binding,
                    &signed.operation_id,
                    &serde_json::to_vec(seal)?,
                    &signature,
                )?;
                Ok(SignatureStatus::Verified { perspective_pubkey })
            }
            Some(on_behalf_of) => {
                ensure!(
                    on_behalf_of == actor_id,
                    "signed for another caller than the one that sealed it"
                );
                let control = control_plane
                    .as_ref()
                    .map_err(|error| anyhow::anyhow!("{error}"))?
                    .as_ref()
                    .context("no control plane is configured to check this signature")?;
                ensure!(
                    binding.wireguard_pubkey == *control,
                    "signed on behalf by a key that is not the control plane's"
                );
                op_identity::perspective::verify_seal(
                    &binding,
                    &signed.operation_id,
                    &on_behalf_payload(actor_id, seal)?,
                    &signature,
                )?;
                Ok(SignatureStatus::ControlPlane {
                    perspective_pubkey,
                    on_behalf_of: on_behalf_of.clone(),
                })
            }
        }
    };
    check().unwrap_or_else(|error| SignatureStatus::Invalid {
        reason: format!("{error:#}"),
    })
}

async fn seal(ctx: &BackendContext<'_>, seal: Seal) -> Result<(Value, BackendStateUpdate), RuntimeError> {
    let mut state = SnowballPlugin::new()
        .read_live()
        .await
        .map_err(RuntimeError::before_effect)?;
    let session = ctx.caller.session_id.clone();
    let actor_id = ctx.caller.principal_id.clone();
    let operation_id = ctx.operation_id.to_string();
    let signed = seal.clone();
    let signature =
        tokio::task::spawn_blocking(move || sign_seal(&session, &actor_id, &operation_id, &signed))
            .await
            .map_err(|error| RuntimeError::before_effect(error.into()))?
            .map_err(RuntimeError::before_effect)?;
    let receipt = SealReceipt {
        run_id: seal.run_id().to_owned(),
        kind: match &seal {
            Seal::Report(_) => "report",
            Seal::ToolCall(_) => "tool_call",
        }
        .into(),
    };
    state.seal = Some(seal);
    state.seal_signature = signature;
    Ok((
        serde_json::to_value(receipt)?,
        BackendStateUpdate::Replace(serde_json::to_value(state)?),
    ))
}

fn rfc3339(seconds: i64, nanos: i32) -> Result<String> {
    Ok(chrono::DateTime::<chrono::Utc>::from_timestamp(
        seconds,
        u32::try_from(nanos).context("invalid event timestamp")?,
    )
    .context("invalid event timestamp")?
    .to_rfc3339())
}

/// The seal comment domain: its own durable Cozo database, never the ledger.
fn comment_store() -> Result<std::sync::Arc<op_cozo_store::CozoGraphShuttle>> {
    static STORE: std::sync::Mutex<Option<std::sync::Arc<op_cozo_store::CozoGraphShuttle>>> =
        std::sync::Mutex::new(None);
    let mut slot = STORE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(store) = slot.as_ref() {
        return Ok(store.clone());
    }
    let path = std::env::var("SEAL_COMMENTS_DB_PATH")
        .unwrap_or_else(|_| "/var/lib/op-dbus/seal-comments.db".to_string());
    ensure!(
        !path.is_empty() && path != ":memory:" && path != "memory",
        "seal comment store requires a durable path"
    );
    let store = op_cozo_store::CozoGraphShuttle::new_persistent_private(path.into())?;
    store.initialize_seal_comment_store()?;
    let store = std::sync::Arc::new(store);
    *slot = Some(store.clone());
    Ok(store)
}

fn seal_comment(record: op_cozo_store::SealCommentRecord) -> SealComment {
    SealComment {
        comment_id: record.comment_id,
        author: record.author,
        created_at: record.created_at,
        text: record.text,
        authoritative: false,
    }
}

async fn comment_seal(ctx: &BackendContext<'_>, input: CommentSealInput) -> Result<Value, RuntimeError> {
    text("event_hash", &input.event_hash, 128)?;
    text("text", &input.text, SEAL_COMMENT_LIMIT)?;
    let runtime = ctx.runtime.clone();
    let record = op_cozo_store::SealCommentRecord {
        event_hash: input.event_hash,
        comment_id: ctx.operation_id.to_string(),
        author: ctx.caller.principal_id.clone(),
        created_at: chrono::Utc::now().to_rfc3339(),
        text: input.text,
    };
    let stored = record.clone();
    let scope = ctx.caller.private_scope();
    tokio::task::spawn_blocking(move || -> Result<()> {
        // Only a seal on the ledger can carry a comment.
        let sealed = runtime
            .core()
            .completed_publications("snowball", &SEAL_METHODS, Some(&scope))?
            .iter()
            .any(|publication| publication.event.event_hash == record.event_hash);
        ensure!(sealed, "no sealed entry has that event hash");
        comment_store()?.add_seal_comment(&record)?;
        Ok(())
    })
    .await
    .map_err(|error| RuntimeError::before_effect(error.into()))?
    .map_err(RuntimeError::before_effect)?;
    Ok(serde_json::to_value(seal_comment(stored))?)
}

async fn list_seals(ctx: &BackendContext<'_>, input: ListSealsInput) -> Result<Value, RuntimeError> {
    if let Some(id) = &input.run_id {
        run_id(id)?;
    }
    let limit = input.limit.unwrap_or(50).clamp(1, 200) as usize;
    let runtime = ctx.runtime.clone();
    let scope = ctx.caller.private_scope();
    let publications = tokio::task::spawn_blocking(move || {
        runtime
            .core()
            .completed_publications("snowball", &SEAL_METHODS, Some(&scope))
    })
    .await
    .map_err(|error| RuntimeError::backend(error.into()))?
    .map_err(RuntimeError::backend)?;
    let trust = decoy_trust().map_err(|error| format!("decoy trust store unreadable: {error:#}"));
    let control_plane = control_plane_wireguard()
        .map_err(|error| format!("control-plane key unreadable: {error:#}"));
    // Runs in order of their latest sealed event; entries oldest first.
    let mut runs: Vec<(u64, SealedRun)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut signature_states: HashMap<u64, Value> = HashMap::new();
    for publication in publications {
        let seal: Seal = serde_json::from_value(
            publication
                .state
                .get("seal")
                .cloned()
                .context("sealed publication carries no seal")
                .map_err(RuntimeError::backend)?,
        )?;
        if input.run_id.as_deref().is_some_and(|id| id != seal.run_id()) {
            continue;
        }
        let event = publication.event;
        // Verified below, only for the entries actually returned.
        let signature = SignatureStatus::Unsigned;
        signature_states.insert(event.event_id, publication.state);
        let entry = SealedEntry {
            event_id: event.event_id,
            timestamp: rfc3339(event.timestamp.seconds, event.timestamp.nanos)
                .map_err(RuntimeError::backend)?,
            event_hash: event.event_hash,
            prev_hash: event.prev_hash,
            actor_id: event.actor_id,
            comments: Vec::new(),
            operation_id: publication.operation_id,
            seal,
            signature,
        };
        let slot = *index.entry(entry.seal.run_id().to_owned()).or_insert_with(|| {
            runs.push((
                0,
                SealedRun {
                    run_id: entry.seal.run_id().to_owned(),
                    report: None,
                    tool_calls: Vec::new(),
                },
            ));
            runs.len() - 1
        });
        let (latest, run) = &mut runs[slot];
        *latest = entry.event_id;
        // A run's newest report is its final word.
        if matches!(entry.seal, Seal::Report(_)) {
            run.report = Some(entry);
        } else {
            run.tool_calls.push(entry);
        }
    }
    runs.sort_by(|left, right| right.0.cmp(&left.0));
    let has_more = runs.len() > limit;
    let mut runs: Vec<SealedRun> = runs.into_iter().take(limit).map(|(_, run)| run).collect();
    // Signature checks are per returned entry; entries beyond `limit` are
    // not verified because they are not shown.
    for run in &mut runs {
        for entry in run.report.iter_mut().chain(run.tool_calls.iter_mut()) {
            if let Some(state) = signature_states.get(&entry.event_id) {
                entry.signature = signature_status(
                    state,
                    &entry.seal,
                    &entry.operation_id,
                    &entry.actor_id,
                    &trust,
                    &control_plane,
                );
            }
        }
    }
    // Comments are linked by event hash and read from their own store, only
    // for the runs returned.
    let runs = tokio::task::spawn_blocking(move || -> Result<Vec<SealedRun>> {
        let store = comment_store()?;
        let mut runs = runs;
        for run in &mut runs {
            for entry in run.report.iter_mut().chain(run.tool_calls.iter_mut()) {
                entry.comments = store
                    .list_seal_comments(&entry.event_hash)?
                    .into_iter()
                    .map(seal_comment)
                    .collect();
            }
        }
        Ok(runs)
    })
    .await
    .map_err(|error| RuntimeError::backend(error.into()))?
    .map_err(RuntimeError::backend)?;
    Ok(serde_json::to_value(ListSealsOutput { runs, has_more })?)
}

fn decode<T: serde::de::DeserializeOwned>(args: &Value) -> Result<T, RuntimeError> {
    serde_json::from_value(args.clone()).map_err(|error| RuntimeError::before_effect(error.into()))
}

fn valid_range(from: Option<u64>, to: Option<u64>) -> Result<(u64, u64), RuntimeError> {
    let from = from.unwrap_or(0);
    let to = to.unwrap_or(0);
    if to != 0 && from > to {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "event range is reversed"
        )));
    }
    Ok((from, to))
}

async fn events(
    ctx: &BackendContext<'_>,
    from: u64,
    to: u64,
) -> Result<Vec<JournalEvent>, RuntimeError> {
    let runtime = ctx.runtime.clone();
    let scope = ctx.caller.private_scope();
    tokio::task::spawn_blocking(move || runtime.core().journal_events(&scope, from, to))
        .await
        .map_err(|error| RuntimeError::backend(error.into()))?
        .map_err(RuntimeError::backend)
}

async fn query(ctx: &BackendContext<'_>, input: QueryEventsInput) -> Result<Value, RuntimeError> {
    let (from, to) = valid_range(input.from_event_id, input.to_event_id)?;
    let decision = match input.decision.as_deref() {
        None | Some("") => None,
        Some("allow") => Some(Decision::Allow as i32),
        Some("deny") => Some(Decision::Deny as i32),
        Some(_) => {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "decision must be allow or deny"
            )));
        }
    };
    let plugin = input
        .plugin_id
        .as_deref()
        .filter(|plugin| !plugin.is_empty());
    let limit = input.limit.unwrap_or(50).clamp(1, 100) as usize;
    // total_in_chain is the verified caller's session chain, never the global
    // event count or a disclosure of another principal's activity.
    let all = events(ctx, 0, 0).await?;
    let total_in_chain = all.len() as u64;
    let mut matching = all.into_iter().filter(|event| {
        (from == 0 || event.event_id >= from)
            && (to == 0 || event.event_id <= to)
            && plugin.is_none_or(|plugin| event.plugin_id == plugin)
            && decision.is_none_or(|decision| event.decision == decision)
    });
    let mut page = Vec::with_capacity(limit);
    for event in matching.by_ref().take(limit) {
        page.push(record(event).map_err(RuntimeError::backend)?);
    }
    let has_more = matching.next().is_some();
    Ok(serde_json::to_value(QueryEventsOutput {
        events: page,
        has_more,
        total_in_chain,
    })?)
}

async fn verify(ctx: &BackendContext<'_>, input: VerifyChainInput) -> Result<Value, RuntimeError> {
    let (from, to) = valid_range(input.from_event_id, input.to_event_id)?;
    let runtime = ctx.runtime.clone();
    let scope = ctx.caller.private_scope();
    let output = tokio::task::spawn_blocking(move || -> Result<VerifyChainOutput> {
        // Core verifies real MD5 event hashes, predecessor links and durable
        // record binding while walking the interleaved append ledger. The
        // exposed count is scoped; other callers' IDs/errors never escape.
        let verified = runtime.core().verify_journal(from, to)?;
        let own = runtime.core().journal_events(&scope, from, to)?;
        Ok(VerifyChainOutput {
            valid: verified.valid,
            events_verified: own.len() as u64,
            errors: if verified.valid {
                Vec::new()
            } else {
                vec!["durable ledger integrity verification failed".into()]
            },
        })
    })
    .await
    .map_err(|error| RuntimeError::backend(error.into()))?
    .map_err(RuntimeError::backend)?;
    Ok(serde_json::to_value(output)?)
}

async fn accountability(ctx: &BackendContext<'_>) -> Result<(), RuntimeError> {
    super::revalidate(ctx).await?;
    ctx.runtime
        .require_capability(
            ctx.caller,
            op_plugins::state_plugins::snowball_plugin::SEARCH_OWN_EVENTS_CAPABILITY,
        )
        .await?;
    // Read the asking session's context in process. A nested
    // project.get_context call starts a new checkpointed operation inside this
    // admitted one, which Runtime::call refuses ("new operation requires
    // persisted continuation"), so every Accountability search failed with
    // outcome_unknown. Same authorization and resolution as get_context.
    let selected: ResolvedChatContext =
        crate::runtime_workspace::project::current_chat_context(ctx)
            .await
            .map_err(RuntimeError::before_effect)?;
    if selected.session_id != ctx.caller.session_id || selected.mode != ChatMode::Accountability {
        return Err(RuntimeError::denied(
            "own-session evidence search requires this session's Accountability mode",
        ));
    }
    Ok(())
}

async fn search(
    ctx: &BackendContext<'_>,
    input: SearchOwnEventsInput,
) -> Result<Value, RuntimeError> {
    let limit = input.limit.unwrap_or(10);
    if input.query.trim().is_empty() || input.query.len() > 4000 || !(1..=20).contains(&limit) {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "semantic query requires 1..=4000 bytes and limit 1..=20"
        )));
    }
    accountability(ctx).await?;
    let subsidiary = crate::runtime::subsidiary::resolve(ctx).await?;
    let collection = subsidiary
        .as_ref()
        .map(|scope| scope.collection("mainchain"))
        .transpose()
        .map_err(RuntimeError::before_effect)?;
    let (embedding_model, hits) = tokio::time::timeout(
        Duration::from_secs(45),
        op_cognitive::chain_vectors::search_session_events(
            &input.query,
            &ctx.caller.principal_id,
            &ctx.caller.session_id,
            limit,
            collection.as_deref(),
        ),
    )
    .await
    .map_err(|error| RuntimeError::backend(error.into()))?
    .map_err(RuntimeError::backend)?;
    accountability(ctx).await?;
    let canonical: HashMap<_, _> = events(ctx, 0, 0)
        .await?
        .into_iter()
        .map(|event| (event.event_hash.clone(), event))
        .collect();
    let mut matches = Vec::with_capacity(hits.len());
    let mut seen = HashSet::with_capacity(hits.len());
    let mut rejected_hits = 0;
    for hit in hits {
        let hash = hit
            .payload
            .get("event_hash")
            .and_then(|value| value.as_str())
            .map(|value| &value[..]);
        let actor = hit
            .payload
            .get("actor_id")
            .and_then(|value| value.as_str())
            .map(|value| &value[..]);
        let session = hit
            .payload
            .get("session_id")
            .and_then(|value| value.as_str())
            .map(|value| &value[..]);
        let event = hash.and_then(|hash| canonical.get(hash)).filter(|event| {
            event.actor_id == ctx.caller.principal_id
                && hit.score.is_finite()
                && actor == Some(ctx.caller.principal_id.as_str())
                && session == Some(ctx.caller.session_id.as_str())
        });
        match event {
            Some(event) if seen.insert(event.event_hash.clone()) => matches.push(EvidenceMatch {
                score: hit.score,
                event: record(event.clone()).map_err(RuntimeError::backend)?,
            }),
            Some(_) => {}
            None => rejected_hits += 1,
        }
    }
    super::revalidate(ctx).await?;
    Ok(serde_json::to_value(SearchOwnEventsOutput {
        embedding_model,
        matches,
        rejected_hits,
    })?)
}

fn record(event: JournalEvent) -> Result<AuditEventRecord> {
    let timestamp = chrono::DateTime::<chrono::Utc>::from_timestamp(
        event.timestamp.seconds,
        u32::try_from(event.timestamp.nanos).context("invalid event timestamp")?,
    )
    .context("invalid event timestamp")?
    .to_rfc3339();
    let (path, method_name) = event
        .target
        .rsplit_once(':')
        .context("canonical event target does not identify its plugin member")?;
    let root = op_plugins::canonical::plugin_path(&event.plugin_id);
    ensure!(
        (path == root
            || path
                .strip_prefix(&root)
                .is_some_and(|suffix| suffix.starts_with('/')))
            && !method_name.is_empty(),
        "canonical event target/member is invalid"
    );
    let method_name = method_name.to_owned();
    let decision = if event.decision == Decision::Allow as i32 {
        "allow"
    } else if event.decision == Decision::Deny as i32 {
        "deny"
    } else {
        anyhow::bail!("canonical event decision is invalid");
    };
    Ok(AuditEventRecord {
        event_id: event.event_id,
        event_hash: event.event_hash,
        prev_hash: event.prev_hash,
        timestamp,
        actor_id: event.actor_id,
        capability_id: event.capability_id,
        plugin_id: event.plugin_id,
        method_name,
        operation_type: event.operation_type,
        target: event.target,
        tags_touched: event.tags_touched,
        decision: decision.into(),
        input_patch_hash: event.input_patch_hash,
        result_effective_hash: event.result_effective_hash,
    })
}
