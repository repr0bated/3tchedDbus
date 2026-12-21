//! The identity's sled ledger (owner, 2026-11-17).
//!
//! The container IS the identity. Its sled is the pool volume
//! `identity-<session>`, mounted read-only in the container at /agent/user.
//! The host bridge alone writes `ledger/` there: one line per committed call
//! of that session, already filtered by the sealed schema that created it (no
//! secret or private fields). `finalize_session` vectorizes the ledger once,
//! links each vector in Cozo (actor, session, event hash, Qdrant point id),
//! then clears the ledger. Fixed identity data on the sled is never touched.
//!
//! Authority is the bridge's Snowball ledger on its own identity sled
//! (`core::snowball_ledger`): every event and mutation, unfiltered, fsynced
//! before acknowledgement. This per-session ledger is the schema-filtered,
//! personal/soul-excluded vectorization input derived from the same calls.
//! `finalize_session` is the vectorization point: after the vectors are linked
//! and this ledger is cleared, the bridge seals its authoritative tail behind
//! a hash-bound checkpoint. The next start loads that checkpoint. It does not
//! replay the ledger. Both
//! appends and finalization run inside Runtime's admitted method path.
//!
//! Ordering (owner, 2026-11-22): call -> execution tracker -> sled, as ONE
//! action. `Runtime::call_owned` builds the schema-filtered entry
//! (`SledEntry`, private fields: only this module can build one) and returns
//! it with the result; the tracker's `ReceiptCompleted` commit
//! (`Runtime::checkpoint_record`) appends it right after `apply_committed`,
//! applying the personal filter inline (`chat_mode_policy::excluded_from_sled`
//! and `personal_chat_turn`: personal-mode calls and chat turns, personal
//! namespaces and soul writes never reach the ledger or its vectors).
//! `append_from_tracker` is the sole writer.
//!
//! Personal sessions (owner, 2026-12-14): a Personal session's calls and chat
//! turns stay off this ledger and are saved instead to that identity's own
//! personal store (`CognitiveBackend::record_personal_activity`, RocksDB, never
//! vectorized), with secrets omitted by the sealed schemas.

use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use std::sync::Mutex;

use anyhow::{Context as _, ensure};
use serde_json::{Value, json};

use crate::core::{BackendStateUpdate, StateScope};
use crate::runtime::{BackendContext, BackendOutcome, Runtime, RuntimeError, VerifiedCaller};
use op_execution_tracker::{ExecutionRecord, ExecutionStatus};

const CURRENT: &str = "current.jsonl";
const FINALIZING_PREFIX: &str = "finalizing-";

/// Serializes appends with the rename that starts a finalization.
static LEDGER_LOCK: Mutex<()> = Mutex::new(());

/// One committed call's ledger line, produced by `entry_for` and consumed only
/// by `append_from_tracker`. Fields are private to this module.
#[derive(Clone)]
pub(crate) struct SledEntry {
    session: String,
    method: String,
    mutation: bool,
    args: Value,
    terminal_event_hash: Value,
    entry: Value,
    /// For a Personal session's record only (`record_personal`): the call's
    /// result and the sealed args/returns schemas that strip its secrets.
    result: Value,
    args_schema: Value,
    returns_schema: Value,
}

pub(crate) fn supports(plugin: &str, method: &str) -> bool {
    plugin == "identity_sled" && method == "finalize_session"
}

struct LedgerLocation {
    directory: PathBuf,
    chain_id: Option<String>,
}

/// The sled is selected by the identity owner, never a caller path or pool.
fn ledger_dir(
    store: &op_cozo_store::CozoGraphShuttle,
    session: &str,
) -> anyhow::Result<Option<LedgerLocation>> {
    let parsed = uuid::Uuid::parse_str(session).context("session id is not a UUID")?;
    ensure!(parsed.to_string() == session, "session id is not canonical");
    let relation = store
        .read_identity_revision(session)?
        .record
        .map(|record| record.org_relation_json)
        .unwrap_or_default();
    let row = store
        .lxd_subsidiaries()?
        .into_iter()
        .find(|row| row.session_id == session);
    let row = crate::runtime::subsidiary::binding(row, &relation)?;
    let (sled, chain_id) = if let Some(row) = row {
        ensure!(
            !row.native_uuid.is_empty(),
            "subsidiary sled requires its admitted native binding"
        );
        (
            PathBuf::from(format!(
                "/var/lib/lxd/storage-pools/lxd-pool/custom/default_identity-{session}"
            )),
            Some(format!("{}::mainchain", row.name)),
        )
    } else {
        let pool = std::env::var("OP_CONTAINER_POOL").unwrap_or_else(|_| "3tched-pool".into());
        (
            PathBuf::from(format!(
                "/var/lib/incus/storage-pools/{pool}/custom/default_identity-{session}"
            )),
            None,
        )
    };
    let stored = match std::fs::read_to_string(sled.join("session_id")) {
        Ok(stored) => stored,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && chain_id.is_none() => {
            return Ok(None);
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", sled.display())),
    };
    ensure!(
        stored.trim() == session,
        "sled session_id differs from its volume name"
    );
    let ledger = sled.join("ledger");
    Ok(Some(LedgerLocation {
        directory: ledger,
        chain_id,
    }))
}

fn writable_ledger(
    store: &op_cozo_store::CozoGraphShuttle,
    session: &str,
) -> anyhow::Result<Option<LedgerLocation>> {
    let Some(location) = ledger_dir(store, session)? else {
        return Ok(None);
    };
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&location.directory)?;
    Ok(Some(location))
}

fn segments(ledger: &std::path::Path, include_current: bool) -> anyhow::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(&ledger)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if (include_current && name == CURRENT)
            || (name.starts_with(FINALIZING_PREFIX) && name.ends_with(".jsonl"))
        {
            ensure!(
                entry.file_type()?.is_file(),
                "unexpected session segment type"
            );
            paths.push(entry.path());
        }
    }
    paths.sort();
    Ok(paths)
}

/// Discover only the registered identities' filtered queues. Never replay
/// raw Snowball records through a later schema or walk personal storage.
pub(crate) fn pending_sessions(
    store: &op_cozo_store::CozoGraphShuttle,
) -> anyhow::Result<Vec<(String, std::time::Duration)>> {
    let mut pending = Vec::new();
    for identity in store.read_identity_recovery_snapshot()? {
        if identity.record.is_none() {
            continue;
        }
        let session = identity.session_id;
        let inspect = || -> anyhow::Result<Option<std::time::Duration>> {
            let Some(location) = ledger_dir(store, &session)? else {
                return Ok(None);
            };
            if !location.directory.try_exists()? {
                return Ok(None);
            }
            let mut latest = None;
            for path in segments(&location.directory, true)? {
                let modified = path.metadata()?.modified()?;
                latest = Some(latest.map_or(modified, |time| std::cmp::max(time, modified)));
            }
            Ok(latest.map(|time| time.elapsed().unwrap_or_default()))
        };
        match inspect() {
            Ok(Some(age)) => pending.push((session, age)),
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, %session, "session ledger unavailable at startup"),
        }
    }
    Ok(pending)
}

/// The container whose identity sled carries the Snowball ledger: the chatbot
/// container. The container is the identity; its session id (the container's
/// lifetime) is already selected from its sled by the run script, so no
/// separate ledger session is configured.
pub(crate) fn ledger_session() -> Option<String> {
    std::env::var("OP_CONTROL_PLANE_CHATBOT_SESSION_ID")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Where the bridge's authoritative Snowball ledger (`core::snowball_ledger`)
/// lives. `OP_BRIDGE_SNOWBALL_LEDGER_DIR` names it directly; otherwise it is
/// `snowball/bridge-ledger` on the chatbot container's identity sled
/// ([`ledger_session`]) in pool `OP_CONTAINER_POOL`. The sled's own
/// `session_id` file must name that session. Never falls back to Cozo.
pub(crate) fn bridge_ledger_dir() -> anyhow::Result<PathBuf> {
    if std::env::var_os("OP_BRIDGE_CORE_DB_PATH").is_some() {
        tracing::warn!(
            "OP_BRIDGE_CORE_DB_PATH is retired and ignored; the bridge ledger is the Snowball ledger on its identity sled"
        );
    }
    if let Some(dir) =
        std::env::var_os("OP_BRIDGE_SNOWBALL_LEDGER_DIR").filter(|dir| !dir.is_empty())
    {
        return Ok(PathBuf::from(dir));
    }
    let session = ledger_session()
        .context("the bridge Snowball ledger lives on the chatbot container's identity sled, but OP_CONTROL_PLANE_CHATBOT_SESSION_ID is unset")?;
    let parsed =
        uuid::Uuid::parse_str(&session).context("bridge ledger session id is not a UUID")?;
    ensure!(
        parsed.to_string() == session,
        "bridge ledger session id is not canonical"
    );
    let pool = std::env::var("OP_CONTAINER_POOL").unwrap_or_else(|_| "3tched-pool".into());
    let sled = PathBuf::from(format!(
        "/var/lib/incus/storage-pools/{pool}/custom/default_identity-{session}"
    ));
    let stored = std::fs::read_to_string(sled.join("session_id")).with_context(|| {
        format!(
            "bridge identity sled {} is not mounted on the host",
            sled.display()
        )
    })?;
    ensure!(
        stored.trim() == session,
        "bridge identity sled session_id differs from its volume name"
    );
    Ok(sled.join("snowball").join("bridge-ledger"))
}

/// The ledger line for one committed call (nothing is written here). `None`
/// for the ledger's own finalization method.
pub(crate) fn entry_for(
    caller: &VerifiedCaller,
    plugin: &str,
    method: &str,
    declaration: &op_state_store::MethodDecl,
    args: &Value,
    result: &Value,
    receipt: &op_state_store::method_receipt::MethodExecutionReceipt,
) -> Option<SledEntry> {
    if supports(plugin, method) {
        return None;
    }
    // The journal's audit view of the arguments, filtered by the sealed args
    // schema: only described fields, no secret or private subtree.
    let audited = if plugin == "elevation" && method == "authorize_task" {
        crate::task_elevation::audit_arguments(args)
    } else if crate::runtime_desktop::policy::is_settings(plugin, method) {
        crate::runtime_desktop::policy::audit_arguments(args)
    } else {
        args.clone()
    };
    let schema: Value =
        simd_json::serde::from_owned_value(declaration.args.clone()).unwrap_or_default();
    let mut lines = vec![format!("plugin: {plugin}"), format!("method: {method}")];
    for field in op_state_store::schema_projection::described_fields(&schema, &audited) {
        let label = if field.description.is_empty() {
            field.path
        } else {
            format!("{} ({})", field.path, field.description)
        };
        let mut value = field.value;
        if value.len() > 512 {
            let mut cut = 512;
            while !value.is_char_boundary(cut) {
                cut -= 1;
            }
            value.truncate(cut);
            value.push('…');
        }
        lines.push(format!("{label}: {value}"));
    }
    let entry = json!({
        "at": chrono::Utc::now().to_rfc3339(),
        "session_id": caller.session_id, "actor_id": caller.principal_id,
        "plugin_id": plugin, "method": method, "subid": declaration.subid,
        "operation_id": receipt.operation_id, "event_hash": receipt.event_hash,
        "terminal_event_hash": receipt.terminal_event_hash, "text": lines.join("\n"),
    });
    let returns_schema: Value = declaration
        .returns
        .clone()
        .and_then(|returns| simd_json::serde::from_owned_value(returns).ok())
        .unwrap_or_default();
    Some(SledEntry {
        session: caller.session_id.clone(),
        method: method.to_owned(),
        mutation: declaration.side_effect != op_state_store::SideEffect::Read,
        args: audited,
        terminal_event_hash: entry["terminal_event_hash"].clone(),
        entry,
        result: result.clone(),
        args_schema: schema,
        returns_schema,
    })
}

/// The tracker record admits the entry only at `ReceiptCompleted`, with the
/// entry's own receipt terminal proof and session.
fn admitted_by_record(record: &ExecutionRecord, staged: &SledEntry) -> bool {
    record.status == ExecutionStatus::ReceiptCompleted
        && record.context.executor_session_id.as_deref() == Some(staged.session.as_str())
        && record.proof.as_ref().is_some_and(|proof| {
            proof.operation_id == record.context.operation_id
                && proof.terminal.as_ref().is_some_and(|terminal| {
                    serde_json::to_value(&terminal.event_hash).ok().as_ref()
                        == Some(&staged.terminal_event_hash)
                })
        })
}

/// Is the session's effective chat mode Personal right now? Stored selection
/// first; otherwise the session kind's default (`chat_mode_policy`).
fn session_is_personal(
    store: &op_cozo_store::CozoGraphShuttle,
    session: &str,
) -> anyhow::Result<bool> {
    let (kind, _) = crate::chat_mode_policy::session_identity(store, session)?;
    let rows = store.run_query(
        "?[document] := *chat_context_selection{session_id, document}, session_id = $session",
        Some(json!({"session": session})),
    )?;
    let stored = match rows.as_array().and_then(|rows| rows.first()) {
        None => None,
        Some(row) => {
            let document = row["document"]
                .as_str()
                .context("invalid stored chat context")?;
            let selection: op_plugins::state_plugins::project::ChatContextSelection =
                serde_json::from_str(document)?;
            Some(selection.mode)
        }
    };
    Ok(crate::chat_mode_policy::effective_mode_is_personal(
        stored, kind,
    ))
}

/// The ONLY sled ledger writer, part of the tracker's `ReceiptCompleted`
/// commit (`Runtime::checkpoint_record`, right after `apply_committed`). A
/// failure is logged, never turned into an unknown outcome: the journal and
/// the tracker already hold the event.
pub(crate) async fn append_from_tracker(
    runtime: &Runtime,
    record: &ExecutionRecord,
    staged: SledEntry,
) {
    if !admitted_by_record(record, &staged) {
        return;
    }
    let store = runtime.identity_store().clone();
    // `Ok(Some(entry))`: a Personal session's call, kept off the ledger and
    // recorded in that identity's personal store instead (`record_personal`).
    let scheduler = runtime.clone();
    let mutation = staged.mutation;
    let outcome = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<SledEntry>> {
        let plugin = staged.entry["plugin_id"].as_str().unwrap_or_default();
        let turn = crate::chat_mode_policy::personal_chat_turn(plugin, &staged.method, &staged.args);
        // A one-shot render is neither a private Personal journal entry nor
        // a query to feed into later session recall. Keep the operation audit.
        if turn == Some(false) && staged.args["mode"] == "ui_render" && staged.args["keep_memory"] == false {
            return Ok(None);
        }
        let personal = match turn {
            Some(personal) => personal,
            None => session_is_personal(&store, &staged.session)?,
        };
        if crate::chat_mode_policy::excluded_from_sled(
            personal,
            &staged.session,
            &staged.method,
            &staged.args,
        ) {
            return Ok(personal.then_some(staged));
        }
        // The same admission and privacy checks gate live awareness. Only
        // the sealed projection goes to the existing engine, never raw args.
        let activity = if turn.is_some() || matches!((plugin, staged.method.as_str()),
            ("ctl_plane_chatbot", "Chat") | ("chat_response", "submit_turn"))
        {
            op_cognitive::ActivityType::Query
        } else {
            op_cognitive::ActivityType::ToolCall
        };
        let observe = !matches!((plugin, staged.method.as_str()),
            ("cognitive", "doctor" | "get_health" | "memory_stats")
                | ("identity_sled", "get_own_identity")
                | ("project", "get_context"));
        let SledEntry {
            session, mut entry, ..
        } = staged;
        if observe {
            let content = entry["text"].as_str().unwrap_or_default().to_owned();
            let metadata = json!({"plugin": entry["plugin_id"], "method": entry["method"]});
            let context_runtime = scheduler.clone();
            let session_id = session.clone();
            tokio::spawn(async move {
                match context_runtime.cognitive().cognitive().await {
                    Ok(server) => server.context_engine()
                        .record_activity(&session_id, activity, content, metadata)
                        .await,
                    Err(error) => tracing::warn!(%error, "session context unavailable"),
                }
            });
        }
        let Some(location) = writable_ledger(&store, &session)? else { return Ok(None) };
        if let Some(chain_id) = location.chain_id {
            entry["chain_id"] = chain_id.into();
        }
        let ledger = location.directory;
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        let _guard = LEDGER_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(ledger.join(CURRENT))?;
        let first_entry = file.metadata()?.len() == 0;
        file.write_all(&line)?;
        file.sync_data()?;
        if first_entry {
            std::fs::File::open(&ledger)?.sync_all()?;
        }
        drop(_guard);
        crate::chat_end::committed(&scheduler, session, mutation);
        Ok(None)
    })
    .await;
    let tool = &record.context.tool_name;
    match outcome {
        Ok(Ok(None)) => {}
        Ok(Ok(Some(personal))) => {
            if let Err(error) = record_personal(runtime, personal).await {
                tracing::warn!(%error, %tool, "personal record failed");
            }
        }
        Ok(Err(error)) => tracing::warn!(%error, %tool, "sled ledger append failed"),
        Err(error) => tracing::warn!(%error, %tool, "sled ledger append task failed"),
    }
}

/// A Personal session's committed call (chat turns included: the message in
/// its args, the answer in its result), written to that identity's own
/// personal store, which is never paired with a vector index. Secrets are
/// omitted by the sealed schemas; the person's private text is kept, since
/// the store is theirs.
async fn record_personal(runtime: &Runtime, staged: SledEntry) -> anyhow::Result<()> {
    let SledEntry {
        session,
        method,
        args,
        mut entry,
        result,
        args_schema,
        returns_schema,
        ..
    } = staged;
    let plugin = entry["plugin_id"].as_str().unwrap_or_default().to_owned();
    let key = match &entry["operation_id"] {
        Value::String(id) => id.clone(),
        other => other.to_string(),
    };
    let fields = entry
        .as_object_mut()
        .context("ledger entry is not an object")?;
    fields.remove("text");
    fields.insert(
        "args".into(),
        op_state_store::schema_projection::omit_secrets(&args_schema, &args),
    );
    fields.insert(
        "result".into(),
        op_state_store::schema_projection::omit_secrets(&returns_schema, &result),
    );
    runtime
        .cognitive()
        .record_personal_activity(&session, &key, vec![plugin, method], entry)
        .await
}

#[derive(serde::Deserialize)]
struct FinalizeInput {
    session_id: String,
}

pub(crate) async fn dispatch(
    ctx: &BackendContext<'_>,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let input: FinalizeInput = serde_json::from_value(args.clone())
        .map_err(|error| RuntimeError::before_effect(error.into()))?;
    crate::runtime_misc::revalidate(ctx).await?;
    let subsidiary = crate::runtime::subsidiary::resolve(ctx).await?;
    if subsidiary.is_some() && input.session_id != ctx.caller.session_id {
        return Err(RuntimeError::denied(
            "a subsidiary finalizes only its own session ledger",
        ));
    }
    let store = ctx.runtime.identity_store().clone();
    let session = input.session_id.clone();
    // Start a finalization: later appends open a fresh current ledger, and an
    // interrupted earlier finalization is retried with this one.
    let (segments, collection, _lease) =
        tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let location =
                writable_ledger(&store, &session)?.context("this identity has no sled ledger")?;
            let ledger = location.directory;
            // Manual and automatic closes can overlap. Own this identity's
            // rotation through unlink, without blocking appends to the new file.
            let lease = std::fs::File::open(&ledger)?;
            lease
                .try_lock()
                .context("session ledger is already finalizing")?;
            {
                let _guard = LEDGER_LOCK
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let current = ledger.join(CURRENT);
                if current.try_exists()? {
                    let target = ledger.join(format!(
                        "{FINALIZING_PREFIX}{}.jsonl",
                        uuid::Uuid::new_v4().simple()
                    ));
                    std::fs::rename(&current, &target)?;
                    std::fs::File::open(&ledger)?.sync_all()?;
                }
            }
            Ok((segments(&ledger, false)?, location.chain_id, lease))
        })
        .await
        .map_err(|error| RuntimeError::before_effect(error.into()))?
        .map_err(RuntimeError::before_effect)?;

    let mut entries = Vec::new();
    for segment in &segments {
        let text = std::fs::read_to_string(segment)
            .map_err(|error| RuntimeError::unknown(error.into()))?;
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let entry: Value =
                serde_json::from_str(line).map_err(|error| RuntimeError::unknown(error.into()))?;
            if entry["session_id"] != input.session_id.as_str() {
                return Err(RuntimeError::unknown(anyhow::anyhow!(
                    "sled ledger holds another session's entry"
                )));
            }
            entries.push(entry);
        }
    }
    let points = entries
        .iter()
        .map(|entry| {
            let field = |name: &str| entry[name].as_str().unwrap_or_default().to_owned();
            let mut payload = serde_json::Map::new();
            for name in [
                "session_id",
                "actor_id",
                "plugin_id",
                "method",
                "subid",
                "operation_id",
                "terminal_event_hash",
                "at",
                "chain_id",
            ] {
                payload.insert(name.into(), field(name).into());
            }
            op_cognitive::chain_vectors::LedgerPoint {
                event_hash: field("event_hash"),
                text: field("text"),
                payload,
            }
        })
        .collect::<Vec<_>>();
    let (model, collection, ids) = op_cognitive::chain_vectors::upsert_session_ledger(
        ctx.runtime.identity_store().as_ref(),
        &points,
        collection.as_deref(),
    )
    .await
    .inspect_err(|error| {
        // Log the stage, never provider bodies, ledger text or credentials.
        let status = error.downcast_ref::<reqwest::Error>().and_then(|err| err.status());
        tracing::warn!(session_id = %input.session_id, ?status, stage = %error,
            "session vectorization incomplete; retaining segments");
    })
    .map_err(RuntimeError::unknown)?;

    let cleared = segments.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        // Vectorized and linked: clear the ledger.
        for segment in &cleared {
            std::fs::remove_file(segment)?;
        }
        if let Some(parent) = cleared.first().and_then(|segment| segment.parent()) {
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })
    .await
    .map_err(|error| RuntimeError::unknown(error.into()))?
    .map_err(RuntimeError::unknown)?;
    // Vectorization point: checkpoint the authoritative ledger (bound by hash
    // to its tip) and seal its tail. Vectors are already linked. A deferred
    // checkpoint leaves the tail on the sled; startup does not replay it.
    let core = ctx.runtime.core().clone();
    match tokio::task::spawn_blocking(move || core.checkpoint_ledger()).await {
        Ok(Ok(last_event_id)) => {
            tracing::info!(last_event_id, "bridge ledger checkpoint at vectorization")
        }
        Ok(Err(error)) => {
            tracing::warn!(%error, "bridge ledger checkpoint at vectorization deferred")
        }
        Err(error) => tracing::warn!(%error, "bridge ledger checkpoint task failed"),
    }
    crate::runtime_misc::revalidate(ctx).await?;
    let result = json!({"session_id": input.session_id, "vectorized": ids.len() as u64,
        "collection": collection, "embedding_model": model});
    Ok(BackendOutcome {
        result,
        state: BackendStateUpdate::Unchanged,
        scope: StateScope::Private {
            principal_id: ctx.caller.principal_id.clone(),
            session_id: ctx.caller.session_id.clone(),
        },
        additional: Vec::new(),
        guard: None,
    })
}

#[cfg(test)]
mod tracker_boundary_tests {
    use super::*;
    use op_execution_tracker::{ExecutionContext, ExecutionProof};
    use op_state_store::method_receipt::MethodEventProof;

    const SID: &str = "2a2d9aa8-5468-309c-2db4-342221450de8";

    fn staged(hash: &str) -> SledEntry {
        SledEntry {
            session: SID.into(),
            method: "m".into(),
            mutation: true,
            args: json!({}),
            terminal_event_hash: serde_json::to_value(hash.to_owned()).unwrap(),
            entry: json!({}),
            result: json!({}),
            args_schema: Value::Null,
            returns_schema: Value::Null,
        }
    }

    fn record(status: ExecutionStatus, terminal: Option<&str>) -> ExecutionRecord {
        let now = chrono::Utc::now();
        ExecutionRecord {
            context: ExecutionContext {
                operation_id: "op-1".into(),
                trace_id: String::new(),
                parent_operation_id: None,
                tool_name: "p.m".into(),
                executor_principal_id: Some("principal".into()),
                executor_session_id: Some(SID.into()),
                attribution: None,
            },
            status,
            created_at: now,
            updated_at: now,
            duration_ms: 0,
            cursor: None,
            proof: terminal.map(|hash| ExecutionProof {
                operation_id: "op-1".into(),
                attempt: MethodEventProof {
                    event_id: 1,
                    event_hash: "a".into(),
                },
                terminal: Some(MethodEventProof {
                    event_id: 2,
                    event_hash: hash.into(),
                }),
            }),
        }
    }

    #[test]
    fn only_the_receipt_completed_tracker_commit_admits_a_sled_append() {
        let entry = staged("t");
        assert!(admitted_by_record(
            &record(ExecutionStatus::ReceiptCompleted, Some("t")),
            &entry
        ));
        // Not yet committed by the tracker, or a different terminal proof.
        assert!(!admitted_by_record(
            &record(ExecutionStatus::Running, Some("t")),
            &entry
        ));
        assert!(!admitted_by_record(
            &record(ExecutionStatus::ReceiptCompleted, None),
            &entry
        ));
        assert!(!admitted_by_record(
            &record(ExecutionStatus::ReceiptCompleted, Some("other")),
            &entry
        ));
        assert!(!admitted_by_record(
            &record(ExecutionStatus::Completed, Some("t")),
            &entry
        ));
    }
}
