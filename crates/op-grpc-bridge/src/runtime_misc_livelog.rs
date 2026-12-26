//! The live log: agents' handoff posts are ordinary ledger publications, and
//! `follow` reads the one Snowball ledger after an event id (metadata only),
//! the runs' handoffs, and optionally a host procfs reading, which is live only
//! and never published.
use std::{collections::HashMap, time::Duration};

use anyhow::{Context, Result};
use op_plugins::state_plugins::livelog::{
    FollowInput, FollowOutput, HandoffLine, HandoffPost, HandoffRun, LIVELOG_MAX_WAIT_SECONDS,
    LIVELOG_STEP_LIMIT, LedgerEntry, LivelogPlugin, PostReceipt,
};
use serde_json::Value;

use crate::{
    core::BackendStateUpdate,
    runtime::{BackendContext, BackendOutcome, RuntimeError},
};

const POST_METHODS: [&str; 1] = ["post"];
const FIELD_LIMIT: usize = 512;
const TEXT_LIMIT: usize = 16 * 1024;

pub(super) fn supports(method: &str) -> bool {
    matches!(method, "post" | "follow")
}

pub(super) async fn dispatch(
    ctx: &BackendContext<'_>,
    method: &str,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let (result, state) = match method {
        "post" => post(decode(args)?)?,
        "follow" => (follow(ctx, decode(args)?).await?, BackendStateUpdate::Unchanged),
        _ => return Err(RuntimeError::unsupported("undeclared livelog method")),
    };
    super::revalidate(ctx).await?;
    Ok(super::private_result(ctx, result, state))
}

fn decode<T: serde::de::DeserializeOwned>(args: &Value) -> Result<T, RuntimeError> {
    serde_json::from_value(args.clone()).map_err(|error| RuntimeError::before_effect(error.into()))
}

fn text(field: &str, value: &str, limit: usize) -> Result<(), RuntimeError> {
    if value.trim().is_empty() || value.len() > limit {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "{field} must be 1..={limit} bytes"
        )));
    }
    Ok(())
}

fn checked(post: HandoffPost) -> Result<HandoffPost, RuntimeError> {
    text("run_id", &post.run_id, 128)?;
    if !post
        .run_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "run_id may hold only ASCII letters, digits and - _ . :"
        )));
    }
    text("agent", &post.agent, FIELD_LIMIT)?;
    text("task", &post.task, TEXT_LIMIT)?;
    text("line", &post.line, TEXT_LIMIT)?;
    if post.steps.len() > LIVELOG_STEP_LIMIT {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "at most {LIVELOG_STEP_LIMIT} steps per post"
        )));
    }
    for step in &post.steps {
        text("step", &step.text, FIELD_LIMIT)?;
    }
    for (field, value) in [
        ("blockers", &post.blockers),
        ("needs_owner", &post.needs_owner),
        ("next", &post.next),
    ] {
        if let Some(value) = value {
            text(field, value, TEXT_LIMIT)?;
        }
    }
    if post.commits.len() > 64 {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "at most 64 commits per post"
        )));
    }
    for commit in &post.commits {
        text("commit", commit, FIELD_LIMIT)?;
    }
    Ok(post)
}

/// A post is this call's state publication: the commit path chains it into
/// the ledger, bound to the caller, like every other method's state.
fn post(post: HandoffPost) -> Result<(Value, BackendStateUpdate), RuntimeError> {
    let post = checked(post)?;
    let receipt = PostReceipt {
        run_id: post.run_id.clone(),
    };
    let mut state = LivelogPlugin::new().read_live();
    state.handoff = Some(post);
    Ok((
        serde_json::to_value(receipt)?,
        BackendStateUpdate::Replace(serde_json::to_value(state)?),
    ))
}

fn rfc3339(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Object(map) => {
            let seconds = map.get("seconds").and_then(Value::as_i64).unwrap_or(0);
            let nanos = map.get("nanos").and_then(Value::as_u64).unwrap_or(0);
            chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, nanos as u32)
                .map(|time| time.to_rfc3339())
                .unwrap_or_default()
        }
        _ => String::new(),
    }
}

fn string(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// Metadata of one ledger record; the payload and any state stay out.
fn entry(event: &Value, action: &Value) -> Option<LedgerEntry> {
    let control = action.get("record");
    Some(LedgerEntry {
        event_id: event.get("event_id")?.as_u64()?,
        event_hash: string(event, "event_hash").unwrap_or_default(),
        timestamp: event.get("timestamp").map(rfc3339).unwrap_or_default(),
        actor_id: string(event, "actor_id").unwrap_or_default(),
        session_id: string(event, "session_id"),
        plugin_id: string(event, "plugin_id").unwrap_or_default(),
        method: string(event, "method_name"),
        kind: string(action, "kind").unwrap_or_else(|| "unknown".into()),
        status: string(action, "code")
            .or_else(|| control.and_then(|record| string(record, "status"))),
        operation_id: string(action, "operation_id").or_else(|| {
            control
                .and_then(|record| record.get("context"))
                .and_then(|context| string(context, "operation_id"))
        }),
    })
}

/// `follow` reads are ledger calls too; streaming them would wake every
/// follower with its own reads.
fn own_follow(entry: &LedgerEntry) -> bool {
    entry.plugin_id == "livelog" && entry.method.as_deref() == Some("follow")
}

fn read_entries(
    runtime: &crate::runtime::Runtime,
    after: Option<u64>,
    limit: usize,
) -> Result<(Vec<LedgerEntry>, u64, bool)> {
    let start = after.unwrap_or(0);
    let (records, tip) = runtime.core().ledger_records_after(start, limit)?;
    let truncated = after.is_some_and(|after| tip.saturating_sub(after) > limit as u64);
    let entries = records
        .iter()
        .filter_map(|(event, action)| entry(event, action))
        .filter(|entry| !own_follow(entry))
        .collect();
    Ok((entries, tip, truncated))
}

fn handoffs(runtime: &crate::runtime::Runtime) -> Result<Vec<HandoffRun>> {
    let publications = runtime.core().completed_publications("livelog", &POST_METHODS, None)?;
    let mut runs: Vec<HandoffRun> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for publication in publications {
        let post: HandoffPost = serde_json::from_value(
            publication
                .state
                .get("handoff")
                .cloned()
                .context("livelog publication carries no handoff")?,
        )?;
        let event = publication.event;
        let updated_at = chrono::DateTime::<chrono::Utc>::from_timestamp(
            event.timestamp.seconds,
            u32::try_from(event.timestamp.nanos).unwrap_or(0),
        )
        .map(|time| time.to_rfc3339())
        .unwrap_or_default();
        let line = HandoffLine {
            event_id: event.event_id,
            timestamp: updated_at.clone(),
            status: post.status,
            line: post.line.clone(),
        };
        // A run belongs to the identity that posted it.
        let key = format!("{}\u{0}{}", event.actor_id, post.run_id);
        match index.get(&key) {
            Some(&slot) => {
                let run = &mut runs[slot];
                run.event_id = event.event_id;
                run.updated_at = updated_at;
                run.lines.push(line);
                run.handoff = post;
            }
            None => {
                index.insert(key, runs.len());
                runs.push(HandoffRun {
                    run_id: post.run_id.clone(),
                    actor_id: event.actor_id,
                    event_id: event.event_id,
                    updated_at,
                    handoff: post,
                    lines: vec![line],
                });
            }
        }
    }
    runs.sort_by(|a, b| b.event_id.cmp(&a.event_id));
    Ok(runs)
}

fn procfs() -> Result<Value> {
    use op_plugins::state_plugins::procfs::dispatch_procfs_method;
    let empty = serde_json::json!({});
    Ok(serde_json::json!({
        "loadavg": dispatch_procfs_method("get_loadavg", &empty)?,
        "memory": dispatch_procfs_method("get_meminfo", &empty)?,
        "processes": dispatch_procfs_method("list_processes", &empty)?,
    }))
}

async fn follow(ctx: &BackendContext<'_>, input: FollowInput) -> Result<Value, RuntimeError> {
    let limit = input.limit.unwrap_or(200).clamp(1, 500) as usize;
    let wait = Duration::from_secs(u64::from(
        input.wait_seconds.unwrap_or(0).min(LIVELOG_MAX_WAIT_SECONDS),
    ));
    // Subscribe before the first read so a commit between the read and the
    // wait still wakes this call.
    let mut commits = ctx.runtime.core().subscribe_commits();
    let read = |runtime: crate::runtime::Runtime| {
        tokio::task::spawn_blocking(move || read_entries(&runtime, input.after_event_id, limit))
    };
    let mut page = read(ctx.runtime.clone())
        .await
        .map_err(|error| RuntimeError::backend(error.into()))?
        .map_err(RuntimeError::backend)?;
    if page.0.is_empty() && !wait.is_zero() && ctx.release_for_livelog_wait()? {
        let deadline = tokio::time::Instant::now() + wait;
        while page.0.is_empty() {
            match tokio::time::timeout_at(deadline, commits.recv()).await {
                Err(_) => break,
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                Ok(_) => {}
            }
            page = read(ctx.runtime.clone())
                .await
                .map_err(|error| RuntimeError::backend(error.into()))?
                .map_err(RuntimeError::backend)?;
        }
    }
    let (entries, tip_event_id, truncated) = page;
    let runtime = ctx.runtime.clone();
    let handoffs = if input.handoffs {
        Some(
            tokio::task::spawn_blocking(move || handoffs(&runtime))
                .await
                .map_err(|error| RuntimeError::backend(error.into()))?
                .map_err(RuntimeError::backend)?,
        )
    } else {
        None
    };
    let procfs = if input.procfs {
        Some(
            tokio::task::spawn_blocking(procfs)
                .await
                .map_err(|error| RuntimeError::backend(error.into()))?
                .map_err(RuntimeError::backend)?,
        )
    } else {
        None
    };
    Ok(serde_json::to_value(FollowOutput {
        entries,
        tip_event_id,
        truncated,
        handoffs,
        procfs,
    })?)
}
