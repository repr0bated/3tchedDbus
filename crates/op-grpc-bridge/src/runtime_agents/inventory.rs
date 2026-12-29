//! Optional `agents.list_agents(kind="threetched")` inventory. No executable
//! definition, credential, tool offer or provider configuration is imported.
use super::*;
use op_agents::recipes::{ImportedEntry, reconcile_import};
use op_plugins::state_plugins::threetched::PLUGIN_NAME;
use simd_json::prelude::{ValueAsScalar, ValueObjectAccess};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

const METHOD: &str = "config.list";
const SOURCE: &str = "external:threetched:config.list";
const MAPS: [Section; 3] = [Section::Agents, Section::Risk, Section::Runtime];

// Invalidated under THREETCHED_OPERATION before any other command can change
// the service. Never hold that lock (or the execution root) over a callback.
static GENERATION: AtomicU64 = AtomicU64::new(0);

pub(crate) fn invalidate() {
    GENERATION.fetch_add(1, Ordering::SeqCst);
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Agents,
    Risk,
    Runtime,
}

#[derive(Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Metadata {
    enabled: Option<bool>,
    reachable: Option<bool>,
    assignments: BTreeMap<String, String>,
}

type Listing = BTreeMap<String, Metadata>;

fn unsupported() -> RuntimeError {
    RuntimeError::unsupported("threetched inventory unsupported: no complete, unambiguous scoped listing")
}

fn changed() -> RuntimeError {
    RuntimeError::review("threetched inventory changed during discovery; no snapshot published")
}

fn alias_valid(alias: &str) -> bool {
    !alias.is_empty() && alias.len() <= 256 && alias.split('.').all(|segment| {
        !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

impl Section {
    fn name(self) -> &'static str {
        match self {
            Self::Agents => "agents",
            Self::Risk => "risk_profiles",
            Self::Runtime => "runtime_profiles",
        }
    }

    fn kind(self) -> &'static str {
        match self {
            Self::Agents => "agent",
            Self::Risk => "risk_profile",
            Self::Runtime => "runtime_profile",
        }
    }

    fn args(self) -> Value {
        json!({"--filter":[format!("{}.", self.name())]})
    }

    // First unconditional scalar emitted by the pinned Configurable derive
    // for every map member, including disabled agents and unused profiles.
    fn first(self) -> &'static str {
        match self {
            Self::Agents => "enabled",
            Self::Risk => "level",
            Self::Runtime => "agentic",
        }
    }

    fn second(self) -> &'static str {
        match self {
            Self::Agents => "channels",
            Self::Risk => "workspace_only",
            Self::Runtime => "max_tool_iterations",
        }
    }

    fn supported(self, schema: &Value) -> bool {
        let map = &schema["properties"][self.name()];
        let entry = &map["additionalProperties"];
        let properties = match entry["$ref"].as_str() {
            Some(path) => path.strip_prefix("#/$defs/").map(|name| &schema["$defs"][name]),
            None => Some(entry),
        }.and_then(|item| item["properties"].as_object());
        map["type"] == "object" && properties.is_some_and(|fields| {
            fields.contains_key(self.first()) && fields.contains_key(self.second()) && (self != Self::Agents
                || (fields.contains_key("risk_profile") && fields.contains_key("runtime_profile")))
        })
    }

    // Native config.list is a display contract, not JSON. Read a complete
    // section only: one contiguous block per key, exact paths, no truncation,
    // unscoped lines, missing fields, duplicate assignments or degraded config.
    // The pinned CLI masks secrets, but even its masked values are not output.
    fn decode(self, text: &str) -> Option<Listing> {
        let mut lines = text.strip_suffix('\n')?.split('\n');
        let legend = lines.next()?;
        if !legend.starts_with("Legend:") || lines.next()? != "" { return None }
        let mut rows = Listing::new();
        let mut fields = BTreeSet::new();
        let mut members = Vec::new();
        let mut heading = false;
        for line in lines {
            if line.is_empty() { continue }
            if !line.starts_with(' ') && line.ends_with(':') && !line.contains(" = ") {
                if heading { return None }
                heading = true;
                continue;
            }
            let line = line.strip_prefix("  ").or_else(|| line.strip_prefix("\u{1f489} "))?;
            let (path, display) = line.split_once(" = ")?;
            let name = path.trim_end_matches(' ').strip_prefix(self.name())?.strip_prefix('.')?;
            let (value, hint) = display.rsplit_once(" (")?;
            let hint = hint.strip_suffix(" \u{1f512}").unwrap_or(hint).strip_suffix(')')?;
            if hint.is_empty() || hint.contains(['\n', '\r', ' ']) { return None }
            let value = value.trim_end_matches(' ');
            members.push((name, value, hint));
            heading = false;
        }
        if heading { return None }
        // Aliases may contain periods, and nested settings can also be
        // named `enabled`. The adjacent scalar pair marks a map-key boundary;
        // never infer that "x.y" is a child field of an agent named "x".
        let mut current: Option<&str> = None;
        for (index, &(name, value, hint)) in members.iter().enumerate() {
            let (candidate, leaf) = name.rsplit_once('.')?;
            if leaf == self.first() && members.get(index + 1).is_some_and(|(next, _, _)| {
                next.rsplit_once('.') == Some((candidate, self.second()))
            }) {
                if !alias_valid(candidate) || rows.insert(candidate.to_owned(), Metadata::default()).is_some() {
                    return None;
                }
                current = Some(candidate);
                fields.clear();
            }
            let key = current?;
            let field = name.strip_prefix(key)?.strip_prefix('.')?;
            if field.is_empty() || field.chars().any(char::is_whitespace) || !fields.insert(field) { return None }
            let row = rows.get_mut(key)?;
            match (self, field) {
                (Self::Agents, "enabled") if hint == "bool" => row.enabled = Some(value.parse().ok()?),
                (Self::Agents, "reachable") if hint == "bool" => row.reachable = Some(value.parse().ok()?),
                (Self::Agents, "enabled" | "reachable") => return None,
                (Self::Agents, "risk_profile" | "runtime_profile") => {
                    if !value.is_empty() && !alias_valid(value) { return None }
                    row.assignments.insert(field.into(), value.into());
                }
                (Self::Risk, "level") if hint != "AutonomyLevel" => return None,
                (Self::Runtime, "agentic") if hint != "bool" || !matches!(value, "true" | "false") => return None,
                _ => {}
            }
        }
        if self == Self::Agents {
            for row in rows.values_mut() {
                if row.assignments.len() != 2 || row.enabled.is_none() { return None }
                // The native roster always excludes a disabled target. No
                // enabled agent is assumed reachable from a public alias.
                if row.enabled == Some(false) {
                    if row.reachable == Some(true) { return None }
                    row.reachable = Some(false);
                }
            }
        }
        Some(rows)
    }

    // Project in the binary owner BEFORE publication, not by stripping the
    // parent's answer after a raw child receipt has already been committed.
    pub(crate) fn project(self, result: Value) -> Result<Value, RuntimeError> {
        // The CLI can exit successfully after degrading malformed sections.
        // Preserve the exit code, but never substitute an empty roster for
        // such an observation. Neither output stream may pass through.
        let listing = if result["stderr"] == "" && result["exit"] == 0 {
            result["stdout"].as_str().and_then(|s| self.decode(s))
        } else {
            None
        };
        Ok(json!({"exit":result["exit"], "stderr":"", "stdout":serde_json::to_string(&listing)?}))
    }
}

/// The verified parent is supplied by the mount, never by a CLI option.
/// Direct config.list and other consumers retain their native CLI contract.
pub(crate) async fn projection(
    ctx: &BackendContext<'_>, method: &str, args: &Value,
) -> Result<Option<Section>, RuntimeError> {
    if method != METHOD { return Ok(None) }
    let Some(parent) = ctx.caller.parent_operation_id() else { return Ok(None) };
    let context = ctx.runtime.execution_context(ctx.caller, PLUGIN_NAME, METHOD, ctx.operation_id)?;
    let parent = ctx.runtime.tracker().get_execution(&context, parent).await
        .ok_or_else(|| RuntimeError::denied("scoped config request lost its parent"))?;
    if parent.context.tool_name != "agents.list_agents" { return Ok(None) }
    if parent.status != op_execution_tracker::ExecutionStatus::Running {
        return Err(RuntimeError::denied("inventory no longer running"));
    }
    ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "list_agents").await?;
    MAPS.into_iter().find(|map| map.args() == *args).map(Some).ok_or_else(unsupported)
}

async fn read_map(ctx: &BackendContext<'_>, map: Section, generation: u64) -> Result<Listing, RuntimeError> {
    if GENERATION.load(Ordering::SeqCst) != generation { return Err(changed()) }
    let mut caller = ctx.caller.for_background();
    caller.set_parent_operation_id(ctx.operation_id);
    let operation = Uuid::new_v4();
    let completed = ctx.await_mounted_callback(ctx.runtime.invoke_container_bound(
        &caller, PLUGIN_NAME, METHOD, map.args(), operation,
    )).await??;
    if GENERATION.load(Ordering::SeqCst) != generation { return Err(changed()) }
    completed.receipt.validate_attribution(PLUGIN_NAME, METHOD).map_err(RuntimeError::before_effect)?;
    if completed.receipt.operation_id != operation.to_string() || completed.receipt.result != completed.result
        || ctx.runtime.grounded_outcome(&completed).await? != GroundedOutcome::Succeeded
    {
        return Err(RuntimeError::review("inventory has no matching successful mounted receipt"));
    }
    serde_json::from_str::<Option<Listing>>(completed.result["stdout"].as_str().ok_or_else(unsupported)?)
        .map_err(|_| unsupported())?.ok_or_else(unsupported)
}

pub(super) async fn list(ctx: &BackendContext<'_>, input: PageInput) -> Result<BackendOutcome, RuntimeError> {
    let (outcome_kind, reason) = match snapshot(ctx, input).await {
        Ok(page) => return Ok(outcome(ctx, serde_json::to_value(page)?)),
        Err(error) if error.is_unsupported() => (MethodOutcome::Unavailable,
            "unsupported: no complete, unambiguous sealed threetched inventory"),
        Err(error) if error.is_review() => (MethodOutcome::NeedsReview,
            "inventory snapshot, cursor or operation evidence changed"),
        Err(error) => return Err(error),
    };
    Ok(outcome(ctx, serde_json::to_value(AgentPage {
        agents: Vec::new(), inventory: None, next_after: None, truncated: false,
        outcome: outcome_kind, reason: Some(reason.into()),
    })?))
}

async fn snapshot(ctx: &BackendContext<'_>, input: PageInput) -> Result<AgentPage, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    if !ctx.caller.direct_user_action() || crate::runtime::subsidiary::resolve(ctx).await?.is_some() {
        return Err(RuntimeError::denied("inventory requires direct, unrestricted profile discovery"));
    }
    if !ctx.runtime.catalog().plugin(PLUGIN_NAME).is_some_and(|p| p.methods.iter().any(|m| m.name == METHOD)) {
        return Err(unsupported());
    }
    ctx.runtime.authorize_mounted_method(ctx.caller, PLUGIN_NAME, METHOD).await?;
    let schema_hash = {
        let (pin, method) = ctx.runtime.pinned_method_document(PLUGIN_NAME, METHOD)?;
        if method.args.get("properties").and_then(|fields| fields.get("--filter")).is_none() {
            return Err(unsupported());
        }
        let surface = pin.schema.example.as_ref().and_then(|state| state.get("surface")).ok_or_else(unsupported)?;
        let version = surface.get("version").and_then(|v| v.as_str()).ok_or_else(unsupported)?;
        if version.rsplit_once(' ').map(|(_, v)| v) != Some("0.8.4") { return Err(unsupported()) }
        let raw = surface.get("config_schema").and_then(|s| s.as_str()).ok_or_else(unsupported)?;
        let schema = serde_json::from_str::<Value>(raw).map_err(|_| unsupported())?;
        for map in MAPS {
            if !map.supported(&schema) { return Err(unsupported()) }
            crate::method_contract_admission::validate_admitted_arguments(&method, &map.args()).map_err(|_| unsupported())?;
        }
        pin.schema_hash
    };
    // Bracket the runtime observation with identical agent and risk views.
    // Detect out-of-band projection drift as well as serialized bridge writes.
    // There is no retry or cross-request snapshot/cache.
    let generation = GENERATION.load(Ordering::SeqCst);
    let agents = read_map(ctx, Section::Agents, generation).await?;
    let risk = read_map(ctx, Section::Risk, generation).await?;
    let runtime = read_map(ctx, Section::Runtime, generation).await?;
    if read_map(ctx, Section::Risk, generation).await? != risk
        || read_map(ctx, Section::Agents, generation).await? != agents
    {
        return Err(changed());
    }
    ctx.runtime.authorize_mounted_method(ctx.caller, PLUGIN_NAME, METHOD).await?;
    if crate::runtime::subsidiary::resolve(ctx).await?.is_some()
        || ctx.runtime.pinned_method(PLUGIN_NAME, METHOD)?.0.schema_hash != schema_hash
        || GENERATION.load(Ordering::SeqCst) != generation
    {
        return Err(changed());
    }
    let revision = recipes::digest(&(SOURCE, schema_hash, &agents, &risk, &runtime))
        .map_err(RuntimeError::before_effect)?;
    let mut visible = Vec::with_capacity(agents.len() + risk.len() + runtime.len());
    for (map, rows) in MAPS.into_iter().zip([agents, risk, runtime]) {
        for (alias, row) in rows {
            visible.push(ImportedEntry {
                source_id: SOURCE.into(), source_revision: revision.clone(), kind: map.kind().into(), alias,
                enabled: row.enabled, reachable: row.reachable, assignments: row.assignments, unsupported_reason: None,
            });
        }
    }
    let entries: Vec<_> = visible.iter().map(|entry| {
        // Profiles are metadata only. The stock autonomous adapter has no
        // exclusive native mediation for recursive tool attempts.
        let unsupported_reason = match entry.kind.as_str() {
            "risk_profile" | "runtime_profile" => None,
            "agent" => Some("external execution lacks exclusive native tool mediation".into()),
            _ => Some("unsupported external metadata kind".into()),
        };
        ImportedEntry { unsupported_reason, ..entry.clone() }
    }).collect();
    reconcile_import(&visible, &entries).map_err(RuntimeError::before_effect)?;
    let total = entries.len();
    let start = match input.after {
        Some(cursor) => cursor.strip_prefix(&revision).and_then(|tail| tail.strip_prefix(':'))
            .and_then(|index| index.parse::<usize>().ok()).filter(|n| *n < total).ok_or_else(changed)?,
        None => 0,
    };
    let end = (start + usize::from(input.limit)).min(total);
    let truncated = end < total;
    let page = AgentPage {
        agents: Vec::new(), truncated, next_after: truncated.then(|| format!("{revision}:{end}")),
        outcome: MethodOutcome::Available, reason: None,
        inventory: Some(ExternalInventory {
            source_id: SOURCE.into(), source_revision: revision, total: total as u64,
            entries: entries.into_iter().skip(start).take(end - start).collect(),
        }),
    };
    Ok(page)
}
