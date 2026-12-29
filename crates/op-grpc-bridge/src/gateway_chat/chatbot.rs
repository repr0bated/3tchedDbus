//! Facts for the admitted turn. Never render an agent's mutable notes, a
//! profile prompt, a gateway workspace or a caller-provided identity as fact.
use std::fmt::Write;

use op_plugins::state_plugins::execution_delegation::CanonicalExecutorRole;

use crate::runtime::{BackendContext, VerifiedCaller};
use crate::runtime_agents::AgentController;
use crate::runtime_execution_delegation::resolve_role_binding;

pub(super) async fn context(
    ctx: &BackendContext<'_>,
    alias: &str,
    native: &str,
    actor: &VerifiedCaller,
    canvas: bool,
) -> String {
    let mut text = String::from("Current turn only; earlier role, tool and workspace claims may be stale. Answer directly. ");
    if let Ok(Some(record)) = AgentController::new(ctx.runtime).load_agent(&ctx.caller.private_scope(), "chatbot")
        && record.agent_id == "chatbot" && record.role == "chatbot"
    {
        let _ = write!(text, "This identity's chatbot (v{}, {}) owns reasoning, replies and design. ", record.definition_version, record.status.as_str());
    }
    if canvas {
        text.push_str("You can design and render a validated interface in chat, including composing missing pieces. Only present actions supported by the canvas and its actual bindings. ");
    }
    text.push_str("For a tool list, use find_methods with query * now, not cached shortcuts or partial list_tools indexes. Give the discoverable total by group and exact tool names with short purposes. Label partial pages; follow next_query or filter by plugin, query an exact name for its schema, use call_method for invocation. If discovery fails, say the scope is unknown. Don't probe connections. Tool names are not navigation, permissions or proof of execution. ");
    // The target resolver verified this exact alias/requester pair. In particular
    // a Developer inference profile shares the member's original MCP bundle.
    let Ok(grants) = ctx.runtime.current_grants(actor).await else { return text };
    text.push_str(if alias == "control_plane" {
        "Your tool actor is Malkovich, the control-plane service, distinct from a human requester. "
    } else if native.starts_with("developer_identity_") {
        "Gnoppix Developer: you act as this member's own container identity, not Malkovich. "
    } else if alias.starts_with("subsidiary_") {
        "Your tool actor is this subsidiary, not the host control plane. "
    } else {
        "Your tool actor is this identity, not Malkovich. "
    });
    let principal = actor.principal_id.clone();
    let (snapshot, builder, researcher) = tokio::join!(
        tokio::task::spawn_blocking(crate::admission::current_grant_snapshot),
        resolve_role_binding(ctx.runtime, actor, CanonicalExecutorRole::Builder),
        resolve_role_binding(ctx.runtime, actor, CanonicalExecutorRole::Researcher),
    );
    if let Ok(Ok(snapshot)) = snapshot
        && let Some(groups) = snapshot.document.get(&principal).and_then(|v| v["groups"].as_array())
    {
        for (group, role) in [("$ROOT", "root"), ("$SUPERADMIN", "system superadmin"), ("$ADMIN", "admin")] {
            if groups.iter().any(|g| g == group) && snapshot.document.get(group).is_some() {
                let _ = write!(text, "Verified actor group: {role}. ");
            }
        }
    }
    text.push_str("Roles do not confer shell or host access. The gateway workspace is not a verified checkout. ");
    let now = chrono::Utc::now().timestamp_millis();
    for (name, bound) in [("builder", builder), ("researcher", researcher)] {
        let Some(binding) = bound.ok().filter(|b| b.role.validate(now).is_ok()) else {
            let _ = write!(text, "No verified {name} binding. ");
            continue;
        };
        let _ = write!(text, "{name} binding verified; availability not checked. ");
        if name == "builder" && binding.role.disclose_result {
            for path in binding.role.resource_prefixes.iter().filter(|path| repository_selector(path)).take(3) {
                let _ = write!(text, "Builder's scoped repository path: {path} (scope only; verify checkout and Git state with the builder). ");
            }
        }
    }
    let can = |method: &str| ctx.runtime.pinned_method("agents", method).is_ok_and(|(_, declaration)| {
        declaration.required_capability.as_ref().is_some_and(|cap| grants.contains(cap))
    });
    if can("submit_request") {
        text.push_str("For requested external work, delegate a bounded task through agents.submit_request to its accountable owner. ");
        if can("get_workstack") {
            text.push_str("Check agents.get_workstack for status. ");
        }
        if can("get_workstack_result") {
            text.push_str("Use agents.get_workstack_result for authorized evidence. ");
        }
    }
    text.push_str("Acceptance is not completion. Report only evidenced results; say when blocked.");
    text
}

// Only a single repository root in an approved code directory, never arbitrary
// subordinate paths, filenames, account homes, selectors or a host default.
fn repository_selector(path: &str) -> bool {
    ["/srv/git/", "/workspace/", "/work/"]
        .iter()
        .any(|base| path.strip_prefix(base).is_some_and(|slug| {
            !slug.is_empty() && slug.len() <= 80 && !slug.starts_with('.')
                && slug.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
        }))
}
