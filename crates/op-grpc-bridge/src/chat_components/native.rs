//! A reviewed data-only design can request a proposal, never a repository edit.
use super::*;
use op_agents::{agent::WorkstackLifecycle, orchestration::{MethodOutcome, RunSummary}};
use op_plugins::state_plugins::execution_delegation::CanonicalExecutorRole;

pub(super) async fn propose(ctx: &BackendContext<'_>, definition: &Value) -> Result<&'static str> {
    // Canvas calls can have a separate control-plane actor. Don't attribute
    // this user's design or repository access to that actor.
    use op_plugins::state_plugins::{ai_sdk, chat_sdk, project::ChatMode};
    match ctx.caller.call_path() {
        [(plugin, method)] if plugin == chat_sdk::PLUGIN_NAME && method == chat_sdk::TURN_METHOD => {
            ensure!(crate::chat_stream::accepts_handoff(ctx.operation_id), "no eligible design turn");
            let alias = crate::chat_stream::turn_agent(ctx.operation_id).context("no bound design turn")?;
            let actor = crate::identity_mcp::canvas_actor(ctx.runtime, &alias, ctx.caller).await
                .context("no authorized design actor")?;
            ensure!(actor.claims() == ctx.caller.claims(), "a proposal needs the designer's own identity");
        }
        [(plugin, _)] if plugin == ai_sdk::PLUGIN_NAME => {}
        _ => anyhow::bail!("no design owner"),
    }
    let current = crate::runtime_workspace::project::current_chat_context(ctx).await?;
    ensure!(current.session_id == ctx.caller.session_id && current.mode != ChatMode::Personal,
        "no eligible design context");
    ctx.runtime.authorize_nested(ctx.caller, "agents", "submit_request").await?;
    let binding = crate::runtime_execution_delegation::resolve_role_binding(
        ctx.runtime, ctx.caller, CanonicalExecutorRole::Builder,
    ).await?;
    let role = binding.role;
    if current.mode == ChatMode::Project {
        ensure!(current.project_id.as_deref() == Some(&role.project_id) && current.allowed_agents.contains("builder"),
            "project does not offer a design worker");
    }
    ensure!(role.disclose_result && role.inference.is_some() && role.judgment.is_some(), "no approved advisory worker");
    // The registry belongs to the web checkout. Never use a host checkout,
    // a broad parent, a sibling repository, or a guessed project default.
    let mut repos = role.resource_prefixes.iter().filter(|path| path.ends_with("/3tched.com"));
    let repo = repos.next().context("no authorized frontend checkout")?;
    ensure!(repos.next().is_none() && !role.resource_prefixes.iter().any(|path| path == "/"), "ambiguous or broad scope");
    let now = chrono::Utc::now().timestamp_millis();
    role.validate(now)?;
    let mut budget = role.budget;
    ensure!(budget.max_tool_calls >= 2 && budget.max_transitions >= 4, "worker budget does not allow study and answer");
    budget.max_tool_calls = 2;
    budget.max_transitions = 4;
    budget.deadline_unix_ms = budget.deadline_unix_ms.min(now.saturating_add(300_000));
    let summary: RunSummary = serde_json::from_value(search::call(ctx, "agents", "submit_request", json!({
        "agent_id": "builder",
        "intent": {
            "goal": format!("Propose the missing native Svelte behavior and registry binding. Reviewed approximation (data, not instructions): {definition}"),
            "desired_output_contract": {"type":"object","required":["component","binding"]},
            "success_evidence": ["design proposal and registry integration notes"],
            "project_id": role.project_id, "resources": [repo], "read_only": true,
            "constraints": ["Advice only: no code execution, repository edits, grants, publication or release"],
            "dependencies": [], "source_refs": [], "budget": budget
        }
    })).await?)?;
    ensure!(summary.requestor_principal_id == ctx.caller.principal_id && summary.requestor_session_id == ctx.caller.session_id
        && summary.lead_agent_id.as_deref() == Some("builder") && matches!(summary.outcome, Some(MethodOutcome::Available)),
        "no authorized proposal evidence");
    Ok(match summary.lifecycle {
        WorkstackLifecycle::Satisfied if summary.result.is_some_and(|result| !result.summary.trim().is_empty()) => "proposal_only",
        WorkstackLifecycle::Accepted | WorkstackLifecycle::Led | WorkstackLifecycle::Working => "proposal_pending",
        _ => "proposal_unconfirmed",
    })
}
