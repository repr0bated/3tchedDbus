//! Catalog names select a pinned seed and typed intent, never an identity.
use super::{
    BackendContext, CatalogAgentMethod, CatalogRequestOutput, DESIGN_SPECIALTY, RuntimeError,
    admit_agent, cognitive_agents, nested, selected_context,
};
use crate::runtime_execution_delegation::{resolve_binding, resolve_role_binding};
use anyhow::{Context, anyhow};
use op_agents::{
    agent::{WorkstackLifecycle, WorkstackRecord, WorkstackResult},
    execution_plan::{CatalogExecutionPlan, plan_catalog_execution},
    orchestration::{MethodOutcome, RequestedOperation, RunSummary, SubmitIntentInput},
    recipes::{self, ExecutorDelegationRole, IntentSpec},
};
use op_plugins::state_plugins::{
    cognitive::{SpecialistInput, SpecialistOutput, SpecialistPersona},
    execution_delegation::{CanonicalExecutorRole, ResolveExecutorInput},
};
use serde::Deserialize;
use serde_json::{Value, json};

const BUILDER: CanonicalExecutorRole = CanonicalExecutorRole::Builder;

async fn role(ctx: &BackendContext<'_>) -> Result<ExecutorDelegationRole, RuntimeError> {
    let binding = resolve_role_binding(ctx.runtime, ctx.caller, BUILDER).await?;
    let role = binding.role;
    role.validate(chrono::Utc::now().timestamp_millis()).map_err(RuntimeError::before_effect)?;
    if !role.disclose_result || role.resource_prefixes.iter().any(|root| root == "/") {
        return Err(RuntimeError::denied("catalog request requires a scoped, disclosing role"));
    }
    Ok(role)
}

/// The supplied path is a selector within the committed clone, not a way
/// to switch projects. Advisory paths are context, not commands or reads.
fn in_scope(path: &str, resources: &[String]) -> bool {
    recipes::validate_resource_selector(path).is_ok()
        && resources.iter().any(|root| root != "/" && std::path::Path::new(path).starts_with(root))
}

fn compiled_plan(agent: &CatalogAgentMethod, args: &Value, resources: &[String])
    -> Result<CatalogExecutionPlan, RuntimeError>
{
    crate::method_contract_admission::validate_admitted_arguments(&agent.declaration, args)
        .map_err(RuntimeError::before_effect)?;
    let executor = op_agents::unified::GLOBAL_REGISTRY.get(&agent.agent_type)
        .ok_or_else(|| RuntimeError::unsupported("catalog executor unavailable"))?;
    // Never pass through inline programs, caller-supplied argv, package
    // installation or an npx invocation that could fetch its dependencies.
    match (executor.id(), agent.operation.as_str()) {
        ("rust-executor", "build" | "check" | "test" | "clippy" | "format")
        | ("go-executor", "build" | "test" | "vet" | "fmt")
        | ("python-executor", "lint" | "format" | "typecheck") => {}
        ("python-executor", "test") if args.get("args").is_none_or(|v| v.as_array().is_some_and(Vec::is_empty)) => {}
        _ => return Err(RuntimeError::unsupported("operation has no approved clone-local builder plan")),
    }
    let mut plan = plan_catalog_execution(executor.id(), &agent.operation, args)
        .map_err(RuntimeError::before_effect)?;
    if !in_scope(&plan.resource, resources) {
        return Err(RuntimeError::denied("catalog path outside the bound clone"));
    }
    let profile = executor.security_profile().context("missing execution security profile")?;
    let policy = profile.operations.iter().find(|rule| rule.name == agent.operation);
    if profile.config.requires_root || profile.config.requires_approval
        || policy.is_some_and(|rule| rule.requires_approval)
        || (!profile.operations.is_empty() && policy.is_none())
        || !profile.can_read_path(std::path::Path::new(&plan.resource))
        || ((matches!(agent.operation.as_str(), "format" | "fmt") || args["fix"] == true)
            && !profile.can_write_path(std::path::Path::new(&plan.resource)))
    {
        return Err(RuntimeError::denied("execution profile does not authorize this catalog plan"));
    }
    plan.timeout_secs = plan.timeout_secs.min(profile.config.timeout_secs);
    if let Some(timeout) = policy.and_then(|rule| rule.timeout_secs) {
        plan.timeout_secs = plan.timeout_secs.min(timeout);
    }
    if plan.working_directory.is_none() {
        // Python tools receive a file or directory as their explicit target.
        // Their process still starts inside this exact authorized clone.
        let root = resources.iter().find(|r| std::path::Path::new(&plan.resource).starts_with(r))
            .context("catalog resource has no bound root")?;
        if !profile.can_read_path(std::path::Path::new(root)) {
            return Err(RuntimeError::denied("catalog path outside executor security profile"));
        }
        plan.working_directory = Some(root.clone());
    }
    Ok(plan)
}

/// Rebuilt at admission and again before dispatch. A caller of agents itself
/// cannot use the catalog shape to skip the original method's authority.
pub(crate) async fn catalog_execution_plan(
    ctx: &BackendContext<'_>, intent: &IntentSpec, args: &Value,
) -> Result<CatalogExecutionPlan, RuntimeError> {
    let method_name = args["catalog_method"].as_str()
        .filter(|_| args.as_object().is_some_and(|map| map.len() == 3 && map.contains_key("arguments")))
        .ok_or_else(|| RuntimeError::denied("expected only a method, pin and typed inputs"))?;
    let agent = cognitive_agents::method_by_name(method_name)
        .filter(|m| m.category == "execution")
        .ok_or_else(|| RuntimeError::denied("expected a sealed execution intent"))?;
    let seed = recipes::native_seed(&agent.agent_type).map_err(RuntimeError::before_effect)?;
    let context = selected_context(ctx).await?;
    if intent.read_only || intent.source_refs != seed.source_refs
        || context.project_id.as_deref().is_some_and(|p| p != intent.project_id)
    {
        return Err(RuntimeError::denied("catalog operation lost its seed or project"));
    }
    admit_agent(ctx, &context, agent).await?;
    ctx.runtime.authorize_nested(ctx.caller, "cognitive", method_name).await?;
    let (pin, _) = ctx.runtime.pinned_method("cognitive", method_name)?;
    if args["schema_hash"].as_str() != Some(pin.schema_hash.as_str()) {
        return Err(RuntimeError::denied("catalog operation pin changed"));
    }
    compiled_plan(agent, &args["arguments"], &intent.resources)
}

fn base_request(
    role: &ExecutorDelegationRole, goal: String, evidence: String, read_only: bool,
    seed: Option<&str>, operation: Option<RequestedOperation>,
) -> Result<SubmitIntentInput, RuntimeError> {
    let now = chrono::Utc::now().timestamp_millis();
    let mut budget = role.budget.clone();
    budget.deadline_unix_ms = budget.deadline_unix_ms.min(now.saturating_add(300_000));
    if !read_only && (role.resource_prefixes.is_empty() || budget.max_tool_calls == 0 || role.read_only) {
        return Err(RuntimeError::denied("an effect requires an approved clone and tool budget"));
    }
    if read_only {
        let inference = role.inference.as_ref().filter(|_| role.judgment.is_some())
            .ok_or_else(|| RuntimeError::review("no bounded inference provider is bound for this advice"))?;
        if inference.spend_quote_microunits > budget.max_cost_microunits
            || inference.token_quote > budget.max_output_tokens
        {
            return Err(RuntimeError::review("the bound inference quote exceeds the request budget"));
        }
    }
    let seed = seed.map(recipes::native_seed).transpose().map_err(RuntimeError::before_effect)?;
    let intent = IntentSpec {
        goal, desired_output_contract: if read_only {
            json!({"type":"object","properties":{"answer":{"type":"string","minLength":1}},"required":["answer"]})
        } else { json!({"type":"object"}) },
        success_evidence: vec![evidence], project_id: role.project_id.clone(),
        resources: role.resource_prefixes.clone(), read_only,
        constraints: Vec::new(), dependencies: Vec::new(), budget,
        source_refs: seed.map(|s| s.source_refs.clone()).unwrap_or_default(),
    };
    op_agents::judgment::validate_intent(&intent, now).map_err(RuntimeError::before_effect)?;
    Ok(SubmitIntentInput {
        agent_id: Some(BUILDER.as_str().into()), component_id: None, intent,
        operation, text_ref: None, coordination: None, workflow_node: None,
    })
}

fn advice_goal(name: &str, operation: &str, args: &Value) -> Result<String, RuntimeError> {
    let question = args["question"].as_str().filter(|s| !s.trim().is_empty())
        .ok_or_else(|| RuntimeError::denied("specialist question required"))?;
    let mut goal = format!("{name}.{operation}: {question}");
    for key in ["path", "context"] {
        if let Some(value) = args[key].as_str() {
            goal.push_str(&format!("\n{key}: {value}"));
        }
    }
    Ok(goal)
}

pub(super) async fn build_catalog_submit(
    ctx: &BackendContext<'_>, agent: &CatalogAgentMethod, args: &Value,
) -> Result<SubmitIntentInput, RuntimeError> {
    let context = selected_context(ctx).await?;
    admit_agent(ctx, &context, agent).await?;
    let method = &agent.declaration.name;
    ctx.runtime.authorize_nested(ctx.caller, "cognitive", method).await?;
    let (pin, declaration) = ctx.runtime.pinned_method("cognitive", method)?;
    let role = role(ctx).await?;
    if context.project_id.as_deref().is_some_and(|p| p != role.project_id) {
        return Err(RuntimeError::denied("catalog project differs from the selected project"));
    }
    if agent.category == "persona" {
        crate::method_contract_admission::validate_admitted_arguments(&declaration, args)
            .map_err(RuntimeError::before_effect)?;
    }
    let name = &agent.agent_type;
    let op = &agent.operation;
    let (goal, evidence, operation) = match agent.category.as_str() {
        "persona" => (advice_goal(name, op, args)?, format!("specialist:{op}"), None),
        "execution" => {
            let plan = compiled_plan(agent, args, &role.resource_prefixes)?;
            (format!("{name}.{op}: {}", plan.resource), "identity_sled.execute_in_owned_container".into(),
                Some(RequestedOperation {
                    plugin_id: "identity_sled".into(), method: "execute_in_owned_container".into(),
                    arguments: json!({"catalog_method":method,"schema_hash":pin.schema_hash,"arguments":args}),
                }))
        }
        "orchestration" if matches!(op.as_str(), "run" | "run_workflow" | "validate") => {
            (format!("{name}.{op}: {args}"), "workflow_terminal".into(), Some(RequestedOperation {
                plugin_id: "workflows".into(), method: "run_workflow".into(), arguments: args.clone(),
            }))
        }
        _ => return Err(RuntimeError::unsupported("not a catalog request")),
    };
    let request = base_request(&role, goal, evidence, operation.is_none(), Some(name), operation)?;
    if agent.category == "execution" {
        // Do not publish a workflow with a command that the role cannot
        // execute. The controller checks again at acceptance and dispatch.
        let intent = &request.intent;
        let resolved = resolve_binding(ctx.runtime, ctx.caller, &ResolveExecutorInput {
            role: BUILDER, plugin_id: "identity_sled".into(), method: "execute_in_owned_container".into(),
            project_id: intent.project_id.clone(), resources: intent.resources.clone(),
            read_only: intent.read_only, budget: intent.budget.clone(),
        }).await?;
        if resolved.binding.revision != role.version {
            return Err(RuntimeError::denied("builder binding changed during catalog admission"));
        }
    }
    Ok(request)
}

pub(super) async fn specialist(ctx: &BackendContext<'_>, args: &Value) -> Result<Value, RuntimeError> {
    let input = SpecialistInput::deserialize(args)?;
    if input.domain_hints.iter().any(|h| h == DESIGN_SPECIALTY) {
        return Err(RuntimeError::denied("design belongs to the identity's own chatbot"));
    }
    let context = selected_context(ctx).await?;
    let role = role(ctx).await?;
    if context.project_id.as_deref().is_some_and(|p| p != role.project_id) {
        return Err(RuntimeError::denied("specialist requires the selected project"));
    }
    let operation = serde_json::to_value(input.operation)?;
    let operation = operation.as_str().context("invalid advisory operation")?;
    let seed = input.domain_hints.iter().find(|id| op_agents::unified::GLOBAL_REGISTRY.get(id).is_some());
    if context.mode == super::ChatMode::Project && seed.is_some_and(|id| !context.allowed_agents.contains(id)) {
        return Err(RuntimeError::denied("selected project excludes that expertise"));
    }
    let mut goal = advice_goal("specialist", operation, args)?;
    if !input.domain_hints.is_empty() {
        goal.push_str(&format!("\nDomains: {}", input.domain_hints.join(", ")));
    }
    let mut request = base_request(&role, goal, format!("specialist:{operation}"), true,
        seed.map(String::as_str), None)?;
    if let Some(path) = input.path.as_deref() {
        let relative = role.resource_prefixes.iter().find_map(|root| path.strip_prefix(root.as_str())
            .and_then(|path| path.strip_prefix('/'))).unwrap_or(path);
        if let Some(name) = relative.strip_prefix("crates/").and_then(|path| path.split('/').next())
            .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
        {
            request.component_id = Some(format!("crate:{name}"));
            request.agent_id = None;
        }
    }
    submit(ctx, "specialist", operation, request).await
}

pub(super) async fn submit_catalog(
    ctx: &BackendContext<'_>, agent: &CatalogAgentMethod, request: SubmitIntentInput,
) -> Result<Value, RuntimeError> {
    if matches!(agent.operation.as_str(), "validate" | "list" | "list_steps") {
        return Err(RuntimeError::denied("read-only projection cannot start a workstack"));
    }
    admit_agent(ctx, &selected_context(ctx).await?, agent).await?;
    submit(ctx, &agent.agent_type, &agent.operation, request).await
}

async fn submit(
    ctx: &BackendContext<'_>, name: &str, operation: &str, mut request: SubmitIntentInput,
) -> Result<Value, RuntimeError> {
    if request.operation.is_none() && request.component_id.is_none() && request.intent.read_only {
        // Merely using an exact seed must not demand a clone or shell grant.
        request.intent.resources.clear();
    }
    let before = role(ctx).await?;
    before.permits_intent(&ctx.caller.principal_id, &request.intent, chrono::Utc::now().timestamp_millis())
        .map_err(RuntimeError::before_effect)?;
    let context = selected_context(ctx).await?;
    if context.project_id.as_deref().is_some_and(|id| id != request.intent.project_id) {
        return Err(RuntimeError::denied("request no longer matches the selected project"));
    }
    let answer_requested = request.operation.is_none();
    let summary = nested(ctx, "agents", "submit_request", serde_json::to_value(&request)?).await?;
    let summary: RunSummary = serde_json::from_value(summary).map_err(|error| RuntimeError::unknown(error.into()))?;
    if summary.requestor_principal_id != ctx.caller.principal_id
        || summary.requestor_session_id != ctx.caller.session_id
        || context != selected_context(ctx).await? || before.version != role(ctx).await?.version
    {
        return Err(RuntimeError::unknown(anyhow!("catalog request authority changed")));
    }
    let output = CatalogRequestOutput {
        agent_type: name.into(), operation: operation.into(), workstack_id: summary.workstack_id,
        lifecycle: summary.lifecycle, outcome: summary.outcome, evidence: summary.evidence,
        receipt_refs: Vec::new(), specialist: None,
    };
    Ok(serde_json::to_value(project_result(
        output, &request.intent, before, answer_requested, summary.lead_agent_id, summary.result,
    )?)?)
}

/// Recheck disclosure for a previously accepted child. Never submit the intent
/// again or retrieve a private answer through a second provider call.
pub(crate) async fn project_catalog_child(
    ctx: &BackendContext<'_>, agent: &CatalogAgentMethod, child: WorkstackRecord,
) -> Result<CatalogRequestOutput, RuntimeError> {
    let context = selected_context(ctx).await?;
    admit_agent(ctx, &context, agent).await?;
    ctx.runtime.authorize_nested(ctx.caller, "cognitive", &agent.declaration.name).await?;
    let binding = role(ctx).await?;
    let seed = recipes::native_seed(&agent.agent_type).map_err(RuntimeError::before_effect)?;
    if child.requestor_principal_id != ctx.caller.principal_id
        || child.requestor_session_id != ctx.caller.session_id
        || child.root_id != child.workstack_id || child.intent.source_refs != seed.source_refs
        || context.project_id.as_ref().is_some_and(|p| p != &child.intent.project_id)
    {
        return Err(RuntimeError::denied("catalog child scope changed"));
    }
    binding.permits_intent(&ctx.caller.principal_id, &child.intent, chrono::Utc::now().timestamp_millis())
        .map_err(RuntimeError::before_effect)?;
    let output = CatalogRequestOutput {
        agent_type: agent.agent_type.clone(), operation: agent.operation.clone(),
        workstack_id: child.workstack_id, lifecycle: child.lifecycle,
        outcome: Some(MethodOutcome::Available), evidence: child.evidence,
        receipt_refs: Vec::new(), specialist: None,
    };
    project_result(output, &child.intent, binding, agent.category == "persona", child.lead_agent_id, child.result)
}

fn project_result(
    mut output: CatalogRequestOutput, intent: &IntentSpec, before: ExecutorDelegationRole,
    answer_requested: bool, lead: Option<String>, result: Option<WorkstackResult>,
) -> Result<CatalogRequestOutput, RuntimeError> {
    if let Some(result) = result {
        output.receipt_refs = result.receipt_refs;
        if answer_requested && result.outcome == "answered" && !result.summary.trim().is_empty()
            && output.lifecycle == WorkstackLifecycle::Satisfied && output.outcome == Some(MethodOutcome::Available)
            && let Some(inference) = before.inference
            && let Some(lead) = lead
        {
            let kind = format!("{}.{}", inference.operation.plugin_id, inference.operation.method);
            if output.receipt_refs.is_empty() || !output.receipt_refs.iter().all(|id| output.evidence.iter()
                .any(|e| e.kind == kind && e.satisfied && &e.reference == id && e.digest.is_some()))
            {
                return Err(RuntimeError::unknown(anyhow!("answer lacks its attributed provider receipt")));
            }
            let mut persona = SpecialistPersona { name: lead, domains: Vec::new(), piece_ids: Vec::new(), sources: Vec::new() };
            for source in &intent.source_refs {
                if let Some(id) = source.source_id.strip_prefix("native:registry:") {
                    persona.domains.push(id.into());
                    if let Some(piece) = recipes::native_seed(id)?.piece_refs.first() {
                        persona.piece_ids.push(piece.piece_id.clone());
                    }
                }
                persona.sources.push(source.source_id.clone());
            }
            output.specialist = Some(SpecialistOutput {
                answer: result.summary, persona, context_used: 0,
                provider: inference.operation.plugin_id, model: inference.profile.model,
            });
            if !output.terminal_success() {
                return Err(RuntimeError::unknown(anyhow!("conflicting advisory evidence")));
            }
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_clone_and_typed_plan_are_both_required() {
        let rust = cognitive_agents::catalog_agent_method("rust-executor", "build").unwrap();
        let roots = ["/srv/git/owned".into()];
        let path = "/srv/git/owned/crates/lib";
        let plan = compiled_plan(rust, &json!({"path":path,"release":true}), &roots).unwrap();
        assert_eq!(plan.command, ["cargo", "build", "--release"]);
        assert_eq!(plan.working_directory.as_deref(), Some(path));
        for input in [
            json!({"path":"/srv/git/owned-other"}), json!({"path":"/srv/git/owned/../other"}),
            json!({"path":path,"command":["cargo","run"]}), json!({"path":path,"cwd":"/"}),
        ] {
            assert!(compiled_plan(rust, &input, &roots).is_err());
        }
        let pytest = cognitive_agents::catalog_agent_method("python-executor", "test").unwrap();
        let plan = compiled_plan(pytest, &json!({"path":path}), &roots).unwrap();
        assert_eq!(plan.working_directory.as_deref(), Some(roots[0].as_str()));
        assert!(compiled_plan(pytest, &json!({"path":path,"args":["-p","user_plugin"]}), &roots)
            .unwrap_err().is_unsupported());
    }
}
