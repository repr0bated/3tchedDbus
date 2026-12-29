//! Translate an admitted fixed catalog request into an immutable graph. Only
//! WorkflowController leases phases; every phase is a distinct agent request.
use super::{admit_agent, build_catalog_submit, nested, selected_context, submit_catalog};
use crate::runtime::{BackendContext, RuntimeError};
use anyhow::{Context, ensure};
use op_agents::{object_graph as og, orchestration::SubmitIntentInput};
use op_plugins::state_plugins::{
    cognitive_agents::{self, AgentWorkflowStep, CatalogAgentMethod, CatalogWorkflowInput},
    workflows_plugin::{NodeDiscoveryOutput, WorkflowGraphOutput, WorkflowMethodOutcome, WorkflowValidationOutput},
};
use serde_json::{Value, json};

struct Phase {
    target: &'static CatalogAgentMethod,
    arguments: Value,
    policy: og::CatalogStage,
}

fn phase(
    step: &AgentWorkflowStep,
    allowed: &[String],
    context: Option<&str>,
    has_predecessor: bool,
) -> anyhow::Result<Phase> {
    let target = cognitive_agents::catalog_agent_method(&step.agent_type, &step.operation)
        .context("workflow child has no sealed catalog declaration")?;
    ensure!(target.agent_type == step.agent_type && target.operation == step.operation,
        "workflow requires an exact catalog operation");
    ensure!(matches!(target.category.as_str(), "execution" | "persona"),
        "nested orchestration is not permitted");
    ensure!(allowed.contains(&target.agent_type), "orchestration does not allow this child agent");
    let expected = match step.condition.as_deref() {
        None | Some("expect_success") => og::ExpectedOutcome::Success,
        Some("expect_failure") => og::ExpectedOutcome::Failure,
        _ => anyhow::bail!("unsupported workflow condition"),
    };
    let schema = serde_json::to_value(&target.declaration.args)?;
    let fields = schema["properties"].as_object().context("missing catalog input fields")?;
    let mut arguments = step.arguments.clone();
    let object = arguments.as_object_mut().context("workflow arguments must be an object")?;
    if fields.contains_key("question") && !object.contains_key("question")
        && let Some(query) = object.remove("query")
    {
        object.insert("question".into(), query);
    }
    let inherit = fields.contains_key("context") && !object.contains_key("context");
    if inherit && let Some(text) = context.filter(|text| !text.is_empty()) {
        object.insert("context".into(), text.into());
    }
    crate::method_contract_admission::validate_admitted_arguments(&target.declaration, &arguments)?;
    Ok(Phase {
        target,
        arguments,
        policy: og::CatalogStage {
            method: target.declaration.name.clone(),
            expected,
            previous_context: inherit && has_predecessor,
        },
    })
}

fn bind_child(
    parent: &SubmitIntentInput,
    mut request: SubmitIntentInput,
    discovery: &NodeDiscoveryOutput,
    index: usize,
    count: u64,
    policy: og::CatalogStage,
) -> anyhow::Result<og::ObjectNode> {
    let id = request.agent_id.as_ref().context("catalog phase requires a named agent")?;
    ensure!(request.coordination.is_none() && request.workflow_node.is_none() && request.component_id.is_none(),
        "catalog phase cannot change its workflow parent");
    let mut node = discovery.nodes.iter().find(|node| matches!(&node.binding,
        og::ObjectBinding::AgentRecord { agent_id, method, .. } if agent_id == id && method == "submit_request"
    )).context("agent is not an authorized workflow target")?.clone();
    let root = &parent.intent;
    let intent = &mut request.intent;
    ensure!(intent.project_id == root.project_id && (!root.read_only || intent.read_only)
        && intent.resources.iter().all(|resource| root.resources.contains(resource))
        && root.constraints.iter().all(|rule| intent.constraints.contains(rule)),
        "catalog phase widens the original request");
    let budget = &mut intent.budget;
    // The launcher rounds the remaining wall budget down to whole seconds.
    budget.deadline_unix_ms = budget.deadline_unix_ms.min(root.budget.deadline_unix_ms.saturating_sub(1000));
    budget.max_cost_microunits = budget.max_cost_microunits.min(root.budget.max_cost_microunits / count);
    budget.max_output_tokens = budget.max_output_tokens.min(root.budget.max_output_tokens / count as u32);
    budget.validate(chrono::Utc::now().timestamp_millis())?;
    ensure!(root.budget.contains(budget), "catalog phase exceeds the shared budget");
    request.validate()?;
    node.node_id = format!("phase-{index}");
    if index > 0 {
        node.after.push(format!("phase-{}", index - 1));
        node.condition = Some(og::NodeCondition::AllSucceeded);
    }
    node.catalog_stage = Some(policy);
    node.arguments.insert("intent".into(), serde_json::to_value(request.intent)?);
    if let Some(operation) = request.operation {
        node.arguments.insert("operation".into(), serde_json::to_value(operation)?);
    }
    if let Some(text_ref) = request.text_ref {
        node.arguments.insert("text_ref".into(), text_ref.into());
    }
    Ok(node)
}

fn bind_template_path(
    phase: &mut Phase, native_template: bool, resources: &[String],
) -> Result<(), RuntimeError> {
    if native_template && phase.target.category == "execution" && phase.arguments["path"] == "." {
        let [root] = resources else {
            return Err(RuntimeError::denied("template requires exactly one approved clone"));
        };
        op_agents::recipes::validate_resource_selector(root).map_err(RuntimeError::before_effect)?;
        if root == "/" {
            return Err(RuntimeError::denied("a filesystem root is not a clone"));
        }
        phase.arguments["path"] = json!(root);
    }
    Ok(())
}

pub(super) async fn workflow(
    ctx: &BackendContext<'_>,
    agent: &CatalogAgentMethod,
    args: &Value,
) -> Result<Value, RuntimeError> {
    let owner = op_agents::unified::GLOBAL_REGISTRY.get(&agent.agent_type)
        .context("native orchestration definition is absent")?;
    let input: CatalogWorkflowInput = serde_json::from_value(args.clone())?;
    let defaults = || -> anyhow::Result<Vec<AgentWorkflowStep>> {
        owner.workflow_steps().into_iter().map(|step| Ok(AgentWorkflowStep {
            name: Some(step.name), agent_type: step.agent_type, operation: step.operation,
            arguments: serde_json::to_value(step.args_template)?, condition: step.condition,
        })).collect()
    };
    if matches!(agent.operation.as_str(), "list" | "list_steps") {
        return Ok(json!({"workflow_agent":agent.agent_type,"steps":defaults()?}));
    }
    let validate_only = agent.operation == "validate";
    if !validate_only && !matches!(agent.operation.as_str(), "run" | "run_workflow") {
        return Err(RuntimeError::unsupported("unsupported orchestration operation"));
    }
    let native_template = input.steps.is_none();
    let steps = match input.steps { Some(steps) => steps, None => defaults()? };
    let mut errors = Vec::new();
    let mut phases = Vec::new();
    if !(1..=og::MAX_EXPANDED_TASKS).contains(&steps.len()) {
        errors.push(json!({"code":"invalid_size","message":"workflow requires 1 to 64 steps"}));
    } else {
        let allowed = owner.delegated_agents();
        for (index, step) in steps.iter().enumerate() {
            match phase(step, &allowed, input.context.as_deref(), index > 0) {
                Ok(phase) => phases.push(phase),
                Err(error) => errors.push(json!({"index":index,"code":"invalid_step","message":error.to_string()})),
            }
        }
    }
    if !errors.is_empty() {
        if validate_only {
            return Ok(json!({"valid":false,"workflow_agent":agent.agent_type,"errors":errors,"steps":steps}));
        }
        return Err(RuntimeError::before_effect(anyhow::anyhow!("catalog workflow contains invalid steps")));
    }
    let context = selected_context(ctx).await?;
    for phase in &phases {
        admit_agent(ctx, &context, phase.target).await?;
        ctx.runtime.authorize_nested(ctx.caller, "cognitive", &phase.policy.method).await?;
    }
    if !validate_only {
        for (plugin, method) in [("workflows", "create_workflow"), ("workflows", "run_workflow"),
            ("agents", "submit_request"), ("agents", "get_workstack")]
        {
            ctx.runtime.authorize_nested(ctx.caller, plugin, method).await?;
        }
    }
    let discovered: NodeDiscoveryOutput = serde_json::from_value(
        nested(ctx, "workflows", "discover_nodes", json!({"plugin_id":"agents"})).await?,
    )?;
    let id = format!("catalog-{}", ctx.operation_id);
    let root = build_catalog_submit(ctx, agent, &json!({"workflow_id":id,"workflow_version":1})).await?;
    root.validate().map_err(RuntimeError::before_effect)?;
    let agent_id = root.agent_id.clone().context("workflow lead is unavailable")?;
    let mut graph = og::ObjectWorkflow {
        workflow_id: id, version: 1, name: agent.agent_type.clone(), description: String::new(),
        status: og::DefinitionStatus::Enabled, content_digest: String::new(),
        nodes: Vec::with_capacity(phases.len()), connections: Vec::new(),
        lead_agent: Some(og::LeadAgentSelector::Explicit { agent_id }), component: String::new(),
        catalog_revision: discovered.catalog_revision.clone(), policy_revision: discovered.policy_revision,
    };
    for (index, mut phase) in phases.into_iter().enumerate() {
        bind_template_path(&mut phase, native_template, &root.intent.resources)?;
        let child = build_catalog_submit(ctx, phase.target, &phase.arguments).await?;
        graph.nodes.push(bind_child(&root, child, &discovered, index, steps.len() as u64, phase.policy)
            .map_err(RuntimeError::before_effect)?);
    }
    graph.content_digest = og::content_digest(&graph).map_err(|error| RuntimeError::before_effect(error.into()))?;
    let report: WorkflowValidationOutput = serde_json::from_value(
        nested(ctx, "workflows", "validate_workflow", serde_json::to_value(&graph)?).await?,
    )?;
    if validate_only {
        return Ok(json!({"valid":report.valid,"workflow_agent":agent.agent_type,"errors":report.issues,"steps":steps}));
    }
    if !report.valid || report.content_digest.as_ref() != Some(&graph.content_digest) {
        return Err(RuntimeError::denied("workflow definition was not admitted"));
    }
    let published: WorkflowGraphOutput = serde_json::from_value(
        nested(ctx, "workflows", "create_workflow", json!({"workflow":graph})).await?,
    ).map_err(|error| RuntimeError::unknown(error.into()))?;
    if published.outcome != WorkflowMethodOutcome::Available || published.workflow.as_ref() != Some(&graph) {
        return Err(RuntimeError::unknown(anyhow::anyhow!("published graph does not match the admitted workflow")));
    }
    // A workstack is an admission receipt, not a claim that the graph finished.
    submit_catalog(ctx, agent, root).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_native_template_can_select_the_single_bound_clone() {
        let roots = ["/srv/git/one".into(), "/srv/git/two".into()];
        for (intent, step, task, expected) in [
            ("tdd-orchestrator", 1, "test", og::ExpectedOutcome::Failure),
            ("tdd-orchestrator", 3, "test", og::ExpectedOutcome::Success),
            ("code-review-orchestrator", 0, "lint", og::ExpectedOutcome::Success),
        ] {
            let owner = op_agents::unified::GLOBAL_REGISTRY.get(intent).unwrap();
            let item = owner.workflow_steps().remove(step);
            let input = AgentWorkflowStep {
                name: Some(item.name), agent_type: item.agent_type, operation: item.operation,
                arguments: serde_json::to_value(item.args_template).unwrap(), condition: item.condition,
            };
            let mut phase = phase(&input, &owner.delegated_agents(), None, step > 0).unwrap();
            assert_eq!(phase.target.operation, task);
            assert_eq!(phase.policy.expected, expected);
            bind_template_path(&mut phase, false, &roots[..1]).unwrap();
            assert_eq!(phase.arguments["path"], ".");
            assert!(bind_template_path(&mut phase, true, &roots).is_err());
            assert!(bind_template_path(&mut phase, true, &[]).is_err());
            bind_template_path(&mut phase, true, &roots[..1]).unwrap();
            assert_eq!(phase.arguments["path"], roots[0]);
        }
    }
}
