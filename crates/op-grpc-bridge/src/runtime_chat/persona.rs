//! Project only the sealed method's public result. An admitted request and
//! its successful transport are not evidence of completed specialist work.
use super::*;
use op_plugins::state_plugins::{
    cognitive::CatalogRequestOutput,
    cognitive_agents::{CatalogAgentMethod, CatalogWorkflowListOutput, CatalogWorkflowValidateOutput},
};

pub(super) fn project(target: &CatalogAgentMethod, data: Value) -> Result<(bool, Value)> {
    match (target.category.as_str(), target.operation.as_str()) {
        ("orchestration", "list" | "list_steps") => {
            let list: CatalogWorkflowListOutput = serde_json::from_value(data)?;
            ensure!(list.workflow_agent == target.agent_type, "workflow list binding mismatch");
            Ok((true, serde_json::to_value(list)?))
        }
        ("orchestration", "validate") => {
            let result: CatalogWorkflowValidateOutput = serde_json::from_value(data)?;
            ensure!(result.workflow_agent == target.agent_type, "workflow validation binding mismatch");
            Ok((result.valid && result.errors.is_empty(), serde_json::to_value(result)?))
        }
        ("persona" | "execution", _) | ("orchestration", "run" | "run_workflow") => {
            let mut result: CatalogRequestOutput = serde_json::from_value(data)?;
            ensure!(result.agent_type == target.agent_type && result.operation == target.operation,
                "agent response differs from the submitted operation");
            let answered = target.category != "persona" || result.specialist.as_ref()
                .is_some_and(|s| !s.answer.trim().is_empty() && !s.persona.name.trim().is_empty());
            let done = result.terminal_success() && answered;
            if !done || target.category != "persona" { result.specialist = None; }
            Ok((done, serde_json::to_value(result)?))
        }
        _ => anyhow::bail!("uncategorized persona response"),
    }
}
