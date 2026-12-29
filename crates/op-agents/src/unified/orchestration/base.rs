//! Base Orchestration Agent Implementation

use async_trait::async_trait;
use simd_json::{OwnedValue as Value, json};
use std::collections::HashSet;

use super::super::agent_trait::{
    AgentCapability, AgentCategory, AgentRequest, AgentResponse, UnifiedAgent, WorkflowStepMetadata,
};
use crate::security::SecurityProfile;

/// Workflow step definition
#[derive(Debug, Clone)]
pub struct WorkflowStep {
    pub name: String,
    pub agent_id: String,
    pub operation: String,
    pub args_template: Value,
    pub condition: Option<String>,
}

/// Base implementation for orchestration agents
pub struct OrchestrationAgent {
    pub id: String,
    pub name: String,
    pub description: String,
    pub system_prompt: String,
    pub allowed_agents: HashSet<String>,
    pub workflow_steps: Vec<WorkflowStep>,
}

impl OrchestrationAgent {
    pub fn new(id: &str, name: &str, description: &str, allowed_agents: Vec<&str>) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            description: description.to_string(),
            system_prompt: format!(
                "You are {}, an orchestration agent that coordinates other agents to complete complex tasks.",
                name
            ),
            allowed_agents: allowed_agents.into_iter().map(|s| s.to_string()).collect(),
            workflow_steps: vec![],
        }
    }

    pub fn with_step(mut self, step: WorkflowStep) -> Self {
        self.workflow_steps.push(step);
        self
    }

}

#[async_trait]
impl UnifiedAgent for OrchestrationAgent {
    fn id(&self) -> &str {
        &self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn category(&self) -> AgentCategory {
        AgentCategory::Orchestration
    }

    fn capabilities(&self) -> Vec<AgentCapability> {
        vec![
            AgentCapability::DelegateToAgents {
                agents: self.allowed_agents.iter().cloned().collect(),
            },
            AgentCapability::WorkflowManagement,
        ]
    }

    fn system_prompt(&self) -> &str {
        &self.system_prompt
    }

    fn security_profile(&self) -> Option<&SecurityProfile> {
        None // Orchestrators delegate security to sub-agents
    }

    fn operations(&self) -> Vec<&str> {
        vec!["run_workflow", "list_steps", "validate"]
    }

    fn delegated_agents(&self) -> Vec<String> {
        self.allowed_agents.iter().cloned().collect()
    }

    fn workflow_steps(&self) -> Vec<WorkflowStepMetadata> {
        self.workflow_steps
            .iter()
            .map(|step| WorkflowStepMetadata {
                name: step.name.clone(),
                agent_type: step.agent_id.clone(),
                operation: step.operation.clone(),
                args_template: step.args_template.clone(),
                condition: step.condition.clone(),
            })
            .collect()
    }

    async fn execute(&self, request: AgentRequest) -> AgentResponse {
        match request.operation.as_str() {
            "list_steps" => {
                let steps: Vec<_> = self
                    .workflow_steps
                    .iter()
                    .map(|s| {
                        json!({
                            "name": s.name,
                            "agent": s.agent_id,
                            "operation": s.operation,
                        })
                    })
                    .collect();
                AgentResponse::success(
                    json!({ "steps": steps }),
                    format!("Workflow has {} steps", steps.len()),
                )
            }
            "validate" => {
                let mut errors = Vec::new();
                let mut names = HashSet::new();
                for step in &self.workflow_steps {
                    if !names.insert(step.name.clone()) {
                        errors.push(format!("duplicate workflow step name: {}", step.name));
                    }
                    if !self.allowed_agents.contains(&step.agent_id) {
                        errors.push(format!(
                            "workflow step '{}' targets disallowed agent '{}'",
                            step.name, step.agent_id
                        ));
                    }
                    if step.operation.trim().is_empty() {
                        errors.push(format!(
                            "workflow step '{}' has an empty operation",
                            step.name
                        ));
                    }
                }
                let valid = errors.is_empty();
                AgentResponse::success(
                    json!({ "valid": valid, "errors": errors }),
                    if valid {
                        "Workflow configuration is valid"
                    } else {
                        "Workflow configuration is invalid"
                    },
                )
            }
            _ => AgentResponse::failure("workflow execution requires a sealed catalog request"),
        }
    }
}
