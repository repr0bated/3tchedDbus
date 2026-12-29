//! Agent catalog for tool registration.
//!
//! Describes every exact registered intent, without constructing executable adapters.

use crate::agent_schema::{AgentOperationSchema, schemas_for_operations};
use crate::unified::{AgentCategory, GLOBAL_REGISTRY};

/// Minimal descriptor for tool registration + schema export.
#[derive(Debug, Clone)]
pub struct AgentDescriptor {
    pub agent_type: String,
    pub name: String,
    pub description: String,
    pub operations: Vec<String>,
    pub category: AgentCategory,
    /// Typed JSON Schema per operation (MCP / plugin contract).
    pub operation_schemas: Vec<AgentOperationSchema>,
}

impl AgentDescriptor {
    pub fn schema_for(&self, operation: &str) -> Option<&AgentOperationSchema> {
        self.operation_schemas.iter().find(|s| s.name == operation)
    }
}

/// Each alias keeps its public ID while sharing its backend's operation metadata.
pub fn builtin_agent_descriptors() -> Vec<AgentDescriptor> {
    crate::list_agent_types().into_iter().map(|id| {
        let agent = GLOBAL_REGISTRY.get(id).expect("registered native descriptor");
        let operations: Vec<_> = agent.operations().into_iter().map(str::to_owned).collect();
        let category = agent.category();
        AgentDescriptor {
            agent_type: id.into(),
            name: agent.name().into(),
            description: agent.description().into(),
            operation_schemas: schemas_for_operations(category, &operations, agent.description()),
            operations,
            category,
        }
    }).collect()
}
