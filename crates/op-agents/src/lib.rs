//! Agent definitions, request records and workflow contracts.
//!
//! Submit work through the authenticated `agents` plugin. `dbus-agent --list`
//! prints the catalog; `--system --unified-execution` serves plans, not agents.

pub mod agent;
pub mod agent_catalog;
pub mod agent_registry;
pub mod agent_schema;
pub mod agents;
pub mod dbus_service;
pub mod dynamic;
pub mod execution_plan;
pub mod generator;
mod historical_sources;
pub mod improvement;
pub mod inference;
pub mod judgment;
pub mod object_graph;
pub mod orchestration;
pub mod recipes;
pub mod router;
pub mod security;
pub mod step;
pub mod unified;

// Re-export key types
pub use agent_catalog::{AgentDescriptor, builtin_agent_descriptors};
pub use agent_registry::{AgentRegistry, AgentStatus, load_default_specs};
pub use agent_schema::AgentOperationSchema;
pub use agents::base::{AgentContext, AgentTask, AgentTrait, TaskResult};
pub use router::{AgentsServiceRouter, AgentsState, create_router};
pub use unified::{AgentCategory, GLOBAL_REGISTRY, UnifiedAgentRegistry};

/// Create an agent by type name
///
/// Dispatches dynamically through `unified::GLOBAL_REGISTRY`, which lazily builds
/// agents from shared trait components (PersonaAgent, ExecutionAgent, OrchestrationAgent)
/// and wraps them in `UnifiedAgentAdapter` to satisfy `AgentTrait`.
///
/// # Arguments
/// * `agent_type` - The type of agent (e.g., "rust-pro", "memory", "sequential-thinking")
/// * `agent_id` - Unique identifier for this agent instance
///
/// # Returns
/// A boxed agent trait object, or error if type is unknown
pub fn create_agent(
    agent_type: &str,
    agent_id: String,
) -> Result<Box<dyn AgentTrait + Send + Sync>, String> {
    if let Some(unified_agent) = unified::GLOBAL_REGISTRY.get(agent_type) {
        return Ok(Box::new(unified::UnifiedAgentAdapter::new(
            unified_agent,
            agent_type.to_string(),
            agent_id,
        )));
    }

    Err(format!("Unknown agent type: {agent_type}"))
}

/// List all available agent types
pub fn list_agent_types() -> Vec<&'static str> {
    let mut ids = unified::GLOBAL_REGISTRY.list_ids();
    ids.sort();
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_agent() {
        let agent = create_agent("memory", "test-1".to_string());
        assert!(agent.is_ok());
        let agent = agent.unwrap();
        assert_eq!(agent.agent_type(), "memory");
    }

    #[test]
    fn a_method_spelling_is_not_a_registered_intent() {
        assert!(create_agent("rust_pro", "test-2".to_string()).is_err());
        assert!(recipes::native_seed("rust_pro").is_err());
        assert!(recipes::native_seed("kubernetes-architect").is_err());
    }

    #[test]
    fn shared_backend_does_not_merge_intent_pins_or_confer_execution() {
        let go = recipes::native_seed("go-pro").unwrap();
        let golang = recipes::native_seed("golang-pro").unwrap();
        assert_ne!(go.source_refs[0], golang.source_refs[0]);
        for seed in [go, golang] {
            assert!(seed.execution_role_id.is_none());
            assert!(seed.required_operations.is_empty());
            assert!(seed.piece_refs.iter().any(|pin|
                pin.source.source_id == "native:catalog:go-executor"));
        }
    }

    #[test]
    fn retired_designer_supplies_knowledge_not_an_agent() {
        assert!(recipes::native_seed("ui-ux-designer").is_err());
        let mut pieces = recipes::chatbot_design_pieces().peekable();
        assert!(pieces.peek().is_some());
        assert!(pieces.all(|piece| matches!(piece.kind,
            dynamic::PieceKind::Knowledge | dynamic::PieceKind::Example)));
    }

    #[test]
    fn test_unknown_agent() {
        let agent = create_agent("unknown-agent", "test-3".to_string());
        assert!(agent.is_err());
    }

    #[test]
    fn test_list_agent_types() {
        let types = list_agent_types();
        assert!(types.contains(&"memory"));
        assert!(types.contains(&"rust-pro"));
        assert!(types.contains(&"sequential-thinking"));
        assert!(types.len() > 50); // We have many agents
    }

    #[test]
    fn test_create_agent_unified_fallback() {
        let agent = create_agent("python-executor", "test-4".to_string());
        assert!(agent.is_ok());
        assert_eq!(agent.unwrap().agent_type(), "python-executor");
    }
}
