//! Unified Agent Registry
//!
//! Single registry for all agent types with lazy loading.

use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

use super::agent_trait::{AgentCategory, AgentMetadata, UnifiedAgent};
use super::execution::EXECUTION_AGENTS;
use super::legacy_catalog::{EXECUTION_ALIASES, migrated_factories};
use super::orchestration::ORCHESTRATION_AGENTS;
use super::persona::PERSONA_AGENTS;

type Factory = fn() -> Box<dyn UnifiedAgent>;
pub(super) type Declaration = (&'static str, Factory);

/// Unified registry for all agents
pub struct UnifiedAgentRegistry {
    /// Loaded agents (lazily instantiated)
    agents: RwLock<HashMap<String, Arc<dyn UnifiedAgent>>>,
    /// Exact public key → (declared implementation ID, factory).
    factories: HashMap<&'static str, Declaration>,
}

impl UnifiedAgentRegistry {
    /// Create a new registry with all default agents
    pub fn new() -> Self {
        let mut registry = Self {
            agents: RwLock::new(HashMap::new()),
            factories: HashMap::new(),
        };
        for (id, factory) in EXECUTION_AGENTS.iter()
            .chain(PERSONA_AGENTS)
            .chain(ORCHESTRATION_AGENTS)
            .copied()
            .chain(migrated_factories())
        {
            registry.register(id, factory);
        }
        for &(alias, target) in EXECUTION_ALIASES {
            let &implementation = EXECUTION_AGENTS.iter().find(|(id, _)| *id == target)
                .unwrap_or_else(|| panic!("undeclared executor for native alias {alias}: {target}"));
            registry.declare(alias, implementation);
        }
        registry
    }

    /// Get an agent by ID (lazy loading)
    pub fn get(&self, id: &str) -> Option<Arc<dyn UnifiedAgent>> {
        let &(implementation, factory) = self.factories.get(id)?;
        // Aliases share metadata, not intent IDs.
        {
            let agents = self.agents.read();
            if let Some(agent) = agents.get(implementation) {
                return Some(Arc::clone(agent));
            }
        }

        let agent: Arc<dyn UnifiedAgent> = Arc::from(factory());
        assert_eq!(agent.id(), implementation, "undeclared native alias: {id}");
        let mut agents = self.agents.write();
        Some(Arc::clone(agents.entry(implementation.to_owned()).or_insert(agent)))
    }

    /// List all available agent IDs
    pub fn list_ids(&self) -> Vec<&str> {
        self.factories.keys().copied().collect()
    }

    /// List agents by category
    pub fn list_by_category(&self, category: AgentCategory) -> Vec<&str> {
        self.factories
            .keys()
            .filter(|id| match self.get(id) {
                Some(agent) => agent.category() == category,
                _ => false,
            })
            .copied()
            .collect()
    }

    /// Get metadata for all agents
    pub fn all_metadata(&self) -> Vec<simd_json::OwnedValue> {
        self.factories
            .keys()
            .filter_map(|id| self.get(id).map(|agent| agent.metadata()))
            .collect()
    }

    /// Register a custom agent
    pub fn register(&mut self, id: &'static str, factory: fn() -> Box<dyn UnifiedAgent>) {
        self.declare(id, (id, factory));
    }

    fn declare(&mut self, id: &'static str, implementation: Declaration) {
        // Sealed method names replace hyphens with underscores. Only admit
        // canonical spellings so two declarations cannot project to one key.
        assert!(
            id.split('-').all(|part| !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())),
            "noncanonical native intent ID: {id}"
        );
        let std::collections::hash_map::Entry::Vacant(slot) = self.factories.entry(id) else {
            panic!("duplicate native intent ID: {id}");
        };
        slot.insert(implementation);
    }

    /// Get count of registered agents
    pub fn count(&self) -> usize {
        self.factories.len()
    }

    /// Get count by category
    pub fn count_by_category(&self) -> HashMap<AgentCategory, usize> {
        let mut counts = HashMap::new();
        counts.insert(AgentCategory::Execution, 0);
        counts.insert(AgentCategory::Persona, 0);
        counts.insert(AgentCategory::Orchestration, 0);

        for id in self.factories.keys() {
            if let Some(agent) = self.get(id) {
                *counts.entry(agent.category()).or_insert(0) += 1;
            }
        }

        counts
    }
}

impl Default for UnifiedAgentRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Global registry instance
pub static GLOBAL_REGISTRY: LazyLock<UnifiedAgentRegistry> =
    LazyLock::new(UnifiedAgentRegistry::new);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_creation() {
        let registry = UnifiedAgentRegistry::new();
        assert!(registry.count() > 0);
    }

    #[test]
    fn test_get_agent() {
        let registry = UnifiedAgentRegistry::new();
        let agent = registry.get("python-executor");
        assert!(agent.is_some());
        assert_eq!(agent.unwrap().id(), "python-executor");
    }

    #[test]
    #[should_panic(expected = "duplicate native intent ID: rust-pro")]
    fn custom_registration_cannot_replace_a_declared_alias() {
        let mut registry = UnifiedAgentRegistry::new();
        registry.register("rust-pro", || Box::new(super::super::execution::PythonExecutor::new()));
    }

    #[test]
    fn test_list_by_category() {
        let registry = UnifiedAgentRegistry::new();
        let executors = registry.list_by_category(AgentCategory::Execution);
        assert!(!executors.is_empty());
        assert!(executors.contains(&"python-executor"));
    }
}
