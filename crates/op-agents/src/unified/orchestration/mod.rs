//! Orchestration Agents
//!
//! Meta-agents that coordinate other agents for complex workflows.

mod base;
mod code_review_orchestrator;
mod tdd_orchestrator;

pub use base::OrchestrationAgent;
pub use code_review_orchestrator::CodeReviewOrchestrator;
pub use tdd_orchestrator::TddOrchestrator;

pub(super) const ORCHESTRATION_AGENTS: &[super::registry::Declaration] = &[
    ("tdd-orchestrator", || Box::new(TddOrchestrator::new())),
    ("code-review-orchestrator", || Box::new(CodeReviewOrchestrator::new())),
];
