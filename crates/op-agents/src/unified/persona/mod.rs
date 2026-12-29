//! Persona Agents
//!
//! LLM-only agents that provide expertise without code execution.
//! These augment LLM responses with domain knowledge.

mod architecture_experts;
mod base;
mod framework_experts;
mod operations_experts;

pub use architecture_experts::*;
pub use base::PersonaAgent;
pub use framework_experts::*;
pub use operations_experts::*;

pub(super) const PERSONA_AGENTS: &[super::registry::Declaration] = &[
    ("django-expert", || Box::new(DjangoExpert::new())),
    ("fastapi-expert", || Box::new(FastAPIExpert::new())),
    ("react-expert", || Box::new(ReactExpert::new())),
    ("backend-architect", || Box::new(BackendArchitect::new())),
    ("security-auditor", || Box::new(SecurityAuditor::new())),
    ("code-reviewer", || Box::new(CodeReviewer::new())),
    ("kubernetes-expert", || Box::new(KubernetesExpert::new())),
    ("systemd-expert", || Box::new(SystemdExpert::new())),
    ("dbus-expert", || Box::new(DbusExpert::new())),
];
