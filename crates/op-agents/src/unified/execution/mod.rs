//! Execution Agents
//!
//! Agents that can execute code and commands with sandboxing.
//! These have SecurityProfiles and process management.

mod base;
mod golang;
mod javascript;
mod python;
mod rust;
mod shell;

pub use base::ExecutionAgent;
pub use golang::GoExecutor;
pub use javascript::JavaScriptExecutor;
pub use python::PythonExecutor;
pub use rust::RustExecutor;
pub use shell::ShellExecutor;

pub(super) const EXECUTION_AGENTS: &[super::registry::Declaration] = &[
    ("python-executor", || Box::new(PythonExecutor::new())),
    ("rust-executor", || Box::new(RustExecutor::new())),
    ("javascript-executor", || Box::new(JavaScriptExecutor::new())),
    ("go-executor", || Box::new(GoExecutor::new())),
    ("shell-executor", || Box::new(ShellExecutor::new())),
];
