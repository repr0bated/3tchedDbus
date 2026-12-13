//! Pure catalog-to-argv planning for delegated execution.
//!
//! This module never spawns a process or reads host state. The bridge validates
//! the sealed method, builds one bounded plan here, and executes its argv only
//! inside the exact committed executor identity container.

use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    recipes::validate_resource_selector,
    unified::{AgentCategory, GLOBAL_REGISTRY},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CatalogExecutionPlan {
    pub agent_type: String,
    pub operation: String,
    pub command: Vec<String>,
    pub working_directory: Option<String>,
    pub resource: String,
    pub timeout_secs: u64,
}

fn object(arguments: &Value) -> Result<&serde_json::Map<String, Value>> {
    arguments
        .as_object()
        .context("catalog execution arguments must be an object")
}

fn text(arguments: &Value, field: &str) -> Result<String> {
    let value = object(arguments)?
        .get(field)
        .and_then(Value::as_str)
        .with_context(|| format!("catalog execution {field} is required"))?;
    ensure!(
        !value.is_empty() && value.len() <= 16_384 && !value.contains('\0'),
        "catalog execution {field} is invalid"
    );
    Ok(value.to_owned())
}

fn strings(arguments: &Value, field: &str) -> Result<Vec<String>> {
    let Some(values) = object(arguments)?.get(field) else {
        return Ok(Vec::new());
    };
    let values = values
        .as_array()
        .with_context(|| format!("catalog execution {field} must be an array"))?;
    ensure!(values.len() <= 64, "catalog execution {field} is too large");
    values
        .iter()
        .map(|value| {
            let value = value
                .as_str()
                .with_context(|| format!("catalog execution {field} contains non-text"))?;
            ensure!(
                !value.is_empty() && value.len() <= 4096 && !value.contains('\0'),
                "catalog execution {field} contains an invalid value"
            );
            Ok(value.to_owned())
        })
        .collect()
}

fn path(arguments: &Value, field: &str) -> Result<String> {
    let path = text(arguments, field)?;
    validate_resource_selector(&path)?;
    Ok(path)
}

fn finish(
    agent_type: &str,
    operation: &str,
    command: Vec<String>,
    working_directory: Option<String>,
    resource: String,
    timeout_secs: u64,
) -> Result<CatalogExecutionPlan> {
    let implementation = GLOBAL_REGISTRY
        .get_normalized(agent_type)
        .context("catalog executor implementation is absent")?;
    ensure!(
        implementation.id() == agent_type
            && implementation.category() == AgentCategory::Execution
            && implementation.can_handle(operation),
        "catalog executor or operation is not canonical"
    );
    let profile = implementation
        .security_profile()
        .context("catalog executor security profile is absent")?;
    let program = command
        .first()
        .context("catalog execution command is empty")?;
    ensure!(
        profile.is_command_allowed(program),
        "catalog execution command is outside its security profile"
    );
    if let Some(directory) = &working_directory {
        validate_resource_selector(directory)?;
        ensure!(
            profile.can_read_path(std::path::Path::new(directory)),
            "catalog execution directory is outside its security profile"
        );
    }
    validate_resource_selector(&resource)?;
    ensure!(
        command.len() <= 128
            && command
                .iter()
                .all(|arg| arg.len() <= 16_384 && !arg.contains('\0'))
            && serde_json::to_vec(&command)?.len() <= 60_000,
        "catalog execution argv exceeds the identity execution contract"
    );
    ensure!(
        (1..=3600).contains(&timeout_secs),
        "catalog execution timeout is invalid"
    );
    Ok(CatalogExecutionPlan {
        agent_type: agent_type.to_owned(),
        operation: operation.to_owned(),
        command,
        working_directory,
        resource,
        timeout_secs,
    })
}

pub fn plan_catalog_execution(
    agent_type: &str,
    operation: &str,
    arguments: &Value,
) -> Result<CatalogExecutionPlan> {
    let (command, working_directory, resource, timeout_secs) = match agent_type {
        "rust-executor" => {
            let path = path(arguments, "path")?;
            let release = object(arguments)?
                .get("release")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut command = vec!["cargo".to_owned()];
            let timeout = match operation {
                "check" => { ensure!(!release, "release is not supported for cargo check"); command.push("check".into()); 120 }
                "build" => { command.push("build".into()); if release { command.push("--release".into()); } 600 }
                "test" => { ensure!(!release, "release is not supported for cargo test"); command.push("test".into()); 600 }
                "clippy" => { ensure!(!release, "release is not supported for cargo clippy"); command.extend(["clippy".into(), "--".into(), "-D".into(), "warnings".into()]); 120 }
                "format" => { ensure!(!release, "release is not supported for cargo fmt"); command.push("fmt".into()); 60 }
                "run" => { command.push("run".into()); if release { command.push("--release".into()); } 300 }
                _ => anyhow::bail!("unsupported rust executor operation"),
            };
            (command, Some(path.clone()), path, timeout)
        }
        "python-executor" => match operation {
            "run" => {
                let mut command = vec!["python3".into(), "-c".into(), text(arguments, "code")?];
                command.extend(strings(arguments, "args")?);
                (command, None, "/tmp".into(), 60)
            }
            "test" => {
                let path = path(arguments, "path")?;
                let mut command = vec!["python3".into(), "-m".into(), "pytest".into(), path.clone(), "-v".into()];
                command.extend(strings(arguments, "args")?);
                (command, None, path, 300)
            }
            "lint" => {
                let path = path(arguments, "path")?;
                let mut command = vec!["ruff".into(), "check".into(), path.clone()];
                if object(arguments)?.get("fix").and_then(Value::as_bool).unwrap_or(false) { command.push("--fix".into()); }
                (command, None, path, 60)
            }
            "format" => { let path = path(arguments, "path")?; (vec!["ruff".into(), "format".into(), path.clone()], None, path, 60) }
            "typecheck" => { let path = path(arguments, "path")?; (vec!["mypy".into(), path.clone(), "--strict".into()], None, path, 120) }
            "install" => {
                let packages = strings(arguments, "packages")?;
                ensure!(!packages.is_empty(), "no Python packages were specified");
                let mut command = vec!["uv".into(), "pip".into(), "install".into()];
                command.extend(packages);
                (command, None, "/".into(), 300)
            }
            _ => anyhow::bail!("unsupported python executor operation"),
        },
        _ => plan_other(agent_type, operation, arguments)?,
    };
    finish(agent_type, operation, command, working_directory, resource, timeout_secs)
}

type PlanParts = (Vec<String>, Option<String>, String, u64);

fn plan_other(agent_type: &str, operation: &str, arguments: &Value) -> Result<PlanParts> {
    match agent_type {
        "javascript-executor" => {
            let path = path(arguments, "path")?;
            let (command, timeout) = match operation {
                "run" => (
                    vec!["npm".into(), "run".into(), text(arguments, "script")?],
                    300,
                ),
                "test" => (vec!["npx".into(), "vitest".into(), "run".into()], 300),
                "lint" => (vec!["npx".into(), "eslint".into(), ".".into()], 120),
                "format" => (
                    vec![
                        "npx".into(),
                        "prettier".into(),
                        "--write".into(),
                        ".".into(),
                    ],
                    60,
                ),
                "typecheck" => (vec!["npx".into(), "tsc".into(), "--noEmit".into()], 120),
                "install" => (vec!["npm".into(), "install".into()], 300),
                _ => anyhow::bail!("unsupported javascript executor operation"),
            };
            Ok((command, Some(path.clone()), path, timeout))
        }
        "go-executor" => {
            let path = path(arguments, "path")?;
            let (command, timeout) = match operation {
                "build" => (vec!["go".into(), "build".into(), "./...".into()], 300),
                "test" => (
                    vec!["go".into(), "test".into(), "-v".into(), "./...".into()],
                    300,
                ),
                "run" => (
                    vec!["go".into(), "run".into(), text(arguments, "file")?],
                    120,
                ),
                "fmt" => (vec!["go".into(), "fmt".into(), "./...".into()], 60),
                "vet" => (vec!["go".into(), "vet".into(), "./...".into()], 120),
                _ => anyhow::bail!("unsupported go executor operation"),
            };
            Ok((command, Some(path.clone()), path, timeout))
        }
        "shell-executor" => {
            ensure!(operation == "exec", "unsupported shell executor operation");
            let command = text(arguments, "command")?
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let cwd = path(arguments, "cwd")?;
            let timeout = object(arguments)?
                .get("timeout")
                .and_then(Value::as_u64)
                .context("shell timeout is required")?;
            Ok((command, Some(cwd.clone()), cwd, timeout))
        }
        _ => anyhow::bail!("agent is outside the canonical execution catalog"),
    }
}
