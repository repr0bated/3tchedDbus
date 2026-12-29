//! The supervised, planning-only D-Bus service. The bridge owns execution admission.

use op_core::BusType;
use serde::Deserialize;
use zbus::{Connection, connection::Builder, fdo::DBusProxy, interface, message::Header};

/// Error type for D-Bus agent service operations
#[derive(Debug, thiserror::Error)]
pub enum DbusAgentError {
    #[error("D-Bus connection error: {0}")]
    Connection(#[from] zbus::Error),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogPlanRequest {
    agent_type: String,
    operation: String,
    arguments: serde_json::Value,
}

#[cfg(test)]
fn catalog_execution_result(
    agent_type: &str,
    operation: &str,
    stdout: &str,
    stderr: &str,
    exit_code: i64,
) -> serde_json::Value {
    let success = exit_code == 0;
    serde_json::json!({
        "agent_type": agent_type,
        "operation": operation,
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": exit_code,
        "success": success,
        "error": (!success).then(|| format!("child exited with status {exit_code}")),
    })
}

pub struct UnifiedExecutionService;

impl UnifiedExecutionService {
    pub const SERVICE_NAME: &'static str = "org.dbusmcp.Agent.UnifiedExecution";
    pub const OBJECT_PATH: &'static str = "/org/dbusmcp/Agent/UnifiedExecution";

    async fn require_root(
        connection: &Connection,
        header: &Header<'_>,
    ) -> Result<(), zbus::fdo::Error> {
        let sender = header
            .sender()
            .ok_or_else(|| zbus::fdo::Error::AccessDenied("missing D-Bus sender".into()))?;
        let proxy = DBusProxy::new(connection)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(format!("credential lookup unavailable: {e}")))?;
        let uid = proxy
            .get_connection_unix_user(sender.clone().into())
            .await
            .map_err(|e| zbus::fdo::Error::Failed(format!("credential lookup failed: {e}")))?;
        if uid != 0 {
            return Err(zbus::fdo::Error::AccessDenied(
                "unified execution requires the bridge uid".into(),
            ));
        }
        Ok(())
    }
}

#[interface(name = "org.dbusmcp.Agent")]
impl UnifiedExecutionService {
    /// Compatibility name retained only as an explicit fail-closed boundary.
    /// Process execution belongs to the committed executor identity container.
    async fn execute_catalog(
        &self,
        _request_json: String,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        Self::require_root(connection, &header).await?;
        Err(zbus::fdo::Error::AccessDenied(
            "host unified execution is retired; use an identity-bound delegated call".into(),
        ))
    }

    /// Pure planning only: returns bounded argv/cwd/timeout and never spawns,
    /// reads files, or carries caller identity as pretend authority.
    async fn plan_catalog(
        &self,
        request_json: String,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        Self::require_root(connection, &header).await?;
        if request_json.len() > 256 * 1024 {
            return Err(zbus::fdo::Error::InvalidArgs(
                "catalog plan request exceeds 256KiB".into(),
            ));
        }
        let request: CatalogPlanRequest = serde_json::from_str(&request_json)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("invalid catalog request: {e}")))?;
        if !request.arguments.is_object() {
            return Err(zbus::fdo::Error::InvalidArgs(
                "catalog object arguments are required".into(),
            ));
        }
        let plan = crate::execution_plan::plan_catalog_execution(
            &request.agent_type,
            &request.operation,
            &request.arguments,
        )
        .map_err(|error| zbus::fdo::Error::InvalidArgs(error.to_string()))?;
        serde_json::to_string(&plan)
        .map_err(|e| zbus::fdo::Error::Failed(format!("response serialization failed: {e}")))
    }
}

pub async fn start_unified_execution_service(
    bus_type: BusType,
) -> Result<Connection, DbusAgentError> {
    let connection = match bus_type {
        BusType::System => {
            Builder::system()?
                .name(UnifiedExecutionService::SERVICE_NAME)?
                .serve_at(
                    UnifiedExecutionService::OBJECT_PATH,
                    UnifiedExecutionService,
                )?
                .build()
                .await?
        }
        BusType::Session => {
            Builder::session()?
                .name(UnifiedExecutionService::SERVICE_NAME)?
                .serve_at(
                    UnifiedExecutionService::OBJECT_PATH,
                    UnifiedExecutionService,
                )?
                .build()
                .await?
        }
    };
    Ok(connection)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_result_uses_child_exit_status_and_keeps_diagnostics() {
        let failed = catalog_execution_result("shell-executor", "exec", "partial", "error", 7);
        assert_eq!(failed["exit_code"], 7);
        assert_eq!(failed["success"], false);
        assert_eq!(failed["stdout"], "partial");
        assert_eq!(failed["stderr"], "error");
        assert_eq!(failed["error"], "child exited with status 7");
        let passed = catalog_execution_result("shell-executor", "exec", "done", "", 0);
        assert_eq!(passed["success"], true);
        assert!(passed["error"].is_null());
    }
}
