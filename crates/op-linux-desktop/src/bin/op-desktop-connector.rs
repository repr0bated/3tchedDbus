//! The confined, non-interactive desktop connector (design §4). It owns the
//! outbound app channel to the identity door, accepts consent only from the
//! owner's verified agent, and cannot give consent itself. It has no player
//! bus, no listener and no service-control authority.

use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Result, ensure};
use op_linux_desktop::connector::{BUS_NAME, OBJECT_PATH, Policy, Service};
use op_linux_desktop::revocation::{self, Revocation};
use op_linux_desktop::session::SYSTEM_BUS;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().with_target(false).init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "op-desktop-connector stopped");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    // SAFETY: getuid has no preconditions.
    ensure!(unsafe { libc::getuid() } != 0, "the connector never runs as root");
    let policy = Arc::new(Policy::load()?);
    // Missing or mismatched state reads as off; an unusable directory stops here.
    let record = Revocation::load(std::path::Path::new(revocation::DIRECTORY), &policy.installation_id, policy.binding_revision)?;
    let _system = zbus::connection::Builder::address(SYSTEM_BUS)?
        .serve_at(OBJECT_PATH, Service::new(policy, record)?)?
        .name(BUS_NAME)?
        .build()
        .await?;
    std::future::pending::<()>().await;
    Ok(())
}
