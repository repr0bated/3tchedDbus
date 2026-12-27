//! The desktop's mount of its identity (design §3, "The desktop's mount of
//! its identity"). Runs under the connector account, which holds the
//! identity's perspective key. It proves the identity once on its connection
//! to the door, replicates the identity container's own view of both
//! surfaces into this service's runtime directory, and mounts them at
//! `/run/mounts/3tchedFS` and `/run/mounts/threetched`. Nothing here is
//! authoritative: every call through either mount runs as the container on
//! antix1 and lands on its ledger. Only the desktop owner can enter the
//! mounts. When the identity's view changes, both are remounted on the new
//! view; stopping the service unmounts them and leaves nothing behind.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use _3tched_fs::fuse_fs::TypedFuse;
use _3tched_fs::namespace::{ProjectionTarget, Surface};
use _3tched_fs::store::ObjectStore;
use anyhow::{Context, Result, ensure};
use fuser::{BackgroundSession, MountOption};
use op_linux_desktop::connector::MountSettings;
use op_linux_desktop::mount::{self, Remote};
use op_linux_desktop::transport::{self, CA_BUNDLE};
use tokio::signal::unix::{SignalKind, signal};

/// Each surface and where the desktop sees it, as inside the container.
const MOUNTS: [(Surface, &str, &str); 2] = [
    (Surface::Our, "/run/mounts/3tchedFS", "3tched-desktop"),
    (Surface::Binary, "/run/mounts/threetched", "threetched-desktop"),
];

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().with_target(false).init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "op-desktop-mount stopped");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    // SAFETY: getuid has no preconditions.
    ensure!(unsafe { libc::getuid() } != 0, "the mount never runs as root");
    let runtime = std::env::var_os("RUNTIME_DIRECTORY")
        .map(PathBuf::from)
        .context("the service manager gave the mount no runtime directory")?;
    let settings = MountSettings::load()?;
    let door = tokio::net::lookup_host(settings.door.as_str())
        .await?
        .next()
        .context("the door address does not resolve")?;
    let config = mount::client_config(transport::root_store(Path::new(CA_BUNDLE))?);
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let remote = Remote::connect(door, config.clone(), settings.keys()).await?;
    // The viewer receives no signer and never borrows the FUSE connection.
    // Its separate RPC also ends if this service stops.
    let viewer = mount::desktop::serve(&settings, config, &runtime);
    tokio::pin!(viewer);
    let mut round = 0u64;
    loop {
        round += 1;
        let directory = runtime.join(format!("view-{round}"));
        let mounted = mount_all(&remote, &directory, settings.owner_uid).await?;
        tracing::info!(round, "the identity is mounted");
        let stop = tokio::select! {
            _ = terminate.recv() => true,
            _ = interrupt.recv() => true,
            () = remote.view_changed() => false,
            () = &mut viewer => unreachable!(),
        };
        // Dropping a session unmounts it.
        drop(mounted);
        std::fs::remove_dir_all(&directory).with_context(|| format!("remove {}", directory.display()))?;
        if stop {
            return Ok(());
        }
        tracing::info!(round, "the identity's view changed; remounting it");
    }
}

/// Replicates and mounts both surfaces from one fresh store. If either fails,
/// whatever was already mounted is unmounted on return.
async fn mount_all(remote: &Arc<Remote>, directory: &Path, owner: u32) -> Result<Vec<BackgroundSession>> {
    let store = ObjectStore::open(directory.join("store"))?;
    let mut sessions = Vec::with_capacity(MOUNTS.len());
    for (surface, mountpoint, name) in MOUNTS {
        let view = remote.replicate(surface, &store).await?;
        let state = directory.join(format!("state-{}", surface.mount_name()));
        std::fs::create_dir_all(&state)?;
        let filesystem = TypedFuse::local(
            store.clone(),
            ProjectionTarget::View(view.view_id.clone()),
            state,
            remote.executor(surface, &view),
            surface,
        )?
        .with_private_owner(owner)?;
        let options = [
            MountOption::FSName(name.into()),
            MountOption::Subtype("3tchedFS".into()),
            MountOption::DefaultPermissions,
            MountOption::AllowOther,
            MountOption::NoDev,
            MountOption::NoSuid,
            MountOption::NoExec,
            MountOption::NoAtime,
            MountOption::RW,
        ];
        let session = fuser::spawn_mount2(filesystem, mountpoint, &options)
            .with_context(|| format!("mount {} at {mountpoint}", surface.mount_name()))?;
        sessions.push(session);
    }
    Ok(sessions)
}
