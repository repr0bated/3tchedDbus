//! An isolated guest whose primary FUSE disk is provided by this bridge needs
//! the mount before Incus can launch its init. Until the lifecycle owner commits
//! Running, the executor accepts only touch_session for that very same sled.
use super::*;
use std::sync::OnceLock;

pub(super) fn eligible(sled: &ContainerIdentitySled) -> bool {
    !sled.active && sled.is_anchored() && sled.principal_kind.as_deref() == Some("human")
        && sled.instance.as_ref().is_some_and(|instance| {
            instance.status == "Stopped" && isolated_uid(instance).is_ok()
        })
}

fn isolated_uid(instance: &IncusInstance) -> Result<u32> {
    // The provisioner installs the pinned `opdbus-views` disk only for the
    // projected transport (OP_UI_MOUNT_TRANSPORT); the non-projected layout
    // keeps the standard disks and the bridge itself serves
    // /run/mounts/by-container/<name>/3tchedFS for this binding. Both layouts
    // carry the same pinned isolated idmap, which is what this check verifies.
    let config = instance.expanded_config.as_ref().context("missing expanded config")?;
    let uid = native_root_uid_from_idmap(instance)?;
    let mappings: Vec<Value> = serde_json::from_str(config.get("volatile.idmap.current")
        .context("missing isolated guest idmap")?)?;
    ensure!(uid >= 65536 && config.get("security.idmap.isolated").is_some_and(|s| s == "true")
        && mappings.iter().any(|m| m["Isuid"] == true && m["Nsid"] == 0
            && m["Hostid"] == uid && m["Maprange"] == 65536)
        && config.get("volatile.idmap.base") == Some(&uid.to_string()),
        "primary mount requires a pinned isolated idmap");
    Ok(uid)
}

pub(super) struct Startup {
    runtime: Runtime,
    identity: VerifiedSid1,
    initial: ContainerBinding,
    uid: u32,
    pub(super) live: OnceLock<ContainerBinding>,
}

impl Startup {
    pub(super) fn uid(&self) -> u32 { self.uid }
}

#[async_trait::async_trait]
impl CallerAuthority for Startup {
    async fn revalidate(&self) -> Result<()> {
        let catalog = self.runtime.catalog_dir();
        let state = op_core::projection_shm::shm_state_dir();
        let initial = &self.initial;
        let sled = committed_sled(catalog, &state, &initial.session_id).await?;
        let identity = authored_identity(catalog, &state, &initial.session_id).await?;
        ensure!(identity.claims() == self.identity.claims()
            && sled.genesis.as_ref() == Some(&initial.session_genesis)
            && sled.principal_kind.as_deref() == Some("human"), "startup identity changed");
        if !sled.active {
            ensure!(self.live.get().is_none() && eligible(&sled), "startup binding retired");
            // Incus may already have launched init while the lifecycle owner
            // still holds the old revision. This never enables ordinary calls.
            let (pin, current) = lifecycle_binding(&sled, true).await?;
            ensure!(pin == *initial && isolated_uid(&current)? == self.uid, "startup disk changed");
            return Ok(());
        }
        let current = container_binding(self.runtime.identity_store(), &sled).await?;
        ensure!(isolated_uid(sled.instance.as_ref().context("missing live owner")?)? == self.uid,
            "started guest no longer has the original isolated view");
        ensure!(current.native_name == initial.native_name && current.native_uuid == initial.native_uuid
            && current.session_id == initial.session_id && current.session_genesis == initial.session_genesis
            && native_root_uid(current.init_pid)? == self.uid, "started container changed");
        let mut mounts = self.runtime.fuse_calls().mounts.lock()
            .map_err(|_| anyhow::anyhow!("mounted owner unavailable"))?;
        if let Some(live) = self.live.get() {
            ensure!(live == &current, "started container restarted");
        } else {
            ensure!(mounts.iter().filter(|m| m.binding == *initial).count() == 2,
                "startup mount pair incomplete");
            let mount = mounts.iter().find(|m| m.binding == *initial && m.surface == Surface::Our)
                .context("startup desktop mount missing")?;
            watch_desktop_teardown(&self.runtime, &current, mount.detached.subscribe())?;
            for mount in mounts.iter_mut().filter(|m| m.binding == *initial) {
                mount.binding = current.clone();
            }
            self.live.set(current).map_err(|_| anyhow::anyhow!("startup already committed"))?;
        }
        Ok(())
    }
}

pub(super) async fn resolve(runtime: &Runtime, state_dir: &str, name: &str)
    -> Result<(VerifiedCaller, ContainerBinding, Arc<Startup>)>
{
    let catalog = runtime.catalog_dir().to_owned();
    let state = state_dir.to_owned();
    let sessions = tokio::task::spawn_blocking(move ||
        crate::identity_receiver::committed_sessions_in(&catalog, &state)).await??;
    let mut owners = sessions.iter().filter(|s| s.instance.as_ref().is_some_and(|i| i.name == name));
    let sled = owners.next().context("no committed owner for startup")?;
    ensure!(owners.next().is_none() && eligible(sled), "no unique isolated startup owner");
    let (initial, current) = lifecycle_binding(sled, false).await?;
    let uid = isolated_uid(&current)?;
    ensure!(isolated_uid(sled.instance.as_ref().context("missing binding")?)? == uid,
        "committed idmap changed");
    let identity = authored_identity(runtime.catalog_dir(), state_dir, &initial.session_id).await?;
    ensure!(initial.session_genesis == identity.claims().session_genesis, "startup anchor changed");
    crate::runtime_desktop::reconcile_native_stop(runtime, &initial.session_id, &initial.native_uuid).await?;
    let startup = Arc::new(Startup {
        runtime: runtime.clone(), initial: initial.clone(), uid, identity: identity.clone(),
        live: OnceLock::new(),
    });
    startup.revalidate().await?;
    Ok((VerifiedCaller::new(&identity, startup.clone()), initial, startup))
}
