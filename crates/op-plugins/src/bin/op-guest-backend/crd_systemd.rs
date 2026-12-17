//! The Debian prerm stops both CRD template families, plus the service
//! managed by debhelper. None except the approved invocation may be live,
//! queued or enabled, including when the removal transaction is submitted.
use std::{fs, path::Path, time::Duration};

use anyhow::{Context, Result, ensure};
use futures::StreamExt;
use zbus::{Proxy, proxy::CacheProperties, zvariant::OwnedObjectPath};

use super::{Guest, UID, USER, owns_leader};

pub(super) const BUS_NAME: &str = "org.freedesktop.systemd1";
pub(super) const LOGIN: &str = "org.freedesktop.login1";
const UNIT: &str = "chrome-remote-desktop@gnoppix.service";
const TEMPLATE: &str = "chrome-remote-desktop@.service";
const X11_TEMPLATE: &str = "chrome-remote-desktop-x11-session@.service";
const GLOBAL: &str = "chrome-remote-desktop.service";
const BOOT_LINK: &str =
    "/etc/systemd/system/multi-user.target.wants/chrome-remote-desktop@gnoppix.service";
const PATTERNS: &[&str] = &[
    "chrome-remote-desktop@*", "chrome-remote-desktop-x11-session@*",
    GLOBAL,
];

type UnitRow = (String, String, String, String, String, String, OwnedObjectPath,
    u32, String, OwnedObjectPath);
type SessionRow = (String, u32, String, String, OwnedObjectPath);
type Change = (String, String, String);

#[zbus::proxy(interface = "org.freedesktop.systemd1.Manager",
    default_path = "/org/freedesktop/systemd1", gen_blocking = false)]
trait Manager {
    fn subscribe(&self) -> zbus::Result<()>;
    fn list_units_by_patterns(&self, states: &[&str], patterns: &[&str]) -> zbus::Result<Vec<UnitRow>>;
    fn list_unit_files_by_patterns(&self, states: &[&str], patterns: &[&str]) -> zbus::Result<Vec<(String, String)>>;
    fn get_unit(&self, name: &str) -> zbus::Result<OwnedObjectPath>;
    fn get_unit_file_state(&self, name: &str) -> zbus::Result<String>;
    fn get_unit_file_links(&self, name: &str, runtime: bool) -> zbus::Result<Vec<String>>;
    fn stop_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    fn disable_unit_files(&self, names: &[&str], runtime: bool) -> zbus::Result<Vec<Change>>;
    #[zbus(property)]
    fn virtualization(&self) -> zbus::Result<String>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Active,
    Stopped,
    Disabled,
    Removed,
}

impl Phase {
    fn enabled(self) -> bool {
        matches!(self, Self::Active | Self::Stopped)
    }
}

fn targeted(name: &str) -> bool {
    name.starts_with("chrome-remote-desktop@")
        || name.starts_with("chrome-remote-desktop-x11-session@")
        || name == GLOBAL
}

fn check_loaded(name: &str, state: &str, job: u32, phase: Phase) -> Result<()> {
    let expected = if name == UNIT && phase == Phase::Active { "active" } else { "inactive" };
    ensure!(targeted(name) && state == expected && job == 0, "conflicting CRD invocation");
    Ok(())
}

fn check_file(name: &str, state: &str, phase: Phase) -> Result<()> {
    let valid = if name == UNIT {
        state == if phase.enabled() { "enabled" } else { "disabled" }
    } else {
        matches!(state, "disabled" | "static" | "masked" | "indirect")
            || (name == TEMPLATE && phase.enabled() && state == "enabled")
    };
    ensure!(targeted(name) && valid, "conflicting CRD enablement");
    Ok(())
}

fn check_links(name: &str, runtime: bool, links: &[String], phase: Phase) -> Result<()> {
    if !runtime && phase.enabled() && matches!(name, UNIT | TEMPLATE) {
        ensure!(matches!(links, [link] if link == BOOT_LINK), "ambiguous CRD boot links");
    } else {
        ensure!(links.is_empty(), "unexpected unit disable scope");
    }
    Ok(())
}

fn missing_file(phase: Phase, error: &str) -> bool {
    phase == Phase::Removed && matches!(error, "org.freedesktop.systemd1.NoSuchUnitFile"
        | "org.freedesktop.DBus.Error.FileNotFound")
}

fn basename(path: &str) -> Result<&str> {
    Path::new(path).file_name().and_then(|s| s.to_str()).context("invalid unit path")
}

// GetUnitFileLinks is systemd's dry-run disable: a template also matches
// other instances, and Also= can contribute links outside either family.
// The manager may still return dangling links after a package disappears.
async fn dependency_links(manager: &ManagerProxy<'_>, phase: Phase) -> Result<()> {
    for name in [TEMPLATE, X11_TEMPLATE, GLOBAL, UNIT] {
        for runtime in [false, true] {
            match manager.get_unit_file_links(name, runtime).await {
                Ok(links) => check_links(name, runtime, &links, phase)?,
                Err(zbus::Error::MethodError(error, _, _)) if missing_file(phase, error.as_str()) => {
                    ensure!(matches!(manager.get_unit_file_state(name).await,
                        Err(zbus::Error::MethodError(error, _, _)) if missing_file(phase, error.as_str())),
                        "unit link inventory unavailable");
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

fn guest_manager(virtualization: &str) -> Result<()> {
    ensure!(virtualization == "lxc", "not the LXC service manager");
    Ok(())
}

async fn manager(guest: &Guest) -> Result<ManagerProxy<'_>> {
    let manager = ManagerProxy::builder(&guest.bus).destination(guest.system.as_str())?
        .cache_properties(CacheProperties::No).build().await?;
    guest_manager(&manager.virtualization().await?)?;
    Ok(manager)
}

#[derive(PartialEq, Eq)]
pub(super) struct Invocation {
    id: uuid::Uuid,
    pid: u32,
    login: Login,
}

#[derive(PartialEq, Eq)]
struct Login {
    id: String,
    path: OwnedObjectPath,
}

impl Login {
    fn matches(&self, id: &str, path: &OwnedObjectPath) -> Result<bool> {
        let same = self.id == id;
        ensure!(same == (&self.path == path), "CRD login rebound");
        Ok(same)
    }

    fn pending(&self, sessions: &[SessionRow]) -> Result<bool> {
        let mut found = false;
        for (id, uid, user, _, path) in sessions {
            if self.matches(id, path)? {
                ensure!(!found && *uid == UID && user == USER, "CRD login owner changed");
                found = true;
            }
        }
        Ok(found)
    }
}

async fn active_invocation(guest: &Guest, path: &OwnedObjectPath) -> Result<(uuid::Uuid, u32)> {
    let unit = Proxy::new(&guest.bus, guest.system.as_str(), path.as_str(),
        "org.freedesktop.systemd1.Unit").await?;
    let service = Proxy::new(&guest.bus, guest.system.as_str(), path.as_str(),
        "org.freedesktop.systemd1.Service").await?;
    let pid: u32 = service.get_property("MainPID").await?;
    let id = uuid::Uuid::from_slice(&unit.get_property::<Vec<u8>>("InvocationID").await?)?;
    ensure!(!id.is_nil() && pid > 1
        && unit.get_property::<String>("Id").await? == UNIT
        && basename(&unit.get_property::<String>("FragmentPath").await?)? == TEMPLATE
        && service.get_property::<String>("Type").await? == "simple"
        && service.get_property::<String>("User").await? == USER
        && !service.get_property::<bool>("DynamicUser").await?
        && service.get_property::<String>("PAMName").await? == "chrome-remote-desktop"
        && owns_leader(&fs::read_to_string(format!("/proc/{pid}/status"))?),
        "wrong CRD invocation owner");
    // A stop must not stop another unit or activate a replacement.
    for property in ["ConsistsOf", "BoundBy", "RequiredBy", "PropagatesStopTo", "UpheldBy",
        "OnSuccess", "OnFailure"] {
        ensure!(unit.get_property::<Vec<String>>(property).await?.is_empty(),
            "unsafe CRD stop dependency");
    }
    Ok((id, pid))
}

async fn login_manager(guest: &Guest) -> Result<Proxy<'_>> {
    Ok(Proxy::new(&guest.bus, guest.login.as_str(), "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager").await?)
}

async fn sessions(login: &Proxy<'_>) -> Result<Vec<SessionRow>> {
    let rows: Vec<SessionRow> = login.call("ListSessions", &()).await?;
    ensure!(rows.len() <= 128, "oversized session inventory");
    Ok(rows)
}

async fn check_logins(
    guest: &Guest,
    expected: Option<(uuid::Uuid, u32)>,
    released: Option<&Login>,
) -> Result<Option<Invocation>> {
    let rows = sessions(&login_manager(guest).await?).await?;
    if let Some(login) = released {
        ensure!(!login.pending(&rows)?, "CRD login still registered");
    }
    let mut found = None;
    for (session_id, uid, user, _, path) in rows {
        let session = Proxy::new(&guest.bus, guest.login.as_str(), path.as_str(),
            "org.freedesktop.login1.Session").await?;
        let service: String = session.get_property("Service").await?;
        if service.starts_with("chrome-remote-desktop") {
            // The upstream Type=simple service opens PAM before exec;
            // --new-session execs in place rather than daemonizing.
            let leader: u32 = session.get_property("Leader").await?;
            let (id, pid) = expected.context("unexpected CRD login")?;
            ensure!(found.is_none() && uid == UID && user == USER && !session_id.is_empty()
                && service == "chrome-remote-desktop" && pid == leader, "unexpected CRD session");
            drop(session);
            found = Some(Invocation { id, pid, login: Login { id: session_id, path } });
        }
    }
    ensure!(found.is_some() == expected.is_some(), "unconfirmed CRD login");
    Ok(found)
}

async fn inspect(guest: &Guest, phase: Phase, released: Option<&Login>) -> Result<Option<Invocation>> {
    guest.check().await?;
    let manager = manager(guest).await?;
    let files = manager.list_unit_files_by_patterns(&[], PATTERNS).await?;
    ensure!(files.len() <= 128, "oversized unit file inventory");
    for (path, state) in files {
        check_file(basename(&path)?, &state, phase)?;
    }
    dependency_links(&manager, phase).await?;
    match manager.get_unit_file_state(UNIT).await {
        Ok(state) => check_file(UNIT, &state, phase)?,
        Err(zbus::Error::MethodError(name, _, _)) if missing_file(phase, name.as_str()) => {}
        Err(error) => return Err(error.into()),
    }

    let units = manager.list_units_by_patterns(&[], PATTERNS).await?;
    ensure!(units.len() <= 128, "oversized unit inventory");
    let mut target = None;
    for (name, _, load, state, _, following, path, job, _, _) in units {
        check_loaded(&name, &state, job, phase)?;
        ensure!(following.is_empty(), "unexpected unit alias");
        if name == UNIT {
            ensure!(target.is_none() && (load == "loaded"
                || (phase == Phase::Removed && load == "not-found")), "ambiguous CRD unit");
            target = Some(path);
        }
    }
    let invocation = match manager.get_unit(UNIT).await {
        Ok(path) => {
            ensure!(target.as_ref() == Some(&path), "CRD unit changed during inspection");
            if phase == Phase::Active {
                Some(active_invocation(guest, &path).await?)
            } else {
                let service = Proxy::new(&guest.bus, guest.system.as_str(), path.as_str(),
                    "org.freedesktop.systemd1.Service").await?;
                ensure!(service.get_property::<u32>("MainPID").await? == 0
                    && service.get_property::<u32>("ControlPID").await? == 0,
                    "CRD process still present");
                None
            }
        }
        Err(zbus::Error::MethodError(name, _, _)) if phase != Phase::Active && target.is_none()
            && name.as_str() == "org.freedesktop.systemd1.NoSuchUnit" => None,
        Err(error) => return Err(error.into()),
    };
    let invocation = check_logins(guest, invocation, released).await?;
    guest.check().await?;
    Ok(invocation)
}

fn completed(expected: &str, id: u32, path: &str, name: &str, result: &str) -> Result<bool> {
    if path != expected {
        ensure!(!targeted(name), "competing CRD job");
        return Ok(false);
    }
    ensure!(id != 0 && expected == format!("/org/freedesktop/systemd1/job/{id}")
        && name == UNIT && result == "done", "wrong or unsuccessful stop job");
    Ok(true)
}

pub(super) async fn preflight(guest: &Guest) -> Result<Invocation> {
    inspect(guest, Phase::Active, None).await?.context("no approved running service")
}

pub(super) async fn retire(guest: &Guest, expected: Invocation) -> Result<()> {
    let manager = manager(guest).await?;
    manager.subscribe().await?;
    let mut jobs = manager.inner().receive_signal("JobRemoved").await?;
    let login = login_manager(guest).await?;
    let mut releases = login.receive_signal("SessionRemoved").await?;
    ensure!(preflight(guest).await? == expected, "CRD invocation changed");
    tokio::time::timeout(Duration::from_secs(30), async {
        // Do not replace a competing job, force-kill or retry a timed-out stop.
        let stop = manager.stop_unit(UNIT, "fail").await?;
        let mut done = false;
        for _ in 0..256 {
            let event = jobs.next().await.context("lost systemd job stream")?;
            let (id, path, name, result): (u32, OwnedObjectPath, String, String) =
                event.body().deserialize()?;
            if completed(stop.as_str(), id, path.as_str(), &name, &result)? {
                done = true;
                break;
            }
        }
        ensure!(done, "systemd job stream exceeded its bound");

        // PAM cleanup can trail JobRemoved. Observe once, then consume the
        // already-armed login1 stream only if the pinned session remains.
        if expected.login.pending(&sessions(&login).await?)? {
            let mut released = false;
            for _ in 0..128 {
                let event = releases.next().await.context("lost login1 removal stream")?;
                let (id, path): (String, OwnedObjectPath) = event.body().deserialize()?;
                if expected.login.matches(&id, &path)? {
                    released = true;
                    break;
                }
            }
            ensure!(released, "login1 removal stream exceeded its bound");
        }
        inspect(guest, Phase::Stopped, Some(&expected.login)).await
    }).await??;
    let mut changed = manager.inner().receive_signal("UnitFilesChanged").await?;
    let changes = manager.disable_unit_files(&[UNIT], false).await?;
    ensure!(matches!(changes.as_slice(), [(kind, path, _)] if kind == "unlink" && path == BOOT_LINK),
        "disable did not match the approved dry run");
    tokio::time::timeout(Duration::from_secs(5), changed.next()).await?
        .context("lost unit file notification")?;
    before_remove(guest).await
}

pub(super) async fn before_remove(guest: &Guest) -> Result<()> {
    inspect(guest, Phase::Disabled, None).await?;
    Ok(())
}

pub(super) async fn verify(guest: &Guest) -> Result<()> {
    inspect(guest, Phase::Removed, None).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_virtualization_cannot_authorize_guest_management() {
        assert!(guest_manager("lxc").is_ok());
        for platform in ["", "none", "kvm", "lxc-libvirt", "docker"] {
            assert!(guest_manager(platform).is_err());
        }
    }

    #[test]
    fn prerm_targets_include_x11_companions_and_the_debhelper_service() {
        for name in [
            "chrome-remote-desktop@other.service",
            "chrome-remote-desktop-x11-session@other.service",
            "chrome-remote-desktop-x11-session@gnoppix.service",
            "chrome-remote-desktop.service",
        ] {
            assert!(check_loaded(name, "active", 0, Phase::Active).is_err());
            assert!(check_loaded(name, "inactive", 91, Phase::Disabled).is_err());
            assert!(check_file(name, "enabled", Phase::Active).is_err());
            assert!(check_file(name, "enabled-runtime", Phase::Disabled).is_err());
        }
    }

    #[test]
    fn dry_run_must_match_only_the_approved_persistent_enablement() {
        let boot = "/etc/systemd/system/multi-user.target.wants/chrome-remote-desktop@gnoppix.service";
        let other = "/etc/systemd/system/multi-user.target.wants/chrome-remote-desktop@other.service";
        let also = "/etc/systemd/system/graphical.target.wants/lightdm.service";
        for query in [UNIT, TEMPLATE] {
            assert!(check_links(query, false, &[boot.into()], Phase::Active).is_ok());
            assert!(check_links(query, false, &[], Phase::Active).is_err());
            assert!(check_links(query, false, &[boot.into(), other.into()], Phase::Active).is_err());
            assert!(check_links(query, false, &[boot.into(), also.into()], Phase::Stopped).is_err());
            assert!(check_links(query, true, &[boot.into()], Phase::Stopped).is_err());
            assert!(check_links(query, false, &[boot.into()], Phase::Disabled).is_err());
            assert!(check_links(query, false, &[], Phase::Removed).is_ok());
        }
        assert!(check_links(UNIT, false,
            &["/etc/systemd/system/graphical.target.wants/chrome-remote-desktop@gnoppix.service".into()],
            Phase::Active).is_err());
        for query in ["chrome-remote-desktop-x11-session@.service", "chrome-remote-desktop.service"] {
            assert!(check_links(query, false, &[boot.into()], Phase::Active).is_err());
            assert!(check_links(query, true, &[other.into()], Phase::Removed).is_err());
        }
    }

    #[test]
    fn only_a_definitive_missing_file_after_removal_can_explain_absence() {
        let absent = "org.freedesktop.DBus.Error.FileNotFound";
        assert!(missing_file(Phase::Removed, absent));
        assert!(!missing_file(Phase::Disabled, absent));
        for error in ["org.freedesktop.DBus.Error.AccessDenied", "org.freedesktop.DBus.Error.NoReply",
            "org.freedesktop.DBus.Error.UnknownMethod", "org.freedesktop.systemd1.NoSuchUnit"] {
            assert!(!missing_file(Phase::Removed, error));
        }
    }

    #[test]
    fn login_release_needs_both_session_pins_and_rejects_rebinding() {
        let path = OwnedObjectPath::try_from("/org/freedesktop/login1/session/c8").unwrap();
        let other = OwnedObjectPath::try_from("/org/freedesktop/login1/session/c9").unwrap();
        let login = Login { id: "c8".into(), path: path.clone() };
        assert!(!login.matches("c9", &other).unwrap());
        assert!(login.matches("c9", &path).is_err());
        assert!(login.matches("c8", &other).is_err());
        assert!(login.matches("c8", &path).unwrap());
        assert!(!login.pending(&[]).unwrap());
        let row = ("c8".into(), 1000, "gnoppix".into(), String::new(), path);
        assert!(login.pending(std::slice::from_ref(&row)).unwrap());
        assert!(login.pending(&[row.clone(), row.clone()]).is_err());
        let mut changed = row;
        changed.1 = 1001;
        assert!(login.pending(&[changed]).is_err());
    }

    #[test]
    fn job_completion_must_match_path_id_target_and_result() {
        let path = "/org/freedesktop/systemd1/job/17";
        assert!(completed(path, 17, path, UNIT, "done").unwrap());
        assert!(!completed(path, 7, "/org/freedesktop/systemd1/job/7", "other.service", "done").unwrap());
        assert!(completed(path, 18, path, UNIT, "done").is_err());
        assert!(completed(path, 17, path, "other.service", "done").is_err());
        assert!(completed(path, 17, path, UNIT, "canceled").is_err());
    }

    #[test]
    fn stop_acceptance_or_temporary_mask_is_not_retirement() {
        assert!(check_loaded(UNIT, "deactivating", 0, Phase::Removed).is_err());
        assert!(check_loaded(UNIT, "inactive", 5, Phase::Removed).is_err());
        assert!(check_loaded(UNIT, "inactive", 0, Phase::Removed).is_ok());
        assert!(check_file(UNIT, "masked-runtime", Phase::Removed).is_err());
        assert!(check_file(UNIT, "disabled", Phase::Removed).is_ok());
        assert!(check_file(UNIT, "enabled", Phase::Disabled).is_err());
    }
}
