//! Guest-only, read-only login resolution. There is deliberately no launch
//! decision here: login1 cannot attest the absence of a managed start job.

#[path = "desktop_adapter.rs"]
mod adapter;
pub(crate) use adapter::{NativePeer, Protocol};
use adapter::Process;

use std::{
    fs,
    os::{fd::OwnedFd, unix::fs::{FileTypeExt, MetadataExt}},
    path::Path,
    sync::Arc,
    time::Duration,
};

use _3tched_fs::mounted::{DesktopGuard, DesktopPhase, DesktopStatus, MountedNamespace};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use tokio::{net::UnixStream, time::{Instant, timeout_at}};
use uuid::Uuid;
use zbus::{
    Connection, Proxy, connection::AuthMechanism, fdo::DBusProxy,
    proxy::{CacheProperties, MethodFlags}, zvariant::{self, OwnedObjectPath, Type},
};

const LOGIN: &str = "org.freedesktop.login1";
const SYSTEMD: &str = "org.freedesktop.systemd1";

// Wire signatures from org.freedesktop.login1(5) and org.freedesktop.systemd1(5).
// The login1 plugin's ListSessions uses this same a(susso), but its dispatcher
// selects the ambient system bus. Only these read methods on pinned owners
// are available here. GetUnitByPID does not load or start a unit.
type SessionRow = (String, u32, String, String, OwnedObjectPath);

#[zbus::proxy(interface = "org.freedesktop.login1.Manager",
    default_path = "/org/freedesktop/login1", gen_blocking = false)]
trait LoginManager {
    #[zbus(no_autostart)]
    fn list_sessions(&self) -> zbus::Result<Vec<SessionRow>>;
    #[zbus(name = "GetSessionByPID", no_autostart)]
    fn session_by_pid(&self, pid: u32) -> zbus::Result<OwnedObjectPath>;
    #[zbus(no_autostart)]
    fn get_user(&self, uid: u32) -> zbus::Result<OwnedObjectPath>;
}

#[zbus::proxy(interface = "org.freedesktop.systemd1.Manager",
    default_path = "/org/freedesktop/systemd1", gen_blocking = false)]
trait ServiceManager {
    #[zbus(name = "GetUnitByPID", no_autostart)]
    fn unit_by_pid(&self, pid: u32) -> zbus::Result<OwnedObjectPath>;
}

#[zbus::proxy(interface = "org.freedesktop.systemd1.Service", assume_defaults = false, gen_blocking = false)]
trait UserService {
    #[zbus(property, name = "MainPID")]
    fn main_pid(&self) -> zbus::Result<u32>;
}

// GetAll returns a{sv}. Require each field, including false-valued lock and
// remote indicators: a missing property must never deserialize as permission.
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
struct Session {
    #[serde(with = "zvariant::as_value")]
    id: String,
    #[serde(with = "zvariant::as_value")]
    user: (u32, OwnedObjectPath),
    #[serde(with = "zvariant::as_value")]
    name: String,
    #[serde(with = "zvariant::as_value")]
    timestamp_monotonic: u64,
    #[serde(with = "zvariant::as_value", rename = "Type")]
    kind: String,
    #[serde(with = "zvariant::as_value")]
    class: String,
    #[serde(with = "zvariant::as_value")]
    display: String,
    #[serde(with = "zvariant::as_value")]
    state: String,
    #[serde(with = "zvariant::as_value")]
    active: bool,
    #[serde(with = "zvariant::as_value")]
    remote: bool,
    #[serde(with = "zvariant::as_value")]
    locked_hint: bool,
    #[serde(with = "zvariant::as_value")]
    leader: u32,
    #[serde(with = "zvariant::as_value")]
    scope: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct User {
    #[serde(with = "zvariant::as_value", rename = "UID")]
    uid: u32,
    #[serde(with = "zvariant::as_value")]
    name: String,
    #[serde(with = "zvariant::as_value")]
    runtime_path: String,
    #[serde(with = "zvariant::as_value")]
    service: String,
    #[serde(with = "zvariant::as_value")]
    display: (String, OwnedObjectPath),
    #[serde(with = "zvariant::as_value")]
    state: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Unit {
    #[serde(with = "zvariant::as_value")]
    id: String,
    #[serde(with = "zvariant::as_value", rename = "InvocationID")]
    invocation: Vec<u8>,
    #[serde(with = "zvariant::as_value")]
    active_state: String,
    #[serde(with = "zvariant::as_value")]
    sub_state: String,
    #[serde(with = "zvariant::as_value")]
    job: (u32, OwnedObjectPath),
}

trait Properties: serde::de::DeserializeOwned + Type {
    const INTERFACE: &'static str;
}

macro_rules! properties {
    ($ty:ty, $interface:literal) => {
        impl Type for $ty {
            const SIGNATURE: &'static zvariant::Signature =
                <std::collections::HashMap<String, zvariant::OwnedValue> as Type>::SIGNATURE;
        }
        impl Properties for $ty {
            const INTERFACE: &'static str = $interface;
        }
    };
}

properties!(Session, "org.freedesktop.login1.Session");
properties!(User, "org.freedesktop.login1.User");
properties!(Unit, "org.freedesktop.systemd1.Unit");

fn runtime_path(uid: u32, path: &str) -> Result<&Path> {
    ensure!(uid != 0 && path == format!("/run/user/{uid}"), "untrusted session runtime");
    Ok(Path::new(path))
}

fn native_protocol(class: &str, kind: &str, display: &str) -> Result<Option<Protocol>> {
    match (class, kind) {
        ("user", "wayland") => Ok(Some(Protocol::Wayland)),
        ("user", "x11") => {
            let number = display.strip_prefix(':').context("non-local X display")?;
            ensure!(number.parse::<u16>().is_ok_and(|n| n.to_string() == number),
                "invalid X display");
            Ok(Some(Protocol::X11))
        }
        ("user", "tty") | ("manager" | "background", "unspecified") if display.is_empty() => Ok(None),
        _ => bail!("unrecognized guest session"),
    }
}

fn select_graphical(
    previous: Option<Protocol>, active: bool, locked: bool, remote: bool, state: &str,
) -> Result<()> {
    ensure!(previous.is_none(), "multiple graphical sessions");
    ensure!(active && !locked && !remote && state == "active", "graphical session unavailable");
    Ok(())
}

struct Bus {
    connection: Connection,
    peer: Process,
    socket: (u64, u64),
}

fn root_directory(path: &str) -> Result<()> {
    let dir = fs::symlink_metadata(path)?;
    ensure!(dir.is_dir() && dir.uid() == 0 && dir.mode() & 0o022 == 0,
        "untrusted guest bus directory");
    Ok(())
}

/// Never interpret a D-Bus address (which could select another transport).
/// The only two paths are the protected guest system bus and the checked
/// login1 runtime directory's existing, user-manager-owned bus socket.
fn socket_identity(path: &Path, uid: u32) -> Result<(u64, u64)> {
    root_directory("/run")?;
    if uid == 0 {
        root_directory("/run/dbus")?;
    } else {
        root_directory("/run/user")?;
        let directory = fs::symlink_metadata(path.parent().context("missing user runtime")?)?;
        ensure!(directory.is_dir() && directory.uid() == uid && directory.mode() & 0o777 == 0o700,
            "session runtime is not private");
    }
    let socket = fs::symlink_metadata(path)?;
    ensure!(socket.file_type().is_socket() && socket.uid() == uid, "wrong bus socket owner");
    Ok((socket.dev(), socket.ino()))
}

impl Bus {
    async fn connect(path: &Path, uid: u32, manager: Option<(&Guest, &str)>) -> Result<Self> {
        let socket = socket_identity(path, uid)?;
        let stream = UnixStream::connect(path).await?;
        let peer = Process::socket(&stream, uid)?;
        if let Some((guest, service)) = manager {
            // Prove the existing socket activator from the system side
            // before sending even the authentication handshake to a user bus.
            guest.invocation(peer.pid, service, true).await?;
        } else {
            ensure!(uid == 0, "missing guest system authority");
        }
        ensure!(socket_identity(path, uid)? == socket, "bus socket replaced");
        peer.check()?;
        let connection = zbus::connection::Builder::unix_stream(stream)
            .auth_mechanism(AuthMechanism::External)
            .build().await?;
        Ok(Self { connection, peer, socket })
    }

    fn check(&self, path: &Path, uid: u32) -> Result<()> {
        self.peer.check()?;
        ensure!(socket_identity(path, uid)? == self.socket, "bus socket changed");
        Ok(())
    }
}

struct Owner {
    name: &'static str,
    unique: String,
    process: Process,
}

impl Owner {
    async fn credentials(bus: &Bus, name: &str, uid: u32) -> Result<(String, u32)> {
        let daemon = DBusProxy::new(&bus.connection).await?;
        // GetNameOwner never activates a service. All later proxy calls go
        // directly to this connection, never to the replaceable service name.
        let unique = daemon.get_name_owner(name.try_into()?).await?.to_string();
        ensure!(unique.starts_with(':'), "missing unique service owner");
        let creds = daemon.get_connection_credentials(unique.as_str().try_into()?).await?;
        ensure!(creds.unix_user_id() == Some(uid), "wrong service owner");
        Ok((unique, creds.process_id().context("missing service PID")?))
    }

    async fn pin(bus: &Bus, name: &'static str, uid: u32) -> Result<Self> {
        let (unique, pid) = Self::credentials(bus, name, uid).await?;
        let owner = Self { name, unique, process: Process::pin(pid, uid)? };
        owner.check(bus, uid).await?;
        Ok(owner)
    }

    async fn check(&self, bus: &Bus, uid: u32) -> Result<()> {
        let (unique, pid) = Self::credentials(bus, self.name, uid).await?;
        ensure!(unique == self.unique && pid == self.process.pid, "service replaced");
        self.process.check()
    }

    async fn properties<T: Properties>(&self, bus: &Bus, path: &OwnedObjectPath) -> Result<T> {
        let proxy = Proxy::new(&bus.connection, self.unique.as_str(), path.as_str(),
            "org.freedesktop.DBus.Properties").await?;
        proxy.call_with_flags("GetAll", MethodFlags::NoAutoStart.into(), &(T::INTERFACE,))
            .await?.context("missing guest properties")
    }
}

const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

struct Guest {
    bus: Bus,
    login: Owner,
    system: Owner,
    uid: u32,
}

#[derive(PartialEq, Eq)]
struct Login {
    path: OwnedObjectPath,
    session: Session,
    protocol: Protocol,
    runtime: String,
    user_service: String,
    invocation: Uuid,
}

impl Guest {
    async fn open(uid: u32) -> Result<Self> {
        let bus = Bus::connect(Path::new(SYSTEM_BUS), 0, None).await?;
        let system = Owner::pin(&bus, SYSTEMD, 0).await?;
        ensure!(system.process.pid == 1, "not the guest service manager");
        let login = Owner::pin(&bus, LOGIN, 0).await?;
        Ok(Self { bus, login, system, uid })
    }

    async fn check(&self) -> Result<()> {
        self.login.check(&self.bus, 0).await?;
        self.system.check(&self.bus, 0).await?;
        self.bus.check(Path::new(SYSTEM_BUS), 0)?;
        ensure!(adapter::agent_uid()? == self.uid, "agent user changed");
        Ok(())
    }

    async fn manager(&self) -> Result<LoginManagerProxy<'_>> {
        Ok(LoginManagerProxy::builder(&self.bus.connection)
            .destination(self.login.unique.as_str())?.build().await?)
    }

    async fn invocation(&self, pid: u32, expected: &str, user_manager: bool) -> Result<Uuid> {
        let manager = ServiceManagerProxy::builder(&self.bus.connection)
            .destination(self.system.unique.as_str())?.build().await?;
        let path = manager.unit_by_pid(pid).await?;
        let unit: Unit = self.system.properties(&self.bus, &path).await?;
        ensure!(unit.id == expected && unit.active_state == "active" && unit.sub_state == "running"
            && unit.job.0 == 0, "inactive or changing session unit");
        if user_manager {
            let service = UserServiceProxy::builder(&self.bus.connection)
                .destination(self.system.unique.as_str())?.path(path.as_str())?
                .cache_properties(CacheProperties::No).build().await?;
            ensure!(service.main_pid().await? == pid, "unverified user manager");
        }
        let id = Uuid::from_slice(&unit.invocation)?;
        ensure!(!id.is_nil(), "missing session invocation");
        Ok(id)
    }

    async fn snapshot(&self) -> Result<Option<Login>> {
        let manager = self.manager().await?;
        let rows = manager.list_sessions().await?;
        ensure!(rows.len() <= 128, "login inventory exceeds bound");
        let mut selected: Option<(Protocol, Session, OwnedObjectPath)> = None;
        let mut count = 0;
        for (id, uid, name, _, path) in rows {
            if uid != self.uid { continue; }
            count += 1;
            ensure!(count <= 8 && !id.is_empty() && path.as_str().starts_with("/org/freedesktop/login1/session/"),
                "invalid session inventory");
            let session: Session = self.login.properties(&self.bus, &path).await?;
            ensure!(session.id == id && session.name == name && session.user.0 == uid,
                "login session changed");
            let Some(protocol) = native_protocol(&session.class, &session.kind, &session.display)?
                else { continue };
            select_graphical(selected.as_ref().map(|row| row.0), session.active,
                session.locked_hint, session.remote, &session.state)?;
            selected = Some((protocol, session, path));
        }
        let Some((protocol, session, path)) = selected else { return Ok(None) };
        ensure!(session.leader > 1 && session.timestamp_monotonic > 0
            && session.scope.ends_with(".scope")
            && manager.session_by_pid(session.leader).await? == path,
            "invalid graphical session leader");
        let user_path = manager.get_user(self.uid).await?;
        ensure!(session.user.1 == user_path, "session user changed");
        let user: User = self.login.properties(&self.bus, &user_path).await?;
        ensure!(user.uid == self.uid && user.name == session.name && user.state == "active"
            && user.display.0 == session.id && user.display.1 == path
            && user.service == format!("user@{}.service", self.uid),
            "unverified graphical session user");
        runtime_path(self.uid, &user.runtime_path)?;
        let invocation = self.invocation(session.leader, &session.scope, false).await?;
        Ok(Some(Login {
            path, session, protocol, invocation,
            runtime: user.runtime_path, user_service: user.service,
        }))
    }
}

/// Constructible only by the agent-side JOIN_AGENT ioctl, not from a door's
/// guard (both descriptors can otherwise observe Prepare).
pub(crate) struct Joined {
    mount: Arc<MountedNamespace>,
    guard: DesktopGuard,
    initial: DesktopStatus,
    deadline: Instant,
}

impl Joined {
    async fn join(fd: OwnedFd, deadline: Instant) -> Result<Self> {
        tokio::task::spawn_blocking(move || {
            let mount = crate::container_ui::open_own_mount(Path::new(crate::container_ui::UI_MOUNT))?;
            ensure!(Instant::now() < deadline, "expired desktop handoff");
            let guard = mount.desktop_guard(fd)?;
            let initial = guard.status()?;
            ensure!(initial.phase == DesktopPhase::Prepare, "guard no longer preparing");
            Ok(Self { mount: Arc::new(mount), guard, initial, deadline })
        }).await?
    }

    async fn check(&self) -> Result<()> {
        let mount = self.mount.clone();
        tokio::task::spawn_blocking(move || mount.verify_binding()).await??;
        ensure!(self.guard.status()? == self.initial && Instant::now() < self.deadline,
            "desktop preparation ended");
        Ok(())
    }

    async fn during_prepare<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        timeout_at(self.deadline, async {
            self.check().await?;
            let result = tokio::select! {
                biased;
                _ = self.guard.changed() => bail!("desktop guard revoked"),
                result = work => result?,
            };
            self.check().await?;
            Ok(result)
        }).await?
    }

    pub(crate) fn guard(&self) -> &DesktopGuard { &self.guard }
}

pub(crate) enum Resolution {
    /// Not evidence of absence: a service invocation or job may still exist.
    NoGraphicalLogin(Joined),
    Candidate(Candidate),
}

pub(crate) struct Candidate {
    joined: Joined,
    guest: Guest,
    login: Login,
    leader: Process,
    user_bus: Bus,
    user_manager: Owner,
    user_invocation: Uuid,
}

/// Called only by trusted guest activation. The deadline is inherited from
/// Prepare; neither discovery nor a later binding gets a new two-second budget.
pub(crate) async fn resolve(fd: OwnedFd, deadline: Instant) -> Result<Resolution> {
    let deadline = deadline.min(Instant::now() + Duration::from_secs(2));
    ensure!(Instant::now() < deadline, "expired desktop preparation");
    let uid = adapter::agent_uid()?;
    let joined = timeout_at(deadline, Joined::join(fd, deadline)).await??;
    let evidence = joined.during_prepare(async {
        let guest = Guest::open(uid).await?;
        let Some(login) = guest.snapshot().await? else {
            guest.check().await?;
            return Ok(None);
        };
        let leader = Process::pin(login.session.leader, uid)?;
        let user_path = Path::new(&login.runtime).join("bus");
        let user_bus = Bus::connect(&user_path, uid, Some((&guest, &login.user_service))).await?;
        // Require the existing user manager's socket activation, not any
        // same-UID bus that happens to answer at the runtime pathname.
        let user_invocation = guest.invocation(user_bus.peer.pid, &login.user_service, true).await?;
        let user_manager = Owner::pin(&user_bus, SYSTEMD, uid).await?;
        ensure!(user_manager.process.pid == user_bus.peer.pid, "foreign session bus");
        ensure!(guest.snapshot().await?.as_ref() == Some(&login), "login changed during resolution");
        guest.check().await?;
        user_manager.check(&user_bus, uid).await?;
        user_bus.check(&user_path, uid)?;
        leader.check()?;
        Ok(Some((guest, login, leader, user_bus, user_manager, user_invocation)))
    }).await?;
    match evidence {
        None => Ok(Resolution::NoGraphicalLogin(joined)),
        Some((guest, login, leader, user_bus, user_manager, user_invocation)) =>
            Ok(Resolution::Candidate(Candidate {
                joined, guest, login, leader, user_bus, user_manager, user_invocation,
            })),
    }
}

impl Candidate {
    pub(crate) fn protocol(&self) -> Protocol { self.login.protocol }

    /// The native adapter owns and authenticates this connection. Matching
    /// kernel and manager evidence is necessary, not a protocol handshake.
    pub(crate) async fn bind<'peer>(self, peer: NativePeer<'peer>) -> Result<Workspace<'peer>> {
        let process = self.joined.during_prepare(async {
            peer.pin(self.guest.uid, self.leader.pid, self.protocol(),
                &self.login.session.display, Path::new(&self.login.runtime))
        }).await?;
        let workspace = Workspace { candidate: self, peer, process };
        workspace.revalidate().await?;
        Ok(workspace)
    }
}

/// Matched *ownership* during preparation. Neither this type nor its scope
/// invocation is a capture permission, a readiness report or a launch token.
pub(crate) struct Workspace<'a> {
    candidate: Candidate,
    peer: NativePeer<'a>,
    process: Process,
}

impl Workspace<'_> {
    pub(crate) fn guard(&self) -> &DesktopGuard { self.candidate.joined.guard() }

    pub(crate) async fn revalidate(&self) -> Result<Uuid> {
        let current = &self.candidate;
        let guest = &current.guest;
        let login = &current.login;
        current.joined.during_prepare(async {
            self.peer.revalidate(&self.process)?;
            let manager = guest.manager().await?;
            ensure!(manager.session_by_pid(self.process.pid).await? == login.path
                && guest.invocation(self.process.pid, &login.session.scope, false).await? == login.invocation,
                "display peer outside the login invocation");
            let user = &current.user_manager;
            user.check(&current.user_bus, guest.uid).await?;
            ensure!(guest.invocation(user.process.pid, &login.user_service, true).await? == current.user_invocation,
                "user manager invocation changed");
            ensure!(guest.snapshot().await?.as_ref() == Some(login), "workspace changed");
            guest.check().await?;
            current.user_bus.check(&Path::new(&login.runtime).join("bus"), guest.uid)?;
            current.leader.check()?;
            self.peer.revalidate(&self.process)?;
            Ok(login.invocation)
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_xwayland_display_is_not_a_second_protocol() {
        assert_eq!(native_protocol("user", "wayland", ":1").unwrap(), Some(Protocol::Wayland));
        assert_eq!(native_protocol("user", "x11", ":1").unwrap(), Some(Protocol::X11));
        for display in ["", "hostname:0", ":0/../1", ":+1"] {
            assert!(native_protocol("user", "x11", display).is_err());
        }
        assert!(native_protocol("user", "unknown", ":0").is_err());
        assert!(native_protocol("greeter", "wayland", "").is_err());
    }

    #[test]
    fn no_graphical_evidence_is_distinct_from_ambiguity_or_an_inaccessible_login() {
        assert_eq!(native_protocol("user", "tty", "").unwrap(), None);
        assert!(native_protocol("user", "tty", ":0").is_err());
        assert!(select_graphical(Some(Protocol::X11), true, false, false, "active").is_err());
        assert!(select_graphical(None, true, true, false, "active").is_err());
        assert!(select_graphical(None, true, false, true, "active").is_err());
        assert!(select_graphical(None, false, false, false, "closing").is_err());
    }

    #[test]
    fn only_a_canonical_runtime_directory_of_the_designated_user_is_usable() {
        assert!(runtime_path(1234, "/run/user/1234").is_ok());
        for path in ["/run/user/123", "/run/user/1234/../1234", "/tmp/bus", "unix:path=/run/user/1234"] {
            assert!(runtime_path(1234, path).is_err());
        }
        assert!(runtime_path(0, "/run/user/0").is_err());
    }
}
