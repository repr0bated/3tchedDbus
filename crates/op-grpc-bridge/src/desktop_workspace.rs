//! Guest-only, read-only login resolution. There is deliberately no launch
//! decision here: login1 cannot attest the absence of a managed start job.

#[path = "desktop_adapter.rs"]
mod adapter;
#[path = "desktop_agent.rs"]
pub(crate) mod agent;
#[path = "desktop_launch.rs"]
mod launch;
#[path = "desktop_stream.rs"]
pub(crate) mod stream;
pub(crate) use adapter::{NativePeer, Protocol};

/// Output-only standalone probe for the live XFCE JSON Patch stream.
pub async fn desktop_probe(display: String, seconds: u64) -> Result<()> {
    stream::standalone_probe(&display, seconds).await
}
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
// selects the ambient system bus. These proxies target pinned owners only.
// Only the admitted root door may reference or submit the fixed launch unit.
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
    #[zbus(no_autostart)]
    fn get_unit(&self, name: &str) -> zbus::Result<OwnedObjectPath>;
    #[zbus(no_autostart)]
    fn ref_unit(&self, name: &str) -> zbus::Result<()>;
    #[zbus(no_autostart)]
    fn get_unit_file_state(&self, name: &str) -> zbus::Result<String>;
    #[zbus(no_autostart)]
    fn list_jobs(&self) -> zbus::Result<Vec<(u32, String, String, String, OwnedObjectPath, OwnedObjectPath)>>;
    #[zbus(no_autostart)]
    fn start_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    #[zbus(name = "GetUnitByPID", no_autostart)]
    fn unit_by_pid(&self, pid: u32) -> zbus::Result<OwnedObjectPath>;
    #[zbus(no_autostart)]
    fn get_unit_processes(&self, name: &str) -> zbus::Result<ScopePids>;
}

// GetUnitProcesses returns a(sus). Bound the response while decoding, not
// after allocating a command string and cgroup path for every process.
struct ScopePids(Vec<u32>);

impl Type for ScopePids {
    const SIGNATURE: &'static zvariant::Signature = <Vec<(String, u32, String)> as Type>::SIGNATURE;
}

impl<'de> Deserialize<'de> for ScopePids {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ScopePids;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a bounded session process list")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut rows: A) -> Result<ScopePids, A::Error> {
                let mut pids = Vec::new();
                while let Some((_, pid, _)) = rows.next_element::<(&str, u32, &str)>()? {
                    if pids.len() == 512 {
                        return Err(serde::de::Error::custom("session process inventory exceeds bound"));
                    }
                    pids.push(pid);
                }
                Ok(ScopePids(pids))
            }
        }
        decoder.deserialize_seq(Visitor)
    }
}

#[zbus::proxy(interface = "org.freedesktop.systemd1.Service", assume_defaults = false, gen_blocking = false)]
trait UserService {
    #[zbus(property, name = "MainPID")]
    fn main_pid(&self) -> zbus::Result<u32>;
    #[zbus(property)]
    fn user(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn dynamic_user(&self) -> zbus::Result<bool>;
    #[zbus(property, name = "PAMName")]
    fn pam_name(&self) -> zbus::Result<String>;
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
    service: String,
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
    load_state: String,
    #[serde(with = "zvariant::as_value")]
    active_state: String,
    #[serde(with = "zvariant::as_value")]
    sub_state: String,
    #[serde(with = "zvariant::as_value")]
    job: (u32, OwnedObjectPath),
}

pub(super) fn quiet(unit: &Unit, expected: &str, main: u32, control: u32) -> bool {
    unit.id == expected && unit.load_state == "loaded" && unit.active_state == "inactive"
        && unit.sub_state == "dead" && unit.job.0 == 0 && main == 0 && control == 0
}

/// A start job adopts a launch only when the observed pair names that job and
/// a real invocation. Absence of an unrelated session is not that pair.
pub(super) fn resolve_stop(target: _3tched_fs::mounted::StopTarget, observed: Option<(Uuid, Uuid)>)
    -> Result<Option<Uuid>, ()>
{
    match target {
        _3tched_fs::mounted::StopTarget::AbsentOnly => Ok(None),
        _3tched_fs::mounted::StopTarget::Running(generation) => Ok(Some(generation)),
        _3tched_fs::mounted::StopTarget::Starting(job) => {
            let (seen, launch_id) = observed.ok_or(())?;
            if seen != job || launch_id.is_nil() { return Err(()); }
            Ok(Some(launch_id))
        }
    }
}

pub(super) fn exact_session(expected: Option<Uuid>, live: Option<(&str, Uuid)>) -> bool {
    matches!((expected, live), (Some(want), Some((pam, got))) if pam == launch::PAM && want == got)
}

impl Unit {
    fn running(&self, expected: &str) -> Result<Uuid> {
        ensure!(self.id == expected && self.load_state == "loaded" && self.active_state == "active"
            && self.sub_state == "running" && self.job.0 == 0, "inactive or changing session unit");
        let invocation = Uuid::from_slice(&self.invocation)?;
        ensure!(!invocation.is_nil(), "missing session invocation");
        Ok(invocation)
    }
}

// Chromium's remoting/host/installer/linux/chrome-remote-desktop@.service
// uses User=%i and PAMName=chrome-remote-desktop. Only observe that existing
// template. Not a default desktop, launch target, or authorization to stop it.
const REMOTE_PAM: &str = "chrome-remote-desktop";

fn remote_unit(name: &str) -> Result<String> {
    ensure!(name != "root" && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')),
        "invalid session account");
    Ok(format!("{REMOTE_PAM}@{name}.service"))
}

fn service_owner(name: &str, user: &str, main: u32, dynamic: bool) -> Result<()> {
    ensure!(!dynamic && name == user && main > 1, "wrong remote service owner");
    Ok(())
}

#[derive(PartialEq, Eq)]
struct External {
    path: OwnedObjectPath,
    invocation: Uuid,
    main: u32,
    pam: &'static str,
}

fn matches_launch(invocation: Uuid, main: u32, current: Uuid, leader: u32) -> bool {
    !invocation.is_nil() && invocation == current && main > 1 && main == leader
}

fn login_protocol(
    main: Option<(&str, u32)>, service: &str, leader: u32, class: &str, kind: &str, display: &str,
) -> Result<Option<Protocol>> {
    if !matches!(service, REMOTE_PAM | launch::PAM) {
        let protocol = native_protocol(class, kind, display)?;
        ensure!(main.is_none() || protocol.is_none(), "competing remote desktop invocation");
        return Ok(protocol);
    }
    // PAM precedes Xorg startup. Only this invocation's exact login may
    // omit Display. The actual peer is still required in the same scope.
    ensure!(main == Some((service, leader)) && class == "user" && kind == "x11",
        "unverified managed login scope");
    if display.is_empty() { Ok(Some(Protocol::X11)) } else { native_protocol(class, kind, display) }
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

fn trusted_directory(path: &str, mode: u32) -> bool {
    // Incus may remount /run sticky-writable. Its root-owned children
    // cannot then be replaced by another user; never relax their modes.
    mode & 0o022 == 0 || (path == "/run" && mode & 0o1000 != 0)
}

fn root_directory(path: &str) -> Result<()> {
    let dir = fs::symlink_metadata(path)?;
    ensure!(dir.is_dir() && dir.uid() == 0 && trusted_directory(path, dir.mode()),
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
        let peer = if manager.is_some() {
            Process::socket_service(&stream, uid)?
        } else {
            Process::socket(&stream, uid)?
        };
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

    /// Authenticate as the calling process. The peer must already be uid 1000's broker.
    /// A policy rejection stays an error; it is not evidence that the session is gone.
    pub(super) async fn observe_user_bus(uid: u32) -> Result<Self> {
        ensure!(uid == 1000, "untrusted session bus");
        let path = Path::new("/run/user/1000/bus");
        let socket = socket_identity(path, uid)?;
        let stream = UnixStream::connect(path).await?;
        let peer = Process::socket(&stream, uid)?;
        ensure!(socket_identity(path, uid)? == socket, "user bus replaced");
        peer.check()?;
        let connection = zbus::connection::Builder::unix_stream(stream)
            .auth_mechanism(AuthMechanism::External)
            .build().await?;
        Ok(Self { connection, peer, socket })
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

    async fn pin_service(bus: &Bus, name: &'static str, uid: u32) -> Result<Self> {
        let (unique, pid) = Self::credentials(bus, name, uid).await?;
        let owner = Self { name, unique, process: Process::pin_service(pid, uid)? };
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
    external: Option<External>,
    protocol: Protocol,
    runtime: String,
    user_service: String,
    invocation: Uuid,
}

async fn account(uid: u32) -> Result<String> {
    use nix::unistd::{Uid, User};
    tokio::task::spawn_blocking(move || {
        let user = User::from_uid(Uid::from_raw(uid))?.context("missing guest user")?;
        ensure!(User::from_name(&user.name)?.is_some_and(|it| it.uid.as_raw() == uid),
            "guest account changed");
        Ok(user.name)
    }).await?
}

fn empty_login_inventory(uid: u32, name: &str, rows: &[SessionRow], external: bool) -> bool {
    !external && rows.len() <= 128 && !rows.iter().any(|row| row.1 == uid || row.2 == name)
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

    async fn services(&self) -> Result<ServiceManagerProxy<'_>> {
        Ok(ServiceManagerProxy::builder(&self.bus.connection)
            .destination(self.system.unique.as_str())?.build().await?)
    }

    async fn service<'a>(&'a self, path: &'a OwnedObjectPath) -> Result<UserServiceProxy<'a>> {
        Ok(UserServiceProxy::builder(&self.bus.connection)
            .destination(self.system.unique.as_str())?.path(path.as_str())?
            .cache_properties(CacheProperties::No).build().await?)
    }

    async fn invocation(&self, pid: u32, expected: &str, user_manager: bool) -> Result<Uuid> {
        let path = self.services().await?.unit_by_pid(pid).await?;
        let unit: Unit = self.system.properties(&self.bus, &path).await?;
        let id = unit.running(expected)?;
        if user_manager {
            ensure!(self.service(&path).await?.main_pid().await? == pid, "unverified user manager");
        }
        Ok(id)
    }

    async fn external(&self, account: &str) -> Result<Option<External>> {
        let remote = self.service_owner(account, &remote_unit(account)?, REMOTE_PAM).await?;
        let managed = self.service_owner(account, launch::UNIT, launch::PAM).await?;
        ensure!(remote.is_none() || managed.is_none(), "multiple session services");
        Ok(remote.or(managed))
    }

    async fn service_owner(&self, account: &str, name: &str, pam: &'static str) -> Result<Option<External>> {
        let path = match self.services().await?.get_unit(name).await {
            Ok(path) => path,
            Err(zbus::Error::MethodError(error, _, _))
                if error.as_str() == "org.freedesktop.systemd1.NoSuchUnit" => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let unit: Unit = self.system.properties(&self.bus, &path).await?;
        if unit.id == name && unit.job.0 == 0 && unit.active_state == "inactive" {
            return Ok(None);
        }
        let invocation = unit.running(name)?;
        let service = self.service(&path).await?;
        let main = service.main_pid().await?;
        service_owner(account, &service.user().await?, main, service.dynamic_user().await?)?;
        ensure!(service.pam_name().await? == pam, "wrong service PAM stack");
        Ok(Some(External { path, invocation, main, pam }))
    }

    async fn snapshot(&self) -> Result<Option<Login>> {
        let manager = self.manager().await?;
        let user_path = match manager.get_user(self.uid).await {
            Ok(path) => path,
            Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.freedesktop.login1.NoSuchUser" =>
            {
                // A designated account need not have a logind object before
                // its first login. This is not permission to start anything.
                let account = account(self.uid).await?;
                let rows = manager.list_sessions().await?;
                let external = self.external(&account).await?;
                ensure!(empty_login_inventory(self.uid, &account, &rows, external.is_some()),
                    "conflicting login inventory");
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        let user: User = self.login.properties(&self.bus, &user_path).await?;
        ensure!(user.uid == self.uid && user.name == account(self.uid).await?,
            "wrong login account");
        let external = self.external(&user.name).await?;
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
            let Some(protocol) = login_protocol(
                external.as_ref().map(|owner| (owner.pam, owner.main)), &session.service, session.leader,
                &session.class, &session.kind, &session.display,
            )? else { continue };
            select_graphical(selected.as_ref().map(|row| row.0), session.active,
                session.locked_hint, session.remote, &session.state)?;
            selected = Some((protocol, session, path));
        }
        let Some((protocol, session, path)) = selected else {
            ensure!(external.is_none(), "remote service has no verifiable login scope");
            return Ok(None);
        };
        ensure!(session.leader > 1 && session.timestamp_monotonic > 0
            && session.scope.ends_with(".scope")
            && manager.session_by_pid(session.leader).await? == path,
            "invalid graphical session leader");
        // PAMName can migrate the service's MainPID into a login1 scope.
        // Match both authorities: the exact service still owns MainPID, and
        // login1 plus GetUnitByPID identify its actual current scope.
        let primary = user.display.0 == session.id && user.display.1 == path;
        let unassigned = external.is_some() && session.display.is_empty()
            && user.display.0.is_empty() && user.display.1.as_str() == "/";
        ensure!(session.user.1 == user_path && user.name == session.name && user.state == "active"
            && (primary || unassigned)
            && user.service == format!("user@{}.service", self.uid),
            "unverified graphical session user");
        runtime_path(self.uid, &user.runtime_path)?;
        let invocation = self.invocation(session.leader, &session.scope, false).await?;
        Ok(Some(Login {
            path, session, external, protocol, invocation,
            runtime: user.runtime_path, user_service: user.service,
        }))
    }
}

/// Constructible only by the agent-side JOIN_AGENT ioctl, not from a door's
/// guard (both descriptors can otherwise observe Prepare).
pub(crate) struct Joined {
    mount: Arc<MountedNamespace>,
    guard: Arc<DesktopGuard>,
    initial: DesktopStatus,
    deadline: Instant,
}

impl Joined {
    async fn join(fd: OwnedFd, deadline: Instant) -> Result<Self> {
        tokio::task::spawn_blocking(move || {
            let mount = MountedNamespace::open_desktop_agent()?;
            ensure!(Instant::now() < deadline, "expired desktop handoff");
            let guard = mount.desktop_guard(fd)?;
            let initial = guard.status()?;
            ensure!(initial.phase == DesktopPhase::Prepare, "guard no longer preparing");
            Ok(Self { mount: Arc::new(mount), guard: Arc::new(guard), initial, deadline })
        }).await?
    }

    async fn check(&self) -> Result<()> {
        let mount = self.mount.clone();
        tokio::task::spawn_blocking(move || mount.verify_binding()).await??;
        let status = self.guard.status()?;
        let current = status == self.initial || (self.initial.phase == DesktopPhase::ActiveControl
            && status.phase == DesktopPhase::ActiveView);
        ensure!(current && Instant::now() < self.deadline, "desktop admission ended");
        Ok(())
    }

    async fn during_admission<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        timeout_at(self.deadline, async {
            self.check().await?;
            tokio::pin!(work);
            let result = loop {
                tokio::select! {
                    biased;
                    changed = self.guard.changed() => ensure!(
                        self.initial.phase == DesktopPhase::ActiveControl
                            && changed?.phase == DesktopPhase::ActiveView,
                        "desktop guard revoked"),
                    result = &mut work => break result?,
                }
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
    server: Option<adapter::XServer>,
    user_bus: Bus,
    user_manager: Owner,
    user_invocation: Uuid,
    managed: Option<launch::Manager>,
}

/// Called only by trusted guest activation. The deadline is inherited from
/// Prepare; neither discovery nor a later binding gets a fresh budget.
pub(crate) async fn resolve(fd: OwnedFd, deadline: Instant) -> Result<Resolution> {
    ensure!(Instant::now() < deadline, "expired desktop preparation");
    let uid = adapter::agent_uid()?;
    let joined = timeout_at(deadline, Joined::join(fd, deadline)).await??;
    resolve_joined(joined, uid, None).await
}

// Never JOIN a second time. Reuse the authority and mount from the original
// handoff, matching both the new PID1 invocation and its PAM session leader.
async fn resolve_joined(joined: Joined, uid: u32, expected: Option<(Uuid, u32)>) -> Result<Resolution> {
    let deadline = joined.deadline;
    let evidence = joined.during_admission(async {
        let guest = match Guest::open(uid).await {
            Ok(guest) => guest,
            Err(error) => return Err(error),
        };
        let login = match guest.snapshot().await {
            Ok(login) => login,
            Err(error) => return Err(error),
        };
        let Some(login) = login else {
            guest.check().await?;
            return Ok(None);
        };
        let managed = login.external.as_ref().filter(|owner| owner.pam == launch::PAM);
        if let Some((invocation, pid)) = expected {
            ensure!(managed.is_some_and(|owner|
                matches_launch(invocation, pid, owner.invocation, owner.main)),
                "workspace is not the accepted launch");
        }
        let leader = match Process::pin(login.session.leader, uid) {
            Ok(leader) => leader,
            Err(error) => return Err(error),
        };
        let server = if login.external.is_some() && managed.is_none() {
            let rows = guest.services().await?.get_unit_processes(&login.session.scope).await?;
            let server = tokio::task::spawn_blocking(move || adapter::XServer::discover(uid, &rows.0)).await??;
            ensure!(login.session.display.is_empty() || login.session.display == server.display,
                "login and X server disagree");
            Some(server)
        } else {
            None
        };
        let user_path = Path::new(&login.runtime).join("bus");
        let user_bus = match Bus::connect(&user_path, uid, Some((&guest, &login.user_service))).await {
            Ok(bus) => bus,
            Err(error) => return Err(error),
        };
        // Require the existing user manager's socket activation, not any
        // same-UID bus that happens to answer at the runtime pathname.
        let user_invocation = guest.invocation(user_bus.peer.pid, &login.user_service, true).await?;
        let user_manager = Owner::pin_service(&user_bus, SYSTEMD, uid).await?;
        ensure!(user_manager.process.pid == user_bus.peer.pid, "foreign session bus");
        let managed = if managed.is_some() {
            Some(match launch::Manager::ready(&guest, &login, &user_bus).await {
                Ok(manager) => manager,
                Err(error) => return Err(error),
            })
        } else {
            None
        };
        ensure!(guest.snapshot().await?.as_ref() == Some(&login), "login changed during resolution");
        guest.check().await?;
        user_manager.check(&user_bus, uid).await?;
        user_bus.check(&user_path, uid)?;
        leader.check()?;
        Ok(Some((guest, login, leader, server, user_bus, user_manager, user_invocation, managed)))
    }).await;
    match evidence {
        Err(error) => {
            if expected.is_none() { agent::unavailable(&joined.guard, deadline).await; }
            Err(error)
        }
        Ok(None) => Ok(Resolution::NoGraphicalLogin(joined)),
        Ok(Some((guest, login, leader, server, user_bus, user_manager, user_invocation, managed))) =>
            Ok(Resolution::Candidate(Candidate {
                joined, guest, login, leader, server, user_bus, user_manager, user_invocation, managed,
            })),
    }
}

impl Candidate {
    pub(crate) fn protocol(&self) -> Protocol { self.login.protocol }

    /// Guest-local connect hint only. The adapter must connect without
    /// credentials and pass that exact stream to bind before authenticating.
    pub(crate) fn x_display(&self) -> Option<&str> {
        if let Some(managed) = &self.managed { return Some(&managed.display); }
        (self.protocol() == Protocol::X11).then(|| self.server.as_ref()
            .map_or(self.login.session.display.as_str(), |server| server.display.as_str()))
    }

    /// Check the unauthenticated transport. No X cookie or protocol bytes
    /// may be sent until ownership has been proved on this connection.
    pub(crate) async fn bind<'peer>(self, peer: NativePeer<'peer>) -> Result<Workspace<'peer>> {
        let process = self.joined.during_admission(async {
            peer.pin(self.guest.uid, self.leader.pid, self.protocol(),
                self.x_display().unwrap_or(&self.login.session.display), Path::new(&self.login.runtime))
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
        current.joined.during_admission(async {
            self.peer.revalidate(&self.process)?;
            let manager = guest.manager().await?;
            ensure!(manager.session_by_pid(self.process.pid).await? == login.path
                && guest.invocation(self.process.pid, &login.session.scope, false).await? == login.invocation,
                "display peer outside the login invocation");
            if let Some(server) = &current.server {
                let rows = guest.services().await?.get_unit_processes(&login.session.scope).await?;
                server.verify(&self.process, &rows.0)?;
            }
            if let Some(managed) = &current.managed {
                managed.verify(guest, login, &current.user_bus).await?;
                let rows = guest.services().await?.get_unit_processes(&login.session.scope).await?;
                adapter::XServer::verify_managed(&self.process, &rows.0, &managed.display)?;
            }
            let user = &current.user_manager;
            user.check(&current.user_bus, guest.uid).await?;
            ensure!(guest.invocation(user.process.pid, &login.user_service, true).await? == current.user_invocation,
                "user manager invocation changed");
            ensure!(guest.snapshot().await?.as_ref() == Some(login), "workspace changed");
            guest.check().await?;
            current.user_bus.check(&Path::new(&login.runtime).join("bus"), guest.uid)?;
            current.leader.check()?;
            self.peer.revalidate(&self.process)?;
            Ok(login.external.as_ref().map_or(login.invocation, |owner| owner.invocation))
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_job_receipt_or_unrelated_completion_never_adopts_an_invocation() {
        let original = Uuid::new_v4();
        let successor = Uuid::new_v4();
        let launch_id = Uuid::new_v4();
        let target = _3tched_fs::mounted::StopTarget::Starting(original);
        assert!(resolve_stop(target, None).is_err());
        assert!(resolve_stop(target, Some((successor, launch_id))).is_err());
        assert!(resolve_stop(target, Some((original, Uuid::nil()))).is_err());
        assert_eq!(resolve_stop(target, Some((original, launch_id))).unwrap(), Some(launch_id));
        assert_eq!(resolve_stop(_3tched_fs::mounted::StopTarget::Running(successor), Some((original, launch_id))).unwrap(), Some(successor));
        assert_eq!(resolve_stop(_3tched_fs::mounted::StopTarget::AbsentOnly, Some((original, launch_id))).unwrap(), None);
    }

    #[test]
    fn an_unmanaged_or_replaced_session_is_not_a_stop_target() {
        let generation = Uuid::new_v4();
        assert!(exact_session(Some(generation), Some((launch::PAM, generation))));
        assert!(!exact_session(None, Some((launch::PAM, generation))));
        assert!(!exact_session(Some(generation), Some((launch::PAM, Uuid::new_v4()))));
        assert!(!exact_session(Some(generation), Some((REMOTE_PAM, generation))));
        assert!(!exact_session(Some(generation), None));
    }

    #[test]
    fn asynchronous_logout_ack_or_missing_bus_owner_does_not_prove_exit() {
        let mut unit = Unit {
            id: "desktop-agent.service".into(), load_state: "loaded".into(),
            active_state: "inactive".into(), sub_state: "dead".into(),
            job: (0, "/".try_into().unwrap()), invocation: Vec::new(),
        };
        assert!(quiet(&unit, "desktop-agent.service", 0, 0));
        assert!(!quiet(&unit, launch::UNIT, 0, 0));
        assert!(!quiet(&unit, "desktop-agent.service", 100, 0));
        assert!(!quiet(&unit, "desktop-agent.service", 0, 200));
        unit.job.0 = 7;
        assert!(!quiet(&unit, "desktop-agent.service", 0, 0));
        unit.job.0 = 0;
        unit.active_state = "deactivating".into();
        assert!(!quiet(&unit, "desktop-agent.service", 0, 0));
    }

    #[test]
    fn stale_lock_or_invocation_cannot_bind_a_newly_started_workspace() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        assert!(select_graphical(None, true, true, false, "active").is_err());
        assert!(select_graphical(Some(Protocol::X11), true, false, false, "active").is_err());
        assert!(matches_launch(first, 22, first, 22));
        assert!(!matches_launch(first, 22, second, 22));
        assert!(!matches_launch(first, 22, first, 23));
        assert!(!matches_launch(Uuid::nil(), 22, Uuid::nil(), 22));
    }

    #[test]
    fn a_matching_leader_under_a_different_pam_service_is_not_the_launched_desktop() {
        let owner = Some((launch::PAM, 42));
        assert_eq!(login_protocol(owner, launch::PAM, 42, "user", "x11", "").unwrap(),
            Some(Protocol::X11));
        assert!(login_protocol(owner, REMOTE_PAM, 42, "user", "x11", "").is_err());
        assert!(login_protocol(owner, launch::PAM, 43, "user", "x11", ":2").is_err());
        assert!(login_protocol(owner, launch::PAM, 42, "user", "wayland", "").is_err());
    }

    #[test]
    fn only_a_sticky_shared_run_can_contain_the_protected_system_bus() {
        assert!(trusted_directory("/run", 0o41777));
        assert!(trusted_directory("/run/dbus", 0o40755));
        assert!(!trusted_directory("/run", 0o40777));
        assert!(!trusted_directory("/run/dbus", 0o41777));
        assert!(!trusted_directory("/run/user", 0o41777));
    }

    #[test]
    fn missing_logind_user_with_any_matching_session_or_external_owner_is_uncertain() {
        let row: SessionRow = ("test".into(), 1000, "gnoppix".into(), "".into(),
            OwnedObjectPath::try_from("/org/freedesktop/login1/session/test").unwrap());
        assert!(empty_login_inventory(1000, "gnoppix", &[], false));
        assert!(!empty_login_inventory(1000, "gnoppix", &[], true));
        assert!(!empty_login_inventory(1000, "gnoppix", std::slice::from_ref(&row), false));
        assert!(!empty_login_inventory(1001, "gnoppix", &[row], false));
    }

    #[test]
    fn a_remote_service_is_bound_to_the_designated_account_not_a_unit_argument() {
        assert_eq!(remote_unit("gnoppix").unwrap(), "chrome-remote-desktop@gnoppix.service");
        assert_eq!(remote_unit("other_2").unwrap(), "chrome-remote-desktop@other_2.service");
        for name in ["", "root", "alice@bob", "../bob", "bob\n", "a\\x2fb", "1000"] {
            assert!(remote_unit(name).is_err());
        }
        assert!(service_owner("alice", "other", 72, false).is_err());
        assert!(service_owner("alice", "alice", 0, false).is_err());
        assert!(service_owner("alice", "alice", 72, true).is_err());
    }

    #[test]
    fn job_reload_or_replacement_invalidates_a_live_service() {
        let mut unit = Unit {
            id: "desktop.service".into(),
            load_state: "loaded".into(),
            active_state: "active".into(),
            sub_state: "running".into(),
            invocation: vec![1; 16],
            job: (0, "/".try_into().unwrap()),
        };
        let original = unit.running("desktop.service").unwrap();
        assert!(unit.running("some-alias.service").is_err());
        unit.job.0 = 8;
        assert!(unit.running("desktop.service").is_err());
        unit.job.0 = 0;
        unit.load_state = "masked".into();
        assert!(unit.running("desktop.service").is_err());
        unit.load_state = "loaded".into();
        unit.invocation.fill(0);
        assert!(unit.running("desktop.service").is_err());
        unit.invocation[0] = 2;
        assert_ne!(original, unit.running("desktop.service").unwrap());
    }

    #[test]
    fn pam_requires_the_main_pid_and_matching_login_service_not_just_a_shared_uid() {
        let live = Some((REMOTE_PAM, 41));
        assert_eq!(login_protocol(live, REMOTE_PAM, 41, "user", "x11", "").unwrap(),
            Some(Protocol::X11));
        assert!(login_protocol(None, REMOTE_PAM, 41, "user", "x11", ":2").is_err());
        assert!(login_protocol(live, REMOTE_PAM, 42, "user", "x11", "").is_err());
        assert!(login_protocol(live, REMOTE_PAM, 41, "user", "x11", "other:2").is_err());
        assert!(login_protocol(live, "login", 41, "user", "x11", ":3").is_err());
        assert!(login_protocol(None, "login", 41, "user", "x11", "").is_err());
        assert!(login_protocol(live, REMOTE_PAM, 41, "user", "wayland", ":2").is_err());
        assert!(login_protocol(live, REMOTE_PAM, 41, "background", "unspecified", "").is_err());
        assert_eq!(login_protocol(None, "login", 41, "user", "wayland", ":3").unwrap(),
            Some(Protocol::Wayland));
    }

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
