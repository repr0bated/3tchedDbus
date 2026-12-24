//! The dedicated system-bus connection lives exactly as long as one handoff.
//! No activation by name, generic proxies or environment-selected transports.

use super::{AGENT_UNIT, BRIDGE, DOOR_UNIT, NAME, UID, ensure_prepare};
use super::super::{Guest, Owner, Process, SYSTEM_BUS, SYSTEMD, Unit};
use std::{fs, path::Path};
use _3tched_fs::mounted::DesktopGuard;
use anyhow::{Context, Result, bail, ensure};
use futures::{StreamExt, stream::SelectAll};
use tokio::time::Instant;
use uuid::Uuid;
use zbus::{
    Connection, MatchRule, MessageStream, message::Type, proxy::MethodFlags,
    zvariant::OwnedObjectPath,
};

const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";

// systemd Service.ExecStart: path, argv, ignore-failure, four timestamps,
// pid, code and status. Never trust a mutable process title or log arguments.
type Exec = (String, Vec<String>, bool, u64, u64, u64, u64, u32, i32, i32);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role { Door, Agent }

impl Role {
    fn uid(self) -> u32 { match self { Self::Door => 0, Self::Agent => UID } }
    fn unit(self) -> &'static str { match self { Self::Door => DOOR_UNIT, Self::Agent => AGENT_UNIT } }
}

pub(super) fn exec_matches(exec: &Exec, role: Role, pid: u32) -> bool {
    let mode = match role { Role::Door => "guest-ui", Role::Agent => "desktop-agent" };
    exec.0 == BRIDGE && exec.1 == [BRIDGE, mode] && !exec.2 && exec.7 == pid && pid > 1
}

pub(super) fn isolated(map: &str) -> bool {
    let mut fields = map.split_ascii_whitespace();
    fields.next() == Some("0")
        && fields.next().and_then(|n| n.parse::<u32>().ok()).is_some_and(|id| id > 0)
        && fields.next().and_then(|n| n.parse::<u32>().ok()).is_some_and(|count| count > UID)
        && fields.next().is_none()
}

pub(super) fn unique(connection: &Connection) -> Result<&str> {
    Ok(connection.unique_name().context("missing guest bus identity")?.as_str())
}

pub(super) async fn local(role: Role) -> Result<Guest> {
    let uid = nix::unistd::getuid();
    ensure!(uid == nix::unistd::geteuid() && uid.as_raw() == role.uid()
        && isolated(&fs::read_to_string("/proc/self/uid_map")?), "not the isolated guest service");
    if role == Role::Door {
        for ns in ["pid", "mnt", "user"] {
            ensure!(fs::read_link(format!("/proc/self/ns/{ns}"))? == fs::read_link(format!("/proc/1/ns/{ns}"))?,
                "door outside guest init namespace");
        }
    } else {
        ensure!(super::super::account(super::super::adapter::agent_uid()?).await? == super::USER,
            "wrong guest account");
    }
    let guest = Guest::open(UID).await?;
    let manager = guest.services().await?;
    let virtualization: String = manager.inner().get_property("Virtualization").await?;
    ensure!(virtualization == "lxc", "not the guest manager");
    // One connection per attachment. Its close releases Subscribe as well
    // as all match rules. Nothing can call StartUnit through the agent path.
    manager.inner().call_with_flags::<_, _, ()>("Subscribe", MethodFlags::NoAutoStart.into(), &())
        .await?.context("guest lifecycle subscription refused")?;
    drop(manager);
    let name = unique(&guest.bus.connection)?;
    let process = Principal::pin(&guest, role, name, role == Role::Agent).await?;
    ensure!(process.process.pid == std::process::id(), "unexpected local service PID");
    Ok(guest)
}

struct Principal {
    role: Role,
    unique: String,
    process: Process,
    path: OwnedObjectPath,
    invocation: Uuid,
}

impl Principal {
    async fn pin(guest: &Guest, role: Role, owner: &str, starting: bool) -> Result<Self> {
        let (unique, pid) = Owner::credentials(&guest.bus, owner, role.uid()).await?;
        let process = Process::pin_service(pid, role.uid())?;
        let path = guest.services().await?.unit_by_pid(pid).await?;
        let unit: Unit = guest.system.properties(&guest.bus, &path).await?;
        let invocation = if starting {
            // Type=dbus cannot become active until this very process owns
            // BusName. This exception is only for local pre-name validation.
            ensure!(role == Role::Agent && pid == std::process::id() && unit.id == AGENT_UNIT
                && unit.load_state == "loaded" && unit.active_state == "activating"
                && unit.sub_state == "start" && unit.job.0 != 0, "not the starting agent");
            Uuid::from_slice(&unit.invocation)?
        } else {
            unit.running(role.unit())?
        };
        ensure!(!invocation.is_nil(), "missing service invocation");
        let principal = Self { role, unique, process, path, invocation };
        principal.check_pid(guest).await?;
        principal.process.check_service()?;
        Ok(principal)
    }

    async fn check_pid(&self, guest: &Guest) -> Result<()> {
        let service = guest.service(&self.path).await?;
        let exec: Vec<Exec> = service.inner().get_property("ExecStart").await?;
        let pid = self.process.pid;
        ensure!(matches!(exec.as_slice(), [command] if exec_matches(command, self.role, pid))
            && !service.dynamic_user().await? && service.main_pid().await? == pid,
            "not the packaged guest service");
        let (name, current) = Owner::credentials(&guest.bus, &self.unique, self.role.uid()).await?;
        ensure!(current == pid && name == self.unique, "guest bus peer replaced");
        Ok(())
    }

    async fn check(&self, guest: &Guest) -> Result<()> {
        self.check_pid(guest).await?;
        ensure!(guest.invocation(self.process.pid, self.role.unit(), false).await? == self.invocation,
            "service invocation changed");
        self.process.check_service()
    }
}

pub(in crate::desktop_workspace) async fn owner_change(bus: &Connection, name: &str) -> Result<MessageStream> {
    let rule = MatchRule::builder().msg_type(Type::Signal).sender("org.freedesktop.DBus")?
        .path("/org/freedesktop/DBus")?.interface("org.freedesktop.DBus")?
        .member("NameOwnerChanged")?.arg(0, name)?.build();
    Ok(MessageStream::for_match_rule(rule, bus, Some(1)).await?)
}

async fn unit_change(guest: &Guest, path: &OwnedObjectPath) -> Result<MessageStream> {
    let rule = MatchRule::builder().msg_type(Type::Signal).sender(guest.system.unique.as_str())?
        .path(path.as_str())?.interface("org.freedesktop.DBus.Properties")?
        .member("PropertiesChanged")?.build();
    Ok(MessageStream::for_match_rule(rule, &guest.bus.connection, Some(2)).await?)
}

/// Subscribe before the final workspace proof. Never follow a replacement
/// display, login, scope, user manager or user-bus session manager.
pub(super) async fn workspace_changes(guest: &Guest, current: &super::Candidate)
    -> Result<SelectAll<MessageStream>>
{
    let mut changes = SelectAll::new();
    let user = &current.user_bus.connection;
    let connection = &guest.bus.connection;
    ensure!(guest.bus.socket == current.guest.bus.socket
        && guest.login.unique == current.guest.login.unique
        && guest.system.unique == current.guest.system.unique, "guest bus owner changed");
    changes.push(owner_change(user, SYSTEMD).await?);
    changes.push(owner_change(connection, super::super::LOGIN).await?);
    if let Some(manager) = &current.managed {
        changes.push(owner_change(user, manager.owner.name).await?);
    }
    let login = &current.login;
    for (interface, member) in [
        ("org.freedesktop.login1.Session", "Lock"),
        ("org.freedesktop.DBus.Properties", "PropertiesChanged"),
    ] {
        let rule = MatchRule::builder().msg_type(Type::Signal).sender(guest.login.unique.as_str())?
            .path(login.path.as_str())?.interface(interface)?.member(member)?.build();
        changes.push(MessageStream::for_match_rule(rule, connection, Some(4)).await?);
    }
    let removed = MatchRule::builder().msg_type(Type::Signal).sender(guest.login.unique.as_str())?
        .path("/org/freedesktop/login1")?.interface("org.freedesktop.login1.Manager")?
        .member("SessionRemoved")?.arg(0, login.session.id.as_str())?.build();
    changes.push(MessageStream::for_match_rule(removed, connection, Some(1)).await?);
    let scope = guest.services().await?.unit_by_pid(current.leader.pid).await?;
    changes.push(unit_change(guest, &scope).await?);
    if let Some(owner) = &login.external {
        changes.push(unit_change(guest, &owner.path).await?);
    }
    Ok(changes)
}

pub(super) async fn workspace_lost(changes: &mut SelectAll<MessageStream>, guest: &Guest) {
    // An idle-hint notification or benign systemd property tick on an active
    // unit is not a lock or owner change. Treat every other signal (including
    // a malformed/incomplete one) as terminal.
    while let Some(Ok(message)) = changes.next().await {
        let header = message.header();
        if header.member().is_none_or(|m| m.as_str() != "PropertiesChanged") {
            break;
        }
        if header.sender().is_some_and(|s| s.as_str() == guest.system.unique) {
            let Some(path) = header.path() else { break; };
            let Ok(owned) = OwnedObjectPath::try_from(path.as_str()) else { break; };
            let Ok(unit) = guest.system.properties::<Unit>(&guest.bus, &owned).await else { break; };
            if unit.active_state == "active" && unit.sub_state == "running" && unit.job.0 == 0 {
                continue;
            }
            break;
        }
        if header.sender().is_none_or(|s| s.as_str() != guest.login.unique) {
            break;
        }
        let body = message.body();
        type Change<'a> = (&'a str, std::collections::HashMap<&'a str, zbus::zvariant::Value<'a>>, Vec<&'a str>);
        let Ok((interface, fields, invalid)) = body.deserialize::<Change<'_>>() else { break; };
        if interface != "org.freedesktop.login1.Session" || !invalid.is_empty() || fields.is_empty()
            || !fields.keys().all(|&key| matches!(key, "IdleHint" | "IdleSinceHint" | "IdleSinceHintMonotonic"))
        {
            break;
        }
    }
}

pub(super) struct Link {
    door: Principal,
    agent: Principal,
    changes: SelectAll<MessageStream>,
}

impl Link {
    pub(super) async fn pin(guest: &Guest, door_name: &str, local: Role) -> Result<Self> {
        let connection = &guest.bus.connection;
        let mut changes = SelectAll::new();
        for name in [SYSTEMD, NAME, door_name] {
            changes.push(owner_change(connection, name).await?);
        }
        let door = Principal::pin(guest, Role::Door, door_name, false).await?;
        let agent = Principal::pin(guest, Role::Agent, NAME, false).await?;
        let this = if local == Role::Door { &door } else { &agent };
        ensure!(this.process.pid == std::process::id() && this.unique == unique(connection)?,
            "different local bus owner");
        changes.push(owner_change(connection, &agent.unique).await?);
        changes.push(unit_change(guest, &door.path).await?);
        changes.push(unit_change(guest, &agent.path).await?);
        let pair = Self { door, agent, changes };
        pair.check(guest).await?;
        Ok(pair)
    }

    pub(super) fn door_pid(&self) -> u32 { self.door.process.pid }
    pub(super) fn agent_name(&self) -> &str { &self.agent.unique }

    pub(super) async fn check(&self, guest: &Guest) -> Result<()> {
        guest.bus.check(Path::new(SYSTEM_BUS), 0)?;
        guest.system.check(&guest.bus, 0).await?;
        self.door.check(guest).await?;
        self.agent.check(guest).await?;
        let (owner, pid) = Owner::credentials(&guest.bus, NAME, UID).await?;
        ensure!(owner == self.agent.unique && pid == self.agent.process.pid, "agent name changed");
        Ok(())
    }

    /// Watches were installed before the final identity reads. A unit
    /// transition, owner loss, broken match stream or process exit is terminal.
    pub(super) async fn monitor<T>(mut self, guest: &Guest,
        work: impl AsyncFnOnce(&Self) -> Result<T>) -> Result<T>
    {
        let mut changes = std::mem::take(&mut self.changes);
        let lost = async {
            while let Some(Ok(message)) = changes.next().await {
                let header = message.header();
                if header.sender().is_some_and(|s| s.as_str() == guest.system.unique)
                    && header.member().is_some_and(|m| m.as_str() == "PropertiesChanged")
                    && self.check(guest).await.is_ok()
                {
                    continue;
                }
                break;
            }
        };
        tokio::select! {
            biased;
            _ = lost => bail!("guest service changed"),
            _ = self.door.process.exited() => bail!("guest door exited"),
            _ = self.agent.process.exited() => bail!("guest agent exited"),
            _ = guest.bus.peer.exited() => bail!("guest bus exited"),
            _ = guest.system.process.exited() => bail!("guest manager exited"),
            result = work(&self) => result,
        }
    }
}

pub(super) fn job_complete(submitted: &str, id: u32, path: &str, unit: &str, result: &str) -> Result<bool> {
    if path != submitted { return Ok(false); }
    ensure!(unit == AGENT_UNIT && id != 0 && path == format!("/org/freedesktop/systemd1/job/{id}")
        && result == "done", "agent job failed");
    Ok(true)
}

pub(super) async fn start(guest: &Guest, guard: &DesktopGuard, deadline: Instant) -> Result<Link> {
    let connection = &guest.bus.connection;
    let name = unique(connection)?;
    let rule = MatchRule::builder().msg_type(Type::Signal).sender(guest.system.unique.as_str())?
        .path(MANAGER_PATH)?.interface(MANAGER_IFACE)?.member("JobRemoved")?
        .arg(2, AGENT_UNIT)?.build();
    // Arm before StartUnit: completion can precede the method reply.
    let mut jobs = MessageStream::for_match_rule(rule, connection, Some(2)).await?;
    let manager = guest.services().await?;
    guest.system.check(&guest.bus, 0).await?;
    guest.bus.check(Path::new(SYSTEM_BUS), 0)?;
    ensure_prepare(guard, deadline)?;
    let submitted: OwnedObjectPath = manager.inner()
        .call_with_flags("StartUnit", MethodFlags::NoAutoStart.into(), &(AGENT_UNIT, "fail"))
        .await?.context("no guest agent job")?;
    while let Some(signal) = jobs.next().await {
        let signal = signal?;
        let body = signal.body();
        let (id, path, unit, result): (u32, zbus::zvariant::ObjectPath<'_>, &str, &str) = body.deserialize()?;
        if job_complete(submitted.as_str(), id, path.as_str(), unit, result)? {
            drop(jobs);
            ensure_prepare(guard, deadline)?;
            return Link::pin(guest, name, Role::Door).await;
        }
    }
    bail!("lost guest activation subscription")
}
