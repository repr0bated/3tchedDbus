//! The machine's own login1 evidence for one process's graphical session
//! (design §4). Every subscription is made before the first read, and the
//! first read is repeated after subscribing; a closed event stream counts
//! as lost evidence. A matching UID, environment variable or reachable bus
//! is never evidence.

use anyhow::{Context, Result, ensure};
use futures::stream::{BoxStream, SelectAll, StreamExt};
use zbus::proxy::CacheProperties;
use zbus::zvariant::OwnedObjectPath;

/// The fixed system bus. An inherited bus address is never followed.
pub const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";
const LOGIN: &str = "org.freedesktop.login1";

#[zbus::proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1",
    gen_blocking = false
)]
trait Manager {
    #[zbus(name = "GetSessionByPID", no_autostart)]
    fn session_by_pid(&self, pid: u32) -> zbus::Result<OwnedObjectPath>;

    #[zbus(signal)]
    fn session_removed(&self, session_id: String, object_path: OwnedObjectPath) -> zbus::Result<()>;
}

#[zbus::proxy(
    interface = "org.freedesktop.login1.Session",
    default_service = "org.freedesktop.login1",
    gen_blocking = false
)]
trait Session {
    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn user(&self) -> zbus::Result<(u32, OwnedObjectPath)>;
    #[zbus(property)]
    fn seat(&self) -> zbus::Result<(String, OwnedObjectPath)>;
    #[zbus(property, name = "Type")]
    fn kind(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn class(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn active(&self) -> zbus::Result<bool>;
    #[zbus(property)]
    fn locked_hint(&self) -> zbus::Result<bool>;
    #[zbus(property)]
    fn remote(&self) -> zbus::Result<bool>;
    #[zbus(property)]
    fn state(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn scope(&self) -> zbus::Result<String>;

    #[zbus(signal)]
    fn lock(&self) -> zbus::Result<()>;
    #[zbus(signal)]
    fn unlock(&self) -> zbus::Result<()>;
}

#[zbus::proxy(
    interface = "org.freedesktop.login1.Seat",
    default_service = "org.freedesktop.login1",
    gen_blocking = false
)]
trait Seat {
    #[zbus(property)]
    fn active_session(&self) -> zbus::Result<(String, OwnedObjectPath)>;
}

/// One fresh read of the session, its seat and the process's membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFacts {
    pub path: OwnedObjectPath,
    pub id: String,
    pub uid: u32,
    pub seat: String,
    pub kind: String,
    pub class: String,
    pub active: bool,
    pub locked: bool,
    pub remote: bool,
    pub state: String,
    pub scope: String,
    pub seat_active: String,
}

impl SessionFacts {
    /// The owner's local, active, unlocked graphical session on its seat.
    /// Anything else, including uncertain lock evidence, fails closed.
    pub fn require_owner(&self, uid: u32) -> Result<()> {
        ensure!(self.uid == uid, "the session belongs to another user");
        ensure!(self.class == "user" && matches!(self.kind.as_str(), "x11" | "wayland"),
            "not a graphical user session");
        ensure!(!self.remote, "the session is remote");
        ensure!(!self.seat.is_empty(), "the session has no seat");
        ensure!(self.active && self.state == "active" && self.seat_active == self.id,
            "the session is not its seat's active session");
        ensure!(!self.locked, "the session is locked");
        ensure!(self.scope == format!("session-{}.scope", self.id), "unexpected session scope");
        Ok(())
    }
}

/// Subscriptions to everything that can change one process's session.
pub struct SessionWatch {
    pid: u32,
    manager: ManagerProxy<'static>,
    session: SessionProxy<'static>,
    seat: SeatProxy<'static>,
    path: OwnedObjectPath,
    // Held only through `&mut self`; the mutex makes the watch `Sync`.
    events: std::sync::Mutex<SelectAll<BoxStream<'static, ()>>>,
}

impl SessionWatch {
    /// Resolve `pid` to its login1 session, subscribing first.
    pub async fn for_pid(conn: &zbus::Connection, pid: u32) -> Result<(Self, SessionFacts)> {
        let mut events = SelectAll::new();
        let dbus = zbus::fdo::DBusProxy::new(conn).await?;
        events.push(dbus.receive_name_owner_changed_with_args(&[(0, LOGIN)]).await?.map(|_| ()).boxed());
        let manager = ManagerProxy::new(conn).await?;
        events.push(manager.receive_session_removed().await?.map(|_| ()).boxed());
        let path = manager.session_by_pid(pid).await.context("the process belongs to no login1 session")?;
        let changes = zbus::fdo::PropertiesProxy::builder(conn)
            .destination(LOGIN)?
            .path(path.clone())?
            .build()
            .await?;
        events.push(changes.receive_properties_changed().await?.map(|_| ()).boxed());
        let session = SessionProxy::builder(conn)
            .path(path.clone())?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        events.push(session.receive_lock().await?.map(|_| ()).boxed());
        events.push(session.receive_unlock().await?.map(|_| ()).boxed());
        let (seat_id, seat_path) = session.seat().await?;
        ensure!(!seat_id.is_empty(), "the session has no seat");
        let seat_changes = zbus::fdo::PropertiesProxy::builder(conn)
            .destination(LOGIN)?
            .path(seat_path.clone())?
            .build()
            .await?;
        events.push(seat_changes.receive_properties_changed().await?.map(|_| ()).boxed());
        let seat = SeatProxy::builder(conn)
            .path(seat_path)?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let watch = Self { pid, manager, session, seat, path, events: std::sync::Mutex::new(events) };
        let facts = watch.read().await?;
        ensure!(watch.read().await? == facts, "login1 evidence changed while subscribing");
        Ok((watch, facts))
    }

    /// A fresh read; the process must still resolve to the same session.
    pub async fn read(&self) -> Result<SessionFacts> {
        ensure!(self.manager.session_by_pid(self.pid).await? == self.path,
            "the process moved to another session");
        let (uid, _) = self.session.user().await?;
        let (seat, _) = self.session.seat().await?;
        let (seat_active, _) = self.seat.active_session().await?;
        Ok(SessionFacts {
            path: self.path.clone(),
            id: self.session.id().await?,
            uid,
            seat,
            kind: self.session.kind().await?,
            class: self.session.class().await?,
            active: self.session.active().await?,
            locked: self.session.locked_hint().await?,
            remote: self.session.remote().await?,
            state: self.session.state().await?,
            scope: self.session.scope().await?,
            seat_active,
        })
    }

    /// The next login1 event. `false` means the evidence itself is gone.
    pub async fn changed(&mut self) -> bool {
        let events = match self.events.get_mut() {
            Ok(events) => events,
            Err(poisoned) => poisoned.into_inner(),
        };
        events.next().await.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> SessionFacts {
        SessionFacts {
            path: OwnedObjectPath::try_from("/org/freedesktop/login1/session/_33").unwrap(),
            id: "3".into(),
            uid: 1000,
            seat: "seat0".into(),
            kind: "x11".into(),
            class: "user".into(),
            active: true,
            locked: false,
            remote: false,
            state: "active".into(),
            scope: "session-3.scope".into(),
            seat_active: "3".into(),
        }
    }

    #[test]
    fn only_the_owners_active_unlocked_local_seat_session_qualifies() {
        facts().require_owner(1000).unwrap();
        assert!(facts().require_owner(1001).is_err());
        let changes: [fn(&mut SessionFacts); 9] = [
            |f| f.locked = true,
            |f| f.active = false,
            |f| f.state = "online".into(),
            |f| f.seat_active = "4".into(),
            |f| f.remote = true,
            |f| f.seat = String::new(),
            |f| f.kind = "tty".into(),
            |f| f.class = "greeter".into(),
            |f| f.scope = "session-4.scope".into(),
        ];
        for change in changes {
            let mut changed = facts();
            change(&mut changed);
            assert!(changed.require_owner(1000).is_err(), "{changed:?}");
        }
    }
}
