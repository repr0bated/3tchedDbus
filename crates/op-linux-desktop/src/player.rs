//! The owner's native media players, seen only through the agent's
//! verified session bus (design §4). The installation policy names the
//! approved players; nothing a player advertises adds one. References are
//! fresh per association and stand for a pinned unique owner and process
//! epoch, or for one trusted activation definition. Only five properties
//! are ever read, one at a time; nothing is cached between calls.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, ensure};
use futures::StreamExt;
use serde_json::{Map, Value, json};
use zbus::fdo::{DBusProxy, PropertiesProxy};
use zbus::names::{BusName, InterfaceName, OwnedUniqueName, WellKnownName};

/// Root-owned, one approved player per line: `label|mpris name|activation`.
pub const POLICY: &str = "/etc/op-dbus/env/OP_DESKTOP_PLAYERS";
/// The agent's interface, reached only by the connector.
pub const AGENT_PATH: &str = "/com/threetched/DesktopAgent1";
pub const AGENT_INTERFACE: &str = "com.threetched.DesktopAgent1";
pub const CONNECTOR_NAME: &str = "com.threetched.DesktopConnector";
const MPRIS_PATH: &str = "/org/mpris/MediaPlayer2";
const MPRIS_PREFIX: &str = "org.mpris.MediaPlayer2.";
const ROOT_INTERFACE: &str = "org.mpris.MediaPlayer2";
const PLAYER_INTERFACE: &str = "org.mpris.MediaPlayer2.Player";
const MAX_APPROVED: usize = 16;
const MAX_LABEL_BYTES: usize = 128;
/// The contract refuses more choices than this rather than truncating.
pub const MAX_CHOICES: usize = 64;

/// The closed player error codes (design §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    InvalidInput,
    Denied,
    DesktopUnavailable,
    Busy,
    Unsupported,
    NoActiveInstance,
    AmbiguousTarget,
    StaleTarget,
    TooManyChoices,
    ProviderRejected,
    OutcomeUnknown,
}

const CODES: [Code; 11] = [
    Code::InvalidInput, Code::Denied, Code::DesktopUnavailable, Code::Busy, Code::Unsupported,
    Code::NoActiveInstance, Code::AmbiguousTarget, Code::StaleTarget, Code::TooManyChoices,
    Code::ProviderRejected, Code::OutcomeUnknown,
];

impl Code {
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::Denied => "denied",
            Self::DesktopUnavailable => "desktop_unavailable",
            Self::Busy => "busy",
            Self::Unsupported => "unsupported",
            Self::NoActiveInstance => "no_active_instance",
            Self::AmbiguousTarget => "ambiguous_target",
            Self::StaleTarget => "stale_target",
            Self::TooManyChoices => "too_many_choices",
            Self::ProviderRejected => "provider_rejected",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        CODES.into_iter().find(|code| code.name() == name)
    }
}

/// One player the installation policy approves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    pub label: String,
    pub mpris: String,
    /// The D-Bus activation name that may start it, if it may be launched.
    pub activation: Option<String>,
}

fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_LABEL_BYTES && !label.chars().any(char::is_control)
}

pub fn parse_policy(text: &str) -> Result<Vec<Approved>> {
    let mut approved = Vec::new();
    let mut names = HashSet::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.split('|').collect();
        ensure!(fields.len() == 3, "a player policy line needs label|mpris|activation");
        let (label, mpris, activation) = (fields[0], fields[1], fields[2]);
        ensure!(valid_label(label), "invalid player label");
        ensure!(mpris.starts_with(MPRIS_PREFIX) && WellKnownName::try_from(mpris).is_ok(), "not an MPRIS name");
        ensure!(activation.is_empty() || WellKnownName::try_from(activation).is_ok(), "invalid activation name");
        ensure!(names.insert(mpris.to_owned()), "a player is approved twice");
        approved.push(Approved {
            label: label.to_owned(),
            mpris: mpris.to_owned(),
            activation: (!activation.is_empty()).then(|| activation.to_owned()),
        });
    }
    ensure!(approved.len() <= MAX_APPROVED, "too many approved players");
    Ok(approved)
}

/// A file that only `owner` could have written, opened without following links.
fn protected(path: &Path, owner: u32) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let parent = std::fs::metadata(path.parent().context("no directory")?)?;
    ensure!(parent.is_dir() && parent.uid() == owner && parent.mode() & 0o022 == 0, "the directory is not protected");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file() && metadata.uid() == owner && metadata.mode() & 0o022 == 0, "the file is not protected");
    Ok(file)
}

pub fn read_policy() -> Result<Vec<Approved>> {
    use std::io::Read as _;
    let mut text = String::new();
    protected(Path::new(POLICY), 0)?.take(16 * 1024).read_to_string(&mut text)?;
    parse_policy(&text)
}

/// Where activation definitions live, and every place a user could shadow
/// one. A definition is trusted only in the system directory, protected,
/// and unshadowed.
#[derive(Clone, Debug)]
pub struct Activation {
    pub system: PathBuf,
    pub shadows: Vec<PathBuf>,
    pub owner: u32,
}

impl Activation {
    /// The session bus search path for this user, the system copy last.
    pub fn for_user(uid: u32, home: Option<&Path>) -> Self {
        let mut shadows = vec![PathBuf::from(format!("/run/user/{uid}/dbus-1/services"))];
        let data_home = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from)
            .or_else(|| home.map(|home| home.join(".local/share")));
        shadows.extend(data_home.map(|dir| dir.join("dbus-1/services")));
        let dirs = std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
        for dir in dirs.split(':').filter(|dir| !dir.is_empty() && *dir != "/usr/share") {
            shadows.push(Path::new(dir).join("dbus-1/services"));
        }
        Self { system: PathBuf::from("/usr/share/dbus-1/services"), shadows, owner: 0 }
    }

    /// The trusted definition for `name`, or none.
    fn definition(&self, name: &str) -> Option<Definition> {
        use std::io::Read as _;
        let file = format!("{name}.service");
        if self.shadows.iter().any(|dir| std::fs::symlink_metadata(dir.join(&file)).is_ok()) {
            return None;
        }
        let path = self.system.join(&file);
        let opened = protected(&path, self.owner).ok()?;
        let metadata = opened.metadata().ok()?;
        let mut text = String::new();
        opened.take(8 * 1024).read_to_string(&mut text).ok()?;
        let named: Vec<&str> = text.lines().map(str::trim).filter(|line| line.starts_with("Name=")).collect();
        (named == [format!("Name={name}").as_str()]).then(|| Definition {
            path,
            dev: metadata.dev(),
            ino: metadata.ino(),
            mtime: metadata.mtime(),
            size: metadata.size(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Definition {
    path: PathBuf,
    dev: u64,
    ino: u64,
    mtime: i64,
    size: u64,
}

/// The consent the owner gave for this association.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Inspect,
    Control,
}

/// Whether a process is in the agent's own login session.
pub type SessionCheck = Arc<dyn Fn(u32) -> bool + Send + Sync>;

/// The login session check from kernel evidence.
pub fn login_session(uid: u32, session: String) -> SessionCheck {
    Arc::new(move |pid| {
        std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .and_then(|text| crate::connector::session_from_cgroup(&text, uid).ok())
            .is_some_and(|scope| scope == session)
    })
}

/// A running player as pinned: its unique owner and process epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Owner {
    unique: OwnedUniqueName,
    pid: u32,
    epoch: u64,
}

#[derive(Clone, Debug)]
enum Bound {
    Instance { player: usize, owner: Owner },
    Launch { player: usize, definition: Definition },
}

impl Bound {
    fn player(&self) -> usize {
        match self {
            Self::Instance { player, .. } | Self::Launch { player, .. } => *player,
        }
    }

    fn same_kind(&self, other: &Self) -> bool {
        matches!((self, other), (Self::Instance { .. }, Self::Instance { .. }) | (Self::Launch { .. }, Self::Launch { .. }))
    }

    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Instance { player: a, owner: x }, Self::Instance { player: b, owner: y }) => a == b && x == y,
            (Self::Launch { player: a, definition: x }, Self::Launch { player: b, definition: y }) => a == b && x == y,
            _ => false,
        }
    }
}

#[derive(Default)]
struct References {
    bound: HashMap<String, Bound>,
    retired: HashSet<String>,
}

impl References {
    fn retire(&mut self, keep: impl Fn(&Bound) -> bool) {
        let gone: Vec<String> = self.bound.iter().filter(|(_, bound)| !keep(bound)).map(|(id, _)| id.clone()).collect();
        for id in gone {
            self.bound.remove(&id);
            self.retired.insert(id);
        }
    }

    fn retire_instances(&mut self, index: usize) {
        self.retire(|bound| !matches!(bound, Bound::Instance { player, .. } if *player == index));
    }
}

/// One association: one consent, one session bus, fresh references.
pub struct Players {
    bus: zbus::Connection,
    approved: Vec<Approved>,
    access: Access,
    activation: Activation,
    same_session: SessionCheck,
    references: Mutex<References>,
}

/// An unpredictable reference: a random version 4 UUID.
fn fresh_id() -> std::result::Result<String, Code> {
    let mut bytes = [0u8; 16];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| Code::DesktopUnavailable)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]))
}

fn canonical_id(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(index, character)| match index {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_digit() || ('a'..='f').contains(&character),
        })
}

/// The reference a request names: exactly `{field: {kind, id}}`.
fn reference<'a>(input: &'a Value, field: &str, kind: &str) -> std::result::Result<&'a str, Code> {
    let input = input.as_object().filter(|input| input.len() == 1).ok_or(Code::InvalidInput)?;
    let target = input.get(field).and_then(Value::as_object).filter(|target| target.len() == 2)
        .ok_or(Code::InvalidInput)?;
    let id = target.get("id").and_then(Value::as_str).filter(|id| canonical_id(id)).ok_or(Code::InvalidInput)?;
    if target.get("kind").and_then(Value::as_str) != Some(kind) {
        return Err(Code::InvalidInput);
    }
    Ok(id)
}

/// The process start time, which changes when a pid is reused.
fn process_epoch(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

impl Players {
    pub fn new(bus: zbus::Connection, approved: Vec<Approved>, access: Access, activation: Activation, same_session: SessionCheck) -> Self {
        Self { bus, approved, access, activation, same_session, references: Mutex::new(References::default()) }
    }

    /// Invalidate every reference to a player whose owner changes or goes.
    /// The match rules keep other names' signals away.
    pub async fn watch(self: Arc<Self>) -> Result<()> {
        let dbus = DBusProxy::new(&self.bus).await?;
        let mut streams = Vec::new();
        for (index, approved) in self.approved.iter().enumerate() {
            let changes = dbus.receive_name_owner_changed_with_args(&[(0, approved.mpris.as_str())]).await?;
            streams.push(changes.map(move |_| index).boxed());
        }
        let mut changes = futures::stream::select_all(streams);
        while let Some(index) = changes.next().await {
            if let Ok(mut references) = self.references.lock() {
                references.retire_instances(index);
            }
        }
        Ok(())
    }

    /// One request from the connector: `{method, input}` to `{ok}` or `{error}`.
    pub async fn answer(&self, request: &str) -> Value {
        let outcome = match serde_json::from_str::<Value>(request) {
            Ok(Value::Object(request)) if request.len() == 2 || (request.len() == 3 && request.contains_key("control")) => {
                let control = request.get("control").and_then(Value::as_bool).unwrap_or(false);
                match (request.get("method").and_then(Value::as_str), request.get("input")) {
                    (Some("pause" | "play" | "raise" | "launch"), _) if !control => Err(Code::Denied),
                    (Some("list"), Some(input)) => self.list(input, control).await,
                    (Some("status"), Some(input)) => self.status(input, control).await,
                    (Some("pause"), Some(input)) => self.playback(input, Want::Pause).await,
                    (Some("play"), Some(input)) => self.playback(input, Want::Play).await,
                    (Some("raise"), Some(input)) => self.raise(input).await,
                    (Some("launch"), Some(input)) => self.launch(input).await,
                    _ => Err(Code::InvalidInput),
                }
            }
            _ => Err(Code::InvalidInput),
        };
        match outcome {
            Ok(value) => json!({ "ok": value }),
            Err(code) => json!({ "error": code.name() }),
        }
    }

    async fn dbus(&self) -> std::result::Result<DBusProxy<'_>, Code> {
        DBusProxy::new(&self.bus).await.map_err(|_| Code::DesktopUnavailable)
    }

    /// The player's current owner, if it runs in this session.
    async fn owner(&self, dbus: &DBusProxy<'_>, approved: &Approved) -> std::result::Result<Option<Owner>, Code> {
        let name = BusName::try_from(approved.mpris.as_str()).map_err(|_| Code::InvalidInput)?;
        let unique = match dbus.get_name_owner(name).await {
            Ok(unique) => unique,
            Err(zbus::fdo::Error::NameHasNoOwner(_)) => return Ok(None),
            Err(_) => return Err(Code::DesktopUnavailable),
        };
        let pid = dbus.get_connection_unix_process_id(BusName::from((*unique).clone())).await
            .map_err(|_| Code::DesktopUnavailable)?;
        // A shared bus that cannot place the owner in this session omits it.
        if !(self.same_session)(pid) {
            return Ok(None);
        }
        let Some(epoch) = process_epoch(pid) else { return Ok(None) };
        Ok(Some(Owner { unique, pid, epoch }))
    }

    /// One property of the pinned owner, read alone and never cached.
    async fn property(&self, owner: &Owner, interface: &'static str, name: &str) -> Option<zbus::zvariant::OwnedValue> {
        let proxy = PropertiesProxy::builder(&self.bus)
            .destination(owner.unique.as_str()).ok()?
            .path(MPRIS_PATH).ok()?
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build().await.ok()?;
        proxy.get(InterfaceName::from_static_str_unchecked(interface), name).await.ok()
    }

    async fn flag(&self, owner: &Owner, interface: &'static str, name: &str) -> bool {
        self.property(owner, interface, name).await.and_then(|value| bool::try_from(value).ok()).unwrap_or(false)
    }

    /// Control, play, pause and raise as the owner supports them and the
    /// consent allows. Missing evidence never enables an action.
    async fn support(&self, owner: &Owner, control: bool) -> (bool, bool, bool, bool) {
        if !control || self.access != Access::Control || !self.flag(owner, PLAYER_INTERFACE, "CanControl").await {
            return (false, false, false, false);
        }
        (
            true,
            self.flag(owner, PLAYER_INTERFACE, "CanPlay").await,
            self.flag(owner, PLAYER_INTERFACE, "CanPause").await,
            self.flag(owner, ROOT_INTERFACE, "CanRaise").await,
        )
    }

    async fn list(&self, input: &Value, control: bool) -> std::result::Result<Value, Code> {
        if input.as_object().is_none_or(|input| !input.is_empty()) {
            return Err(Code::InvalidInput);
        }
        let dbus = self.dbus().await?;
        let mut choices = Vec::new();
        let mut supported = false;
        for (index, approved) in self.approved.iter().enumerate() {
            match self.owner(&dbus, approved).await? {
                Some(owner) => {
                    supported = true;
                    let (_, play, pause, raise) = self.support(&owner, control).await;
                    let mut actions = vec!["status"];
                    actions.extend(
                        [(pause, "pause"), (play, "play"), (raise, "raise")].into_iter().filter(|(on, _)| *on).map(|(_, name)| name),
                    );
                    let id = self.bind(Bound::Instance { player: index, owner })?;
                    choices.push(json!({
                        "label": approved.label,
                        "target": { "kind": "instance", "id": id },
                        "actions": actions,
                    }));
                }
                None => {
                    let Some(definition) = approved.activation.as_deref().and_then(|name| self.activation.definition(name)) else {
                        continue;
                    };
                    supported = true;
                    if control && self.access == Access::Control {
                        let id = self.bind(Bound::Launch { player: index, definition })?;
                        choices.push(json!({
                            "label": approved.label,
                            "target": { "kind": "launch", "id": id },
                            "actions": ["launch"],
                        }));
                    }
                }
            }
        }
        if !supported {
            return Err(Code::Unsupported);
        }
        if choices.len() > MAX_CHOICES {
            return Err(Code::TooManyChoices);
        }
        Ok(json!({ "choices": choices }))
    }

    /// The same pinned thing keeps its reference; a changed one gets a new
    /// reference and its old one is retired.
    fn bind(&self, bound: Bound) -> std::result::Result<String, Code> {
        let mut references = self.references.lock().map_err(|_| Code::DesktopUnavailable)?;
        if let Some((id, _)) = references.bound.iter().find(|(_, held)| held.same(&bound)) {
            return Ok(id.clone());
        }
        references.retire(|held| held.player() != bound.player() || !held.same_kind(&bound));
        let id = fresh_id()?;
        references.bound.insert(id.clone(), bound);
        Ok(id)
    }

    /// The pinned owner a reference names, if it is still that owner.
    async fn pinned(&self, id: &str) -> std::result::Result<Owner, Code> {
        let (player, owner) = {
            let references = self.references.lock().map_err(|_| Code::DesktopUnavailable)?;
            match references.bound.get(id) {
                Some(Bound::Instance { player, owner }) => (*player, owner.clone()),
                Some(Bound::Launch { .. }) => return Err(Code::InvalidInput),
                None if references.retired.contains(id) => return Err(Code::StaleTarget),
                // Never an existence probe: a foreign reference is denied.
                None => return Err(Code::Denied),
            }
        };
        let dbus = self.dbus().await?;
        if self.owner(&dbus, &self.approved[player]).await?.as_ref() != Some(&owner) {
            if let Ok(mut references) = self.references.lock() {
                references.retire_instances(player);
            }
            return Err(Code::StaleTarget);
        }
        Ok(owner)
    }

    async fn status(&self, input: &Value, control: bool) -> std::result::Result<Value, Code> {
        let id = reference(input, "instance", "instance")?.to_owned();
        let owner = self.pinned(&id).await?;
        Ok(self.observe(&owner, &id, control).await)
    }

    async fn playback_state(&self, owner: &Owner) -> &'static str {
        let playback = self.property(owner, PLAYER_INTERFACE, "PlaybackStatus").await
            .and_then(|value| String::try_from(value).ok());
        match playback.as_deref() {
            Some("Playing") => "playing",
            Some("Paused") => "paused",
            Some("Stopped") => "stopped",
            _ => "unknown",
        }
    }

    /// What the five properties show now.
    async fn observe(&self, owner: &Owner, id: &str, control: bool) -> Value {
        let playback = self.playback_state(owner).await;
        let (control, play, pause, raise) = self.support(owner, control).await;
        json!({
            "instance": { "kind": "instance", "id": id },
            "playback": playback,
            "can_control": control,
            "can_play": play,
            "can_pause": pause,
            "can_raise": raise,
        })
    }

    fn require_control(&self) -> std::result::Result<(), Code> {
        if self.access == Access::Control { Ok(()) } else { Err(Code::Denied) }
    }

    /// One explicit call to the pinned owner, which never activates
    /// anything. A refusal it returns is definite; a lost or failed
    /// exchange leaves the effect unknown.
    async fn invoke(&self, owner: &Owner, interface: &'static str, member: &'static str) -> std::result::Result<(), Code> {
        match self.bus.call_method(Some(owner.unique.as_str()), MPRIS_PATH, Some(interface), member, &()).await {
            Ok(_) => Ok(()),
            Err(zbus::Error::MethodError(..)) => Err(Code::ProviderRejected),
            Err(_) => Err(Code::OutcomeUnknown),
        }
    }

    /// An explicit Pause or Play, never a toggle. Already in that state is
    /// an observed no-op; otherwise the result is what is observed after.
    async fn playback(&self, input: &Value, want: Want) -> std::result::Result<Value, Code> {
        self.require_control()?;
        let id = reference(input, "instance", "instance")?.to_owned();
        let owner = self.pinned(&id).await?;
        let (control, play, pause, _) = self.support(&owner, true).await;
        let (supported, state, member) = match want {
            Want::Play => (play, "playing", "Play"),
            Want::Pause => (pause, "paused", "Pause"),
        };
        if !control || !supported {
            return Err(Code::Unsupported);
        }
        if self.playback_state(&owner).await == state {
            return Ok(json!({ "disposition": "already_requested_state", "observed": self.observe(&owner, &id, true).await }));
        }
        self.invoke(&owner, PLAYER_INTERFACE, member).await?;
        // Sent: from here only an observation can say what happened.
        let owner = self.pinned(&id).await.map_err(|_| Code::OutcomeUnknown)?;
        Ok(json!({ "disposition": "accepted", "observed": self.observe(&owner, &id, true).await }))
    }

    /// Raise only where the player says it can. A return is not focus, and
    /// no permitted evidence of focus exists here, so it stays unconfirmed.
    async fn raise(&self, input: &Value) -> std::result::Result<Value, Code> {
        self.require_control()?;
        let id = reference(input, "instance", "instance")?.to_owned();
        let owner = self.pinned(&id).await?;
        if !self.support(&owner, true).await.3 {
            return Err(Code::Unsupported);
        }
        self.invoke(&owner, ROOT_INTERFACE, "Raise").await?;
        Ok(json!({
            "instance": { "kind": "instance", "id": id },
            "disposition": "accepted",
            "activation": "unconfirmed",
        }))
    }

    /// An explicit open of an absent approved player through its trusted
    /// activation definition, flags zero and no arguments. A running
    /// instance or a changed definition makes the choice stale, so nothing
    /// is launched twice; a new reference is issued only for the owner
    /// observed afterwards.
    async fn launch(&self, input: &Value) -> std::result::Result<Value, Code> {
        self.require_control()?;
        let id = reference(input, "application", "launch")?.to_owned();
        let (player, definition) = {
            let references = self.references.lock().map_err(|_| Code::DesktopUnavailable)?;
            match references.bound.get(&id) {
                Some(Bound::Launch { player, definition }) => (*player, definition.clone()),
                Some(Bound::Instance { .. }) => return Err(Code::InvalidInput),
                None if references.retired.contains(&id) => return Err(Code::StaleTarget),
                None => return Err(Code::Denied),
            }
        };
        let approved = &self.approved[player];
        let activation = approved.activation.as_deref().ok_or(Code::Unsupported)?;
        let dbus = self.dbus().await?;
        if self.activation.definition(activation).as_ref() != Some(&definition) || self.owner(&dbus, approved).await?.is_some() {
            if let Ok(mut references) = self.references.lock() {
                references.retire(|held| !matches!(held, Bound::Launch { player: held, .. } if *held == player));
            }
            return Err(Code::StaleTarget);
        }
        let name = WellKnownName::try_from(activation).map_err(|_| Code::Unsupported)?;
        match dbus.start_service_by_name(name.clone(), 0).await {
            Ok(_) => {}
            Err(zbus::fdo::Error::ZBus(_)) => return Err(Code::OutcomeUnknown),
            // The bus refused: nothing was started.
            Err(_) => return Err(Code::ProviderRejected),
        }
        // Possibly started from here on: only an observation decides.
        for _ in 0..50 {
            if let Some(owner) = self.owner(&dbus, approved).await.map_err(|_| Code::OutcomeUnknown)? {
                // Both names must be the one process that was launched.
                let activated = dbus.get_name_owner(BusName::from(name.clone())).await.map_err(|_| Code::OutcomeUnknown)?;
                let pid = dbus.get_connection_unix_process_id(BusName::from((*activated).clone())).await
                    .map_err(|_| Code::OutcomeUnknown)?;
                if pid != owner.pid {
                    return Err(Code::OutcomeUnknown);
                }
                let instance = self.bind(Bound::Instance { player, owner }).map_err(|_| Code::OutcomeUnknown)?;
                if let Ok(mut references) = self.references.lock() {
                    references.retire(|held| !matches!(held, Bound::Launch { player: held, .. } if *held == player));
                }
                return Ok(json!({ "instance": { "kind": "instance", "id": instance }, "disposition": "launched" }));
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        Err(Code::OutcomeUnknown)
    }
}

#[derive(Clone, Copy)]
enum Want {
    Pause,
    Play,
}

/// The agent as the connector calls it.
#[zbus::proxy(
    interface = "com.threetched.DesktopAgent1",
    default_path = "/com/threetched/DesktopAgent1",
    gen_blocking = false
)]
pub trait Agent {
    fn player(&self, request: &str) -> zbus::Result<String>;
}

/// What the connector relays of an answer: exactly `{ok}` with an object
/// or a known `{error}`.
pub fn relayable(answer: &str) -> Value {
    match serde_json::from_str::<Value>(answer) {
        Ok(Value::Object(answer)) if answer.len() == 1 => {
            match (answer.get("ok"), answer.get("error").and_then(Value::as_str)) {
                (Some(ok @ Value::Object(_)), None) => json!({ "ok": ok }),
                (None, Some(code)) if Code::parse(code).is_some() => json!({ "error": code }),
                _ => json!({ "error": Code::ProviderRejected.name() }),
            }
        }
        _ => json!({ "error": Code::ProviderRejected.name() }),
    }
}

/// The request the connector forwards from a verified bridge record, and
/// whether it is an effect.
pub fn forwarded(payload: &Value, control: bool) -> Option<(String, bool)> {
    let payload: &Map<String, Value> = payload.as_object().filter(|payload| payload.len() == 2)?;
    let method = payload.get("method")?.as_str()?;
    let effect = match method {
        "list" | "status" => false,
        "pause" | "play" | "raise" | "launch" => true,
        _ => return None,
    };
    Some((json!({ "method": method, "input": payload.get("input")?, "control": control }).to_string(), effect))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const LIST: &str = r#"{"method":"list","input":{},"control":true}"#;

    #[test]
    fn the_policy_is_closed() {
        let approved = parse_policy(
            "Rhythmbox|org.mpris.MediaPlayer2.rhythmbox|org.gnome.Rhythmbox3\nVLC|org.mpris.MediaPlayer2.vlc|\n",
        )
        .unwrap();
        assert_eq!(approved[0].activation.as_deref(), Some("org.gnome.Rhythmbox3"));
        assert_eq!(approved[1].activation, None);
        for bad in [
            "X|org.example.Player|",
            "|org.mpris.MediaPlayer2.x|",
            "X|org.mpris.MediaPlayer2.x",
            "X|org.mpris.MediaPlayer2.x|/usr/bin/x",
            "X|org.mpris.MediaPlayer2.x|\nY|org.mpris.MediaPlayer2.x|",
        ] {
            assert!(parse_policy(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn references_are_canonical_and_unpredictable() {
        let (a, b) = (fresh_id().unwrap(), fresh_id().unwrap());
        assert!(canonical_id(&a) && canonical_id(&b) && a != b);
        assert_eq!(&a[14..15], "4");
        assert!(!canonical_id(&a.to_uppercase()));
        let input = json!({"instance": {"kind": "instance", "id": a}});
        assert_eq!(reference(&input, "instance", "instance").unwrap(), a);
        assert_eq!(reference(&input, "instance", "launch"), Err(Code::InvalidInput));
        let extra = json!({"instance": {"kind": "instance", "id": a, "bus": ":1.4"}});
        assert_eq!(reference(&extra, "instance", "instance"), Err(Code::InvalidInput));
    }

    #[test]
    fn only_known_answers_are_relayed() {
        assert_eq!(relayable(r#"{"ok":{"choices":[]}}"#), json!({"ok": {"choices": []}}));
        assert_eq!(relayable(r#"{"error":"stale_target"}"#), json!({"error": "stale_target"}));
        for bad in [r#"{"error":"org.freedesktop.DBus.Error.ServiceUnknown"}"#, r#"{"ok":1}"#, r#"{"ok":{},"error":"busy"}"#, "x"] {
            assert_eq!(relayable(bad), json!({"error": "provider_rejected"}));
        }
        assert_eq!(forwarded(&json!({"method": "list", "input": {}}), false).map(|(_, effect)| effect), Some(false));
        assert_eq!(forwarded(&json!({"method": "pause", "input": {}}), true).map(|(_, effect)| effect), Some(true));
        assert!(forwarded(&json!({"method": "open_uri", "input": {}}), true).is_none());
        assert!(forwarded(&json!({"method": "list", "input": {}, "bus": "x"}), false).is_none());
    }

    // A private session bus with fake MPRIS players.

    struct Bus {
        daemon: std::process::Child,
        address: String,
        dir: PathBuf,
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.daemon.kill();
            let _ = self.daemon.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("op-desktop-player-{}", fresh_id().unwrap()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn bus() -> Bus {
        let dir = scratch();
        let address = format!("unix:path={}", dir.join("bus").display());
        let daemon = std::process::Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--nopidfile", "--address", &address])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if dir.join("bus").exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Bus { daemon, address, dir }
    }

    struct Root {
        can_raise: bool,
    }

    #[zbus::interface(name = "org.mpris.MediaPlayer2")]
    impl Root {
        fn raise(&self) {}
        #[zbus(property)]
        fn can_raise(&self) -> bool {
            self.can_raise
        }
        #[zbus(property)]
        fn identity(&self) -> String {
            "Secret Player Identity".into()
        }
    }

    struct Player {
        playing: Arc<AtomicBool>,
        can_play: bool,
        presses: Arc<AtomicUsize>,
    }

    #[zbus::interface(name = "org.mpris.MediaPlayer2.Player")]
    impl Player {
        fn pause(&self) {
            self.presses.fetch_add(1, Ordering::AcqRel);
            self.playing.store(false, Ordering::Release);
        }
        fn play(&self) {
            self.presses.fetch_add(1, Ordering::AcqRel);
            self.playing.store(true, Ordering::Release);
        }
        #[zbus(property)]
        fn playback_status(&self) -> String {
            if self.playing.load(Ordering::Acquire) { "Playing" } else { "Paused" }.into()
        }
        #[zbus(property)]
        fn can_control(&self) -> bool {
            true
        }
        #[zbus(property)]
        fn can_play(&self) -> bool {
            self.can_play
        }
        #[zbus(property)]
        fn can_pause(&self) -> bool {
            true
        }
        #[zbus(property)]
        fn metadata(&self) -> HashMap<String, zbus::zvariant::OwnedValue> {
            HashMap::from([("xesam:title".to_owned(), zbus::zvariant::OwnedValue::from(zbus::zvariant::Str::from("Secret Title")))])
        }
    }

    async fn player(bus: &Bus, name: &str, playing: Arc<AtomicBool>, can_play: bool) -> zbus::Connection {
        player_full(bus, name, playing, can_play, true, Default::default()).await
    }

    async fn player_full(
        bus: &Bus, name: &str, playing: Arc<AtomicBool>, can_play: bool, can_raise: bool, presses: Arc<AtomicUsize>,
    ) -> zbus::Connection {
        zbus::connection::Builder::address(bus.address.as_str()).unwrap()
            .name(name.to_owned()).unwrap()
            .serve_at(MPRIS_PATH, Root { can_raise }).unwrap()
            .serve_at(MPRIS_PATH, Player { playing, can_play, presses }).unwrap()
            .build().await.unwrap()
    }

    fn approved(names: &[(&str, &str, Option<&str>)]) -> Vec<Approved> {
        names.iter().map(|(label, mpris, activation)| Approved {
            label: (*label).into(), mpris: (*mpris).into(), activation: activation.map(Into::into),
        }).collect()
    }

    async fn players(bus: &Bus, approved: Vec<Approved>, access: Access, activation: Activation) -> Arc<Players> {
        let connection = zbus::connection::Builder::address(bus.address.as_str()).unwrap().build().await.unwrap();
        Arc::new(Players::new(connection, approved, access, activation, Arc::new(|_| true)))
    }

    fn activation_dirs() -> Activation {
        let dir = scratch();
        // SAFETY: getuid has no preconditions.
        let owner = unsafe { libc::getuid() };
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        Activation { system: dir.clone(), shadows: vec![dir.join("shadow")], owner }
    }

    fn choices(answer: &Value) -> Vec<Value> {
        answer["ok"]["choices"].as_array().unwrap().clone()
    }

    #[tokio::test]
    async fn two_running_players_are_two_choices_and_status_reads_the_pinned_owner() {
        let bus = bus().await;
        let playing = Arc::new(AtomicBool::new(false));
        let _a = player(&bus, "org.mpris.MediaPlayer2.alpha", playing.clone(), true).await;
        let _b = player(&bus, "org.mpris.MediaPlayer2.beta", Arc::new(AtomicBool::new(true)), false).await;
        let players = players(&bus, approved(&[
            ("Alpha", "org.mpris.MediaPlayer2.alpha", None),
            ("Beta", "org.mpris.MediaPlayer2.beta", None),
        ]), Access::Control, activation_dirs()).await;
        let listed = players.answer(LIST).await;
        let found = choices(&listed);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0]["actions"], json!(["status", "pause", "play", "raise"]));
        assert_eq!(found[1]["actions"], json!(["status", "pause", "raise"]));
        assert_ne!(found[0]["target"]["id"], found[1]["target"]["id"]);
        // The same owner keeps its reference across lists.
        assert_eq!(choices(&players.answer(LIST).await)[0]["target"], found[0]["target"]);
        let request = json!({"method": "status", "control": true, "input": {"instance": found[0]["target"]}}).to_string();
        let status = players.answer(&request).await;
        assert_eq!(status["ok"]["playback"], "paused");
        assert_eq!(status["ok"]["can_play"], true);
        // A manual change on the desktop is what the next read shows.
        playing.store(true, Ordering::Release);
        assert_eq!(players.answer(&request).await["ok"]["playback"], "playing");
        // Nothing the player says beyond the five properties is relayed.
        let text = format!("{listed}{status}");
        for leaked in ["Secret", "org.mpris", ":1.", "xesam"] {
            assert!(!text.contains(leaked), "{leaked}");
        }
    }

    #[tokio::test]
    async fn inspection_never_offers_effects() {
        let bus = bus().await;
        let _a = player(&bus, "org.mpris.MediaPlayer2.alpha", Arc::new(AtomicBool::new(true)), true).await;
        let players = players(&bus, approved(&[("Alpha", "org.mpris.MediaPlayer2.alpha", None)]), Access::Inspect, activation_dirs()).await;
        let found = choices(&players.answer(LIST).await);
        assert_eq!(found[0]["actions"], json!(["status"]));
        let status = players.answer(&json!({"method": "status", "control": true, "input": {"instance": found[0]["target"]}}).to_string()).await;
        assert_eq!(status["ok"]["can_control"], false);
        assert_eq!(status["ok"]["can_play"], false);
    }

    #[tokio::test]
    async fn a_replaced_owner_makes_old_references_stale_and_foreign_ones_are_denied() {
        let bus = bus().await;
        let first = player(&bus, "org.mpris.MediaPlayer2.alpha", Arc::new(AtomicBool::new(true)), true).await;
        let players = players(&bus, approved(&[("Alpha", "org.mpris.MediaPlayer2.alpha", None)]), Access::Control, activation_dirs()).await;
        tokio::spawn(players.clone().watch());
        let old = choices(&players.answer(LIST).await)[0]["target"].clone();
        drop(first);
        let _second = player(&bus, "org.mpris.MediaPlayer2.alpha", Arc::new(AtomicBool::new(true)), true).await;
        let request = json!({"method": "status", "control": true, "input": {"instance": old}}).to_string();
        assert_eq!(players.answer(&request).await, json!({"error": "stale_target"}));
        let fresh = choices(&players.answer(LIST).await)[0]["target"].clone();
        assert_ne!(fresh, old);
        let foreign = json!({"method": "status", "control": true, "input": {"instance": {"kind": "instance", "id": fresh_id().unwrap()}}});
        assert_eq!(players.answer(&foreign.to_string()).await, json!({"error": "denied"}));
        assert_eq!(players.answer(r#"{"method":"status","input":{}}"#).await, json!({"error": "invalid_input"}));
        assert_eq!(players.answer(r#"{"method":"list","input":{"filter":"x"}}"#).await, json!({"error": "invalid_input"}));
    }

    #[tokio::test]
    async fn absent_players_are_unsupported_unless_a_trusted_definition_can_launch_them() {
        let bus = bus().await;
        let activation = activation_dirs();
        let rhythmbox = approved(&[("Rhythmbox", "org.mpris.MediaPlayer2.rhythmbox", Some("org.gnome.Rhythmbox3"))]);
        let control = players(&bus, rhythmbox.clone(), Access::Control, activation.clone()).await;
        assert_eq!(control.answer(LIST).await, json!({"error": "unsupported"}));
        let definition = activation.system.join("org.gnome.Rhythmbox3.service");
        std::fs::write(&definition, "[D-BUS Service]\nName=org.gnome.Rhythmbox3\nExec=/usr/bin/rhythmbox\n").unwrap();
        std::fs::set_permissions(&definition, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        // Installed but inactive: a launch choice, never a playback target.
        let found = choices(&control.answer(LIST).await);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["actions"], json!(["launch"]));
        let request = json!({"method": "status", "control": true, "input": {"instance": {"kind": "instance", "id": found[0]["target"]["id"]}}});
        assert_eq!(control.answer(&request.to_string()).await, json!({"error": "invalid_input"}));
        let inspecting = players(&bus, rhythmbox.clone(), Access::Inspect, activation.clone()).await;
        assert_eq!(inspecting.answer(LIST).await, json!({"ok": {"choices": []}}));
        // A user's shadowing definition makes the launch path ineligible.
        std::fs::create_dir_all(&activation.shadows[0]).unwrap();
        std::fs::write(activation.shadows[0].join("org.gnome.Rhythmbox3.service"), "[D-BUS Service]\nName=org.gnome.Rhythmbox3\n").unwrap();
        let shadowed = players(&bus, rhythmbox, Access::Control, activation).await;
        assert_eq!(shadowed.answer(LIST).await, json!({"error": "unsupported"}));
    }

    fn call(method: &str, field: &str, target: &Value) -> String {
        json!({ "method": method, "control": true, "input": { field: target } }).to_string()
    }

    #[tokio::test]
    async fn explicit_pause_and_play_never_toggle_or_repeat_an_effect() {
        let bus = bus().await;
        let playing = Arc::new(AtomicBool::new(true));
        let presses = Arc::new(AtomicUsize::new(0));
        let _a = player_full(&bus, "org.mpris.MediaPlayer2.alpha", playing.clone(), true, false, presses.clone()).await;
        let alpha = approved(&[("Alpha", "org.mpris.MediaPlayer2.alpha", None)]);
        let inspecting = players(&bus, alpha.clone(), Access::Inspect, activation_dirs()).await;
        let players = players(&bus, alpha, Access::Control, activation_dirs()).await;
        let target = choices(&players.answer(LIST).await)[0]["target"].clone();
        let paused = players.answer(&call("pause", "instance", &target)).await;
        assert_eq!(paused["ok"]["disposition"], "accepted");
        assert_eq!(paused["ok"]["observed"]["playback"], "paused");
        let again = players.answer(&call("pause", "instance", &target)).await;
        assert_eq!(again["ok"]["disposition"], "already_requested_state");
        assert_eq!(presses.load(Ordering::Acquire), 1);
        assert_eq!(players.answer(&call("play", "instance", &target)).await["ok"]["observed"]["playback"], "playing");
        assert_eq!(presses.load(Ordering::Acquire), 2);
        // No raise without the player's CanRaise.
        assert_eq!(players.answer(&call("raise", "instance", &target)).await, json!({"error": "unsupported"}));
        // Inspection consent never acts.
        let seen = choices(&inspecting.answer(LIST).await)[0]["target"].clone();
        assert_eq!(inspecting.answer(&call("pause", "instance", &seen)).await, json!({"error": "denied"}));
        assert_eq!(presses.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn raise_never_claims_focus_and_a_lost_owner_is_stale() {
        let bus = bus().await;
        let first = player(&bus, "org.mpris.MediaPlayer2.alpha", Arc::new(AtomicBool::new(true)), true).await;
        let players = players(&bus, approved(&[("Alpha", "org.mpris.MediaPlayer2.alpha", None)]), Access::Control, activation_dirs()).await;
        let target = choices(&players.answer(LIST).await)[0]["target"].clone();
        let raised = players.answer(&call("raise", "instance", &target)).await;
        assert_eq!(raised["ok"]["disposition"], "accepted");
        assert_eq!(raised["ok"]["activation"], "unconfirmed");
        drop(first);
        assert_eq!(players.answer(&call("play", "instance", &target)).await, json!({"error": "stale_target"}));
    }

    #[tokio::test]
    async fn a_launch_choice_is_stale_once_the_player_runs_or_its_definition_changes() {
        let bus = bus().await;
        let activation = activation_dirs();
        let definition = activation.system.join("org.gnome.Rhythmbox3.service");
        std::fs::write(&definition, "[D-BUS Service]\nName=org.gnome.Rhythmbox3\nExec=/usr/bin/rhythmbox\n").unwrap();
        std::fs::set_permissions(&definition, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        let rhythmbox = approved(&[("Rhythmbox", "org.mpris.MediaPlayer2.rhythmbox", Some("org.gnome.Rhythmbox3"))]);
        let players = players(&bus, rhythmbox, Access::Control, activation).await;
        let launch = choices(&players.answer(LIST).await)[0]["target"].clone();
        // This bus has no such service: it refuses, and nothing started.
        assert_eq!(players.answer(&call("launch", "application", &launch)).await, json!({"error": "provider_rejected"}));
        // A changed definition retires the choice.
        std::fs::write(&definition, "[D-BUS Service]\nName=org.gnome.Rhythmbox3\nExec=/usr/bin/rhythmbox --changed\n").unwrap();
        assert_eq!(players.answer(&call("launch", "application", &launch)).await, json!({"error": "stale_target"}));
        let fresh = choices(&players.answer(LIST).await)[0]["target"].clone();
        assert_ne!(fresh, launch);
        // Once it runs, launching again would duplicate it.
        let _running = player(&bus, "org.mpris.MediaPlayer2.rhythmbox", Arc::new(AtomicBool::new(false)), true).await;
        assert_eq!(players.answer(&call("launch", "application", &fresh)).await, json!({"error": "stale_target"}));
        assert_eq!(players.answer(&call("launch", "instance", &fresh)).await, json!({"error": "invalid_input"}));
    }
}
