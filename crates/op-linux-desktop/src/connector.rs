//! The confined connector's private local handoff (design §4). The agent
//! reaches it only on the system bus; its identity comes from the bus's
//! kernel credentials, a pidfd, `/proc` and login1, never from a caller's
//! claim. Consent is the agent's act; the connector can only carry it, or
//! record its withdrawal in the deny-only revocation record (design §8).

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures::StreamExt;
use serde_json::{Map, Value};
use tokio::io::unix::AsyncFd;
use tokio::sync::Mutex;
use zbus::fdo::DBusProxy;
use zbus::names::{BusName, OwnedUniqueName};

use crate::player::AgentProxy;
use crate::revocation::Revocation;
use crate::session::SessionWatch;
use crate::transport::{self, CA_BUNDLE, PROOF_TIMEOUT, ProviderSocket};
use crate::wire::{self, Keys, Kind, Record, Sender, Signer, Subprotocol};

pub const BUS_NAME: &str = "com.threetched.DesktopConnector";
pub const OBJECT_PATH: &str = "/com/threetched/DesktopConnector1";
/// Installing the agent setgid to this group is what pins its executable:
/// no other program can run with it as the effective group.
pub const AGENT_GROUP: &str = "op-desktop-agent";
pub const ENV_DIR: &str = "/etc/op-dbus/env";
/// The identity's own perspective key (its identity volume's
/// `perspective.key`), readable only by the connector account.
pub const KEY_PATH: &str = "/etc/op-dbus/secrets/perspective.key";

/// The local access level the owner chose in the session UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Off,
    Inspect,
    Control,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Inspect => "inspect",
            Self::Control => "control",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Off, Self::Inspect, Self::Control].into_iter().find(|level| level.name() == text)
    }
}

// A sealed file is data carried on the existing authenticated request. The
// kernel assigns the inode the issuing agent's filesystem UID and GID.
const CONSENT_SEALS: libc::c_int =
    libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;

fn consent_file() -> Result<std::fs::File> {
    // SAFETY: the name is NUL terminated. Success transfers a fresh file.
    let fd = unsafe { libc::memfd_create(c"desktop-consent".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 { return Err(std::io::Error::last_os_error().into()); }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

fn boot_nanos() -> Result<u64> {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: time is writable and the kernel fills it on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(u64::try_from(time.tv_sec)?.checked_mul(1_000_000_000)
        .and_then(|seconds| seconds.checked_add(time.tv_nsec as u64)).context("invalid boot clock")?)
}

pub fn consent_record(sender: &OwnedUniqueName, level: Level) -> Result<zbus::zvariant::OwnedFd> {
    use std::io::Write;
    let mut file = consent_file()?;
    file.write_all(&boot_nanos()?.to_le_bytes())?;
    write!(file, "desktop-consent-v2 {} {} {}", std::process::id(), sender.as_str(), level.name())?;
    // SAFETY: this operation takes the integer mask and a live memfd.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, CONSENT_SEALS) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(OwnedFd::from(file).into())
}

fn verify_consent_record(fd: zbus::zvariant::OwnedFd, peer: &Peer, policy: &Policy, level: Level,
    last: &AtomicU64) -> Result<()> {
    use std::os::unix::fs::FileExt;
    let file = std::fs::File::from(OwnedFd::from(fd));
    let meta = file.metadata()?;
    // A reference memfd identifies the kernel's anonymous shmem mount.
    // A requester-controlled filesystem cannot supply these inode credentials.
    ensure!(meta.is_file() && meta.nlink() == 0 && meta.dev() == consent_file()?.metadata()?.dev()
        && meta.uid() == policy.owner_uid && meta.gid() == policy.agent_gid, "untrusted consent file");
    // SAFETY: this query has no third argument and reads the kernel seal mask.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    ensure!(seals >= 0 && seals & CONSENT_SEALS == CONSENT_SEALS, "consent is mutable");
    let expected = format!("desktop-consent-v2 {} {} {}", peer.pid, peer.sender.as_str(), level.name());
    ensure!(meta.len() == 8 + expected.len() as u64, "invalid consent size");
    let mut bytes = vec![0; 8 + expected.len()];
    file.read_exact_at(&mut bytes, 0)?;
    let issued = u64::from_le_bytes(bytes[..8].try_into()?);
    ensure!(&bytes[8..] == expected.as_bytes() && peer.pidfd.alive() && issued <= boot_nanos()?,
        "consent differs from the verified agent request");
    ensure!(last.fetch_update(Ordering::AcqRel, Ordering::Acquire, |prior| (issued > prior).then_some(issued)).is_ok(),
        "consent was already used or predates the connector");
    Ok(())
}

/// The protected installation policy. Settings are root-owned, one per file.
pub struct Policy {
    pub owner_uid: u32,
    pub agent_gid: u32,
    pub identity: String,
    pub installation_id: String,
    pub binding_revision: u64,
    pub door: String,
    key: SigningKey,
    /// The control plane's perspective key: every bridge record verifies under it.
    bridge: VerifyingKey,
}

impl Policy {
    pub fn load() -> Result<Self> {
        let owner = setting("OP_DESKTOP_OWNER")?;
        let owner_uid = account_uid(&owner)?;
        ensure!(owner_uid != 0, "the desktop owner cannot be root");
        Ok(Self {
            owner_uid,
            agent_gid: group_gid(AGENT_GROUP)?,
            identity: setting("OP_DESKTOP_IDENTITY")?,
            installation_id: setting("OP_DESKTOP_INSTALLATION_ID")?,
            binding_revision: wire::parse_u64(&setting("OP_DESKTOP_CONNECTOR_BINDING_REVISION")?)?,
            door: setting("OP_DESKTOP_DOOR")?,
            key: signing_key(Path::new(KEY_PATH))?,
            bridge: VerifyingKey::from_bytes(&standard32(&setting("OP_DESKTOP_BRIDGE_KEY")?, "the bridge key")?)?,
        })
    }

    /// This end's signer and the bridge key every record must verify under.
    pub fn keys(&self) -> Keys {
        Keys::new(Signer::from_key(self.key.clone()), self.bridge)
    }
}

/// What the desktop's mount of its identity needs: the owner it is shared
/// with, the door, and the connector's own keys. It runs under the connector
/// account, which holds the perspective key.
pub struct MountSettings {
    pub owner_uid: u32,
    pub door: String,
    key: SigningKey,
    bridge: VerifyingKey,
}

impl MountSettings {
    pub fn load() -> Result<Self> {
        let owner_uid = account_uid(&setting("OP_DESKTOP_OWNER")?)?;
        ensure!(owner_uid != 0, "the desktop owner cannot be root");
        Ok(Self {
            owner_uid,
            door: setting("OP_DESKTOP_DOOR")?,
            key: signing_key(Path::new(KEY_PATH))?,
            bridge: VerifyingKey::from_bytes(&standard32(&setting("OP_DESKTOP_BRIDGE_KEY")?, "the bridge key")?)?,
        })
    }

    pub fn keys(&self) -> Keys {
        Keys::new(Signer::from_key(self.key.clone()), self.bridge)
    }
}

fn setting(name: &str) -> Result<String> {
    let path = Path::new(ENV_DIR).join(name);
    let metadata = std::fs::symlink_metadata(&path).with_context(|| format!("{} is missing", path.display()))?;
    ensure!(metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
        "{} is not a root-owned setting", path.display());
    let text = std::fs::read_to_string(&path)?;
    let value = text.strip_suffix('\n').unwrap_or(&text);
    ensure!(!value.is_empty() && !value.contains('\n'), "{} is not one value", path.display());
    Ok(value.to_owned())
}

/// The identity's perspective key, readable only by the connector account.
fn signing_key(path: &Path) -> Result<SigningKey> {
    let metadata = std::fs::symlink_metadata(path).with_context(|| format!("{} is missing", path.display()))?;
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    ensure!(metadata.is_file() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
        "{} must be private to the connector account", path.display());
    let text = std::fs::read_to_string(path)?;
    Ok(SigningKey::from_bytes(&standard32(text.strip_suffix('\n').unwrap_or(&text), "the perspective key")?))
}

/// 32 bytes in canonical standard base64, as the identity volume keeps keys.
fn standard32(text: &str, what: &str) -> Result<[u8; 32]> {
    let engine = base64::engine::general_purpose::STANDARD;
    let bytes = engine.decode(text).with_context(|| format!("{what} is not standard base64"))?;
    ensure!(engine.encode(&bytes) == text, "{what} is not canonical base64");
    bytes.try_into().map_err(|_| anyhow::anyhow!("{what} is not 32 bytes"))
}

pub(crate) fn mount_account_uid() -> Result<u32> {
    // SDL and the mount runtime can already have other threads in NSS.
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut found = std::ptr::null_mut();
    let mut buffer = vec![0; 16384];
    // SAFETY: the string is NUL terminated, storage is caller-owned and
    // remains live until the UID has been copied from the returned record.
    let code = unsafe {
        libc::getpwnam_r(c"op-desktop-connector".as_ptr(), entry.as_mut_ptr(),
            buffer.as_mut_ptr(), buffer.len(), &mut found)
    };
    ensure!(code == 0 && !found.is_null(), "mount service account unavailable");
    Ok(unsafe { (*found).pw_uid })
}

fn account_uid(name: &str) -> Result<u32> {
    let name = CString::new(name)?;
    // SAFETY: getpwnam reads a static record; it is copied before return,
    // and this runs once at startup before any other thread uses it.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    ensure!(!entry.is_null(), "unknown desktop owner account");
    Ok(unsafe { (*entry).pw_uid })
}

fn group_gid(name: &str) -> Result<u32> {
    let name = CString::new(name)?;
    // SAFETY: as for getpwnam.
    let entry = unsafe { libc::getgrnam(name.as_ptr()) };
    ensure!(!entry.is_null(), "the {} group is missing", AGENT_GROUP);
    Ok(unsafe { (*entry).gr_gid })
}

/// `/proc/<pid>/status` identity, readable for any process.
#[derive(Debug, PartialEq, Eq)]
pub struct ProcStatus {
    pub uids: [u32; 4],
    pub gids: [u32; 4],
    pub cap_permitted: u64,
    pub cap_effective: u64,
    pub cap_ambient: u64,
}

pub fn parse_status(text: &str) -> Result<ProcStatus> {
    let ids = |value: &str| -> Result<[u32; 4]> {
        let parsed = value.split_whitespace().map(str::parse).collect::<Result<Vec<u32>, _>>()?;
        parsed.try_into().map_err(|_| anyhow::anyhow!("malformed id line"))
    };
    let caps = |value: &str| Ok::<_, anyhow::Error>(u64::from_str_radix(value.trim(), 16)?);
    let (mut uids, mut gids, mut permitted, mut effective, mut ambient) = (None, None, None, None, None);
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        match key {
            "Uid" => uids = Some(ids(value)?),
            "Gid" => gids = Some(ids(value)?),
            "CapPrm" => permitted = Some(caps(value)?),
            "CapEff" => effective = Some(caps(value)?),
            "CapAmb" => ambient = Some(caps(value)?),
            _ => {}
        }
    }
    Ok(ProcStatus {
        uids: uids.context("no Uid line")?,
        gids: gids.context("no Gid line")?,
        cap_permitted: permitted.context("no CapPrm line")?,
        cap_effective: effective.context("no CapEff line")?,
        cap_ambient: ambient.context("no CapAmb line")?,
    })
}

impl ProcStatus {
    /// The installed agent, run by the owner, unelevated: every user ID is
    /// the owner's, the effective, saved and filesystem groups are the
    /// agent group from its setgid file, and no capability is held.
    pub fn require_agent(&self, owner_uid: u32, agent_gid: u32) -> Result<()> {
        ensure!(self.uids == [owner_uid; 4], "the caller runs as another or an elevated user");
        ensure!(self.gids[0] != agent_gid && self.gids[1..] == [agent_gid; 3],
            "the caller is not the installed desktop agent");
        ensure!(self.cap_permitted == 0 && self.cap_effective == 0 && self.cap_ambient == 0,
            "the caller holds capabilities");
        Ok(())
    }
}

/// The login1 session scope the process was launched into.
pub fn session_from_cgroup(text: &str, uid: u32) -> Result<String> {
    let mut lines = text.lines();
    let line = lines.next().context("no cgroup")?;
    ensure!(lines.next().is_none(), "the caller is not on the unified cgroup hierarchy");
    let path = line.strip_prefix("0::").context("the caller is not on the unified cgroup hierarchy")?;
    let id = path
        .strip_prefix(&format!("/user.slice/user-{uid}.slice/session-"))
        .and_then(|rest| rest.strip_suffix(".scope"))
        .context("the caller was not launched into a login session scope")?;
    ensure!(!id.is_empty() && id.bytes().all(|byte| byte.is_ascii_alphanumeric()), "malformed session scope");
    Ok(id.to_owned())
}

/// A pidfd pins the process: a PID can be reused only after this exits.
pub struct PidFd(AsyncFd<OwnedFd>);

impl PidFd {
    pub fn open(pid: u32) -> Result<Self> {
        // SAFETY: pidfd_open takes a PID and flags and returns a new fd.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        ensure!(fd >= 0, "the caller exited: {}", std::io::Error::last_os_error());
        // SAFETY: fd was just returned to us and is owned by nothing else.
        let owned = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
        Ok(Self(AsyncFd::new(owned)?))
    }

    /// Signal 0 through the pidfd: only exit gives ESRCH.
    pub fn alive(&self) -> bool {
        // SAFETY: a null siginfo with signal 0 only checks the target.
        let rc = unsafe {
            libc::syscall(libc::SYS_pidfd_send_signal, self.0.as_raw_fd(), 0, std::ptr::null::<libc::siginfo_t>(), 0)
        };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    /// Resolves when the process exits.
    pub async fn exited(&self) {
        let _ = self.0.readable().await;
    }
}

/// A verified agent: its bus connection, process and session.
pub struct Peer {
    pub sender: OwnedUniqueName,
    pub pid: u32,
    pub pidfd: PidFd,
    pub session: String,
}

async fn credentials(dbus: &DBusProxy<'_>, sender: &OwnedUniqueName) -> Result<(u32, u32)> {
    let credentials = dbus.get_connection_credentials(BusName::from((**sender).clone())).await?;
    Ok((
        credentials.unix_user_id().context("the bus gave no caller user")?,
        credentials.process_id().context("the bus gave no caller process")?,
    ))
}

/// Pin the calling agent and its live session, from evidence only.
pub async fn verify(policy: &Policy, conn: &zbus::Connection, sender: &OwnedUniqueName) -> Result<(Peer, SessionWatch)> {
    let dbus = DBusProxy::new(conn).await?;
    let (uid, pid) = credentials(&dbus, sender).await?;
    ensure!(uid == policy.owner_uid, "the caller is not the desktop owner");
    let pidfd = PidFd::open(pid)?;
    // Still connected under the same credentials: the pidfd is this caller.
    ensure!(credentials(&dbus, sender).await? == (uid, pid), "the caller changed");
    parse_status(&std::fs::read_to_string(format!("/proc/{pid}/status"))?)?
        .require_agent(policy.owner_uid, policy.agent_gid)?;
    let scope = session_from_cgroup(&std::fs::read_to_string(format!("/proc/{pid}/cgroup"))?, uid)?;
    ensure!(pidfd.alive(), "the caller exited");
    let (watch, facts) = SessionWatch::for_pid(conn, pid).await?;
    facts.require_owner(policy.owner_uid)?;
    ensure!(facts.id == scope, "the caller's scope and login1 session differ");
    ensure!(pidfd.alive(), "the caller exited");
    Ok((Peer { sender: sender.clone(), pid, pidfd, session: facts.id }, watch))
}

async fn recheck(policy: &Policy, peer: &Peer, watch: &SessionWatch) -> Result<()> {
    let facts = watch.read().await?;
    facts.require_owner(policy.owner_uid)?;
    ensure!(facts.id == peer.session && peer.pidfd.alive(), "the agent's session changed");
    Ok(())
}

/// The proof body: the fresh challenge, the app role, this connection's
/// own exporter, the bindings the bridge sent, the installation binding,
/// the chosen consent and the revocation pair it was given under.
pub fn proof_body(
    challenge: &Record,
    exporter: &[u8],
    level: Level,
    floors: (u64, u64),
    installation_id: &str,
    binding_revision: u64,
) -> Result<Map<String, Value>> {
    ensure!(challenge.kind == Kind::Challenge, "not a challenge");
    let text = |name: &str| {
        challenge.body.get(name).and_then(Value::as_str).with_context(|| format!("the challenge has no {name}"))
    };
    ensure!(text("role")? == Sender::Connector.name(), "the challenge is for another role");
    wire::parse_u64(text("route_generation")?)?;
    let mut body = Map::new();
    for name in ["challenge", "route_generation", "session_epoch"] {
        body.insert(name.into(), Value::String(text(name)?.to_owned()));
    }
    body.insert("role".into(), Value::String(Sender::Connector.name().into()));
    body.insert("exporter".into(), Value::String(wire::encode_bytes(exporter)));
    body.insert("installation_id".into(), Value::String(installation_id.to_owned()));
    body.insert("binding_revision".into(), Value::String(binding_revision.to_string()));
    body.insert("consent".into(), Value::String(level.name().into()));
    body.extend(floor_fields(floors));
    Ok(body)
}

fn floor_fields((local, remote): (u64, u64)) -> Map<String, Value> {
    let mut body = Map::new();
    body.insert("local_floor".into(), Value::String(local.to_string()));
    body.insert("remote_floor".into(), Value::String(remote.to_string()));
    body
}

/// The bridge's merged pair in its `attached` record.
fn attached_pair(record: &Record) -> Result<(u64, u64)> {
    ensure!(record.kind == Kind::Attached, "the bridge refused the attachment");
    ensure!(record.body.len() == 2, "the attachment carries more than the revocation pair");
    let text = |name: &str| record.body.get(name).and_then(Value::as_str).with_context(|| format!("no {name}"));
    Ok((wire::parse_u64(text("local_floor")?)?, wire::parse_u64(text("remote_floor")?)?))
}

/// What one attachment came to.
enum Attach {
    /// The consent is current: the app channel stays open.
    Held(ProviderSocket),
    /// Reconciliation only, or consent given under a pair the bridge has
    /// since moved past. The channel is closed.
    Reconciled,
}

async fn attach(policy: &Policy, level: Level, revocation: &Mutex<Revocation>) -> Result<Attach> {
    let mut record = revocation.lock().await;
    ensure!(level == Level::Off || record.trusted, "revocation reconciliation is pending");
    let door = tokio::net::lookup_host(policy.door.as_str())
        .await?
        .next()
        .context("the door address does not resolve")?;
    let config = transport::client_config(transport::root_store(Path::new(CA_BUNDLE))?);
    let mut socket = ProviderSocket::connect(door, Subprotocol::App, config, policy.keys()).await?;
    let challenge = socket.challenge().await?;
    let proven = record.pair();
    let body = proof_body(&challenge, socket.exporter(), level, proven, &policy.installation_id, policy.binding_revision)?;
    socket.send(Kind::Proof, body).await?;
    let attached = tokio::time::timeout(PROOF_TIMEOUT, socket.receive())
        .await
        .context("the bridge did not attach in time")??;
    let merged = attached_pair(&attached)?;
    // Durable before acknowledged: a failed write sends nothing back.
    record.adopt(merged.0, merged.1)?;
    let current = merged == proven;
    if !current {
        socket.send(Kind::Ack, floor_fields(merged)).await?;
    }
    drop(record);
    if level == Level::Off || !current {
        socket.close().await;
        return Ok(Attach::Reconciled);
    }
    Ok(Attach::Held(socket))
}

/// Exchange floors with consent `off` until the bridge has them.
async fn reconcile(policy: Arc<Policy>, revocation: Arc<Mutex<Revocation>>, running: Arc<AtomicBool>) {
    let mut delay = Duration::from_secs(1);
    loop {
        match attach(&policy, Level::Off, &revocation).await {
            Ok(_) => {
                if !revocation.lock().await.pending_ack {
                    break;
                }
            }
            Err(error) => tracing::warn!(error = %format!("{error:#}"), "revocation reconciliation failed"),
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(60));
    }
    running.store(false, Ordering::Release);
}

/// Keep the app channel while consent stands. Returns only once the bridge
/// shows the consent predates a disable.
async fn provide(policy: &Policy, level: Level, revocation: &Mutex<Revocation>, agent: &AgentProxy<'_>) {
    let mut delay = Duration::from_secs(1);
    loop {
        match attach(policy, level, revocation).await {
            Ok(Attach::Held(mut socket)) => {
                delay = Duration::from_secs(1);
                match serve(policy, level, revocation, agent, &mut socket).await {
                    Ok(()) => {
                        // A backend disable, adopted durably and acknowledged.
                        socket.close().await;
                        return;
                    }
                    Err(error) => tracing::info!(error = %format!("{error:#}"), "app channel closed"),
                }
                socket.close().await;
            }
            Ok(Attach::Reconciled) => return,
            Err(error) => tracing::warn!(error = %format!("{error:#}"), "app channel attachment failed"),
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(60));
    }
}

/// The attached app channel: admitted player work for the pinned agent,
/// revocation and cancellation. Returns only once a backend disable is
/// adopted and acknowledged.
async fn serve(
    policy: &Policy,
    level: Level,
    revocation: &Mutex<Revocation>,
    agent: &AgentProxy<'_>,
    socket: &mut ProviderSocket,
) -> Result<()> {
    loop {
        let record = socket.receive().await?;
        match record.kind {
            Kind::Request => {
                let mut body = correlation(&record)?;
                body.insert("outcome".into(), answer(policy, level, agent, &record).await);
                socket.send(Kind::Result, body).await?;
            }
            Kind::Revoke => {
                let pair = revoke_pair(&record)?;
                let mut held = revocation.lock().await;
                // Durable before acknowledged: a failed write sends nothing back.
                held.adopt(pair.0, pair.1)?;
                let merged = held.pair();
                drop(held);
                socket.send(Kind::Ack, floor_fields(merged)).await?;
                return Ok(());
            }
            // One operation at a time, each answered before the next record:
            // a cancellation can only name work that is no longer running here.
            Kind::Cancel => {}
            other => bail!("the app channel carries no {} record", other.name()),
        }
    }
}

/// The correlation fields a result echoes, exactly as the bridge sent them.
fn correlation(record: &Record) -> Result<Map<String, Value>> {
    ensure!(record.body.len() == 5, "a request carries correlation and payload only");
    let mut echoed = Map::new();
    for field in ["operation_id", "binding_revision", "deadline_ms", "seal"] {
        let value = record.body.get(field).filter(|value| value.is_string()).with_context(|| format!("no {field}"))?;
        echoed.insert(field.into(), value.clone());
    }
    Ok(echoed)
}

/// One admitted operation for the agent, under this binding, consent and
/// deadline. Anything the agent says beyond a known answer is a rejection.
async fn answer(policy: &Policy, level: Level, agent: &AgentProxy<'_>, record: &Record) -> Value {
    use crate::player::{Code, forwarded, relayable};
    let refused = |code: Code| serde_json::json!({ "error": code.name() });
    let field = |name: &str| record.body.get(name).and_then(Value::as_str).and_then(|text| wire::parse_u64(text).ok());
    if field("binding_revision") != Some(policy.binding_revision) {
        return refused(Code::Denied);
    }
    let Some(deadline) = field("deadline_ms") else { return refused(Code::InvalidInput) };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(u64::MAX);
    let remaining = Duration::from_millis(deadline.saturating_sub(now)).min(Duration::from_secs(30));
    if remaining.is_zero() || level == Level::Off {
        return refused(Code::DesktopUnavailable);
    }
    let control = level == Level::Control && record.body.get("control") == Some(&Value::Bool(true));
    let Some((request, effect)) = record.body.get("payload").and_then(|payload| forwarded(payload, control)) else {
        return refused(Code::InvalidInput);
    };
    if effect && !control {
        return refused(Code::Denied);
    }
    match tokio::time::timeout(remaining, agent.player(&request)).await {
        Ok(Ok(reply)) => relayable(&reply),
        // An effect may have happened; a read has nothing to be uncertain about.
        _ if effect => refused(Code::OutcomeUnknown),
        _ => refused(Code::DesktopUnavailable),
    }
}

/// The pair a backend disable pushes: exactly the two floors.
fn revoke_pair(record: &Record) -> Result<(u64, u64)> {
    ensure!(record.body.len() == 2, "the revocation carries more than its pair");
    let text = |name: &str| record.body.get(name).and_then(Value::as_str).with_context(|| format!("no {name}"));
    Ok((wire::parse_u64(text("local_floor")?)?, wire::parse_u64(text("remote_floor")?)?))
}

/// The live handoff: one agent, one session, one consent.
struct Live {
    id: u64,
    sender: OwnedUniqueName,
    stop: tokio::sync::watch::Sender<bool>,
}

/// `com.threetched.DesktopConnector1` on the system bus.
pub struct Service {
    policy: Arc<Policy>,
    revocation: Arc<Mutex<Revocation>>,
    reconciling: Arc<AtomicBool>,
    live: Arc<Mutex<Option<Live>>>,
    next: AtomicU64,
    last_consent: AtomicU64,
}

impl Service {
    pub fn new(policy: Arc<Policy>, revocation: Revocation) -> Result<Self> {
        let needs = !revocation.trusted || revocation.pending_ack;
        let service = Self {
            policy,
            revocation: Arc::new(Mutex::new(revocation)),
            reconciling: Arc::default(),
            live: Arc::default(),
            next: AtomicU64::new(1),
            last_consent: AtomicU64::new(boot_nanos()?),
        };
        if needs {
            service.reconcile();
        }
        Ok(service)
    }

    /// One reconciliation at a time, in the background.
    fn reconcile(&self) {
        if self.reconciling.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            tokio::spawn(reconcile(self.policy.clone(), self.revocation.clone(), self.reconciling.clone()));
        }
    }
}

fn denied(reason: &str) -> zbus::fdo::Error {
    zbus::fdo::Error::AccessDenied(reason.into())
}

fn sender(header: &zbus::message::Header<'_>) -> zbus::fdo::Result<OwnedUniqueName> {
    header.sender().map(|name| OwnedUniqueName::from(name.to_owned())).ok_or_else(|| denied("no sender"))
}

#[zbus::interface(name = "com.threetched.DesktopConnector1")]
impl Service {
    /// The identity this connector attaches for, shown in the consent UI.
    #[zbus(property)]
    async fn identity(&self) -> String {
        self.policy.identity.clone()
    }

    /// The owner's choice in the session UI. The caller is pinned from bus
    /// and kernel evidence; a second session cannot displace the first.
    /// `off` is a durable local disable, recorded before it is reported.
    async fn set_consent(
        &self,
        level: String,
        record: zbus::zvariant::OwnedFd,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<()> {
        let level = Level::parse(&level).ok_or_else(|| zbus::fdo::Error::InvalidArgs("unknown access level".into()))?;
        let sender = sender(&header)?;
        let mut live = self.live.lock().await;
        if let Some(current) = live.as_ref()
            && current.sender != sender
            && !current.stop.is_closed()
        {
            return Err(denied("another desktop session holds the connector"));
        }
        let (peer, watch) = verify(&self.policy, conn, &sender).await.map_err(|error| {
            tracing::warn!(error = %format!("{error:#}"), "refused a desktop agent");
            denied("this caller is not the owner's verified desktop agent")
        })?;
        verify_consent_record(record, &peer, &self.policy, level, &self.last_consent)
            .map_err(|_| denied("the agent did not issue this consent for its connection"))?;
        if let Some(current) = live.take() {
            let _ = current.stop.send(true);
        }
        if level == Level::Off {
            let disabled = self.revocation.lock().await.disable();
            self.reconcile();
            return disabled.map_err(|error| {
                tracing::error!(error = %format!("{error:#}"), "a local disable was not recorded");
                zbus::fdo::Error::Failed("the disable was not recorded; access stays off".into())
            });
        }
        if !self.revocation.lock().await.trusted {
            self.reconcile();
            return Err(denied("revocation reconciliation is pending"));
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        *live = Some(Live { id, sender, stop });
        tokio::spawn(hold(
            self.policy.clone(), conn.clone(), peer, watch, level, stopped,
            self.live.clone(), self.revocation.clone(), id,
        ));
        Ok(())
    }

    /// The agent ends its own handoff.
    async fn withdraw(&self, #[zbus(header)] header: zbus::message::Header<'_>) -> zbus::fdo::Result<()> {
        let sender = sender(&header)?;
        let mut live = self.live.lock().await;
        match live.as_ref() {
            Some(current) if current.sender == sender => {
                let _ = current.stop.send(true);
                *live = None;
                Ok(())
            }
            _ => Err(denied("no handoff for this caller")),
        }
    }

    /// The handoff ended; the agent asks again if its session still allows.
    #[zbus(signal)]
    async fn consent_ended(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;
}

/// Hold the handoff until the agent, its session or its consent ends.
#[allow(clippy::too_many_arguments)]
async fn hold(
    policy: Arc<Policy>,
    conn: zbus::Connection,
    peer: Peer,
    mut watch: SessionWatch,
    level: Level,
    mut stop: tokio::sync::watch::Receiver<bool>,
    live: Arc<Mutex<Option<Live>>>,
    revocation: Arc<Mutex<Revocation>>,
    id: u64,
) {
    let ended: Result<()> = async {
        let dbus = DBusProxy::new(&conn).await?;
        let mut owner = dbus.receive_name_owner_changed_with_args(&[(0, peer.sender.as_str())]).await?;
        recheck(&policy, &peer, &watch).await?;
        // Work reaches only this pinned agent, by its unique name.
        let agent = AgentProxy::builder(&conn).destination(peer.sender.as_str())?.build().await?;
        let channel = provide(&policy, level, &revocation, &agent);
        tokio::pin!(channel);
        loop {
            tokio::select! {
                biased;
                _ = stop.changed() => bail!("consent withdrawn"),
                _ = peer.pidfd.exited() => bail!("the agent exited"),
                _ = owner.next() => bail!("the agent left the bus"),
                alive = watch.changed() => {
                    ensure!(alive, "login1 evidence lost");
                    recheck(&policy, &peer, &watch).await?;
                }
                _ = &mut channel => bail!("the consent predates a disable"),
            }
        }
    }
    .await;
    if let Err(reason) = ended {
        tracing::info!(reason = %format!("{reason:#}"), pid = peer.pid, "desktop handoff closed");
    }
    let mut live = live.lock().await;
    if live.as_ref().is_some_and(|current| current.id == id) {
        *live = None;
    }
    drop(live);
    if let Ok(emitter) = zbus::object_server::SignalEmitter::new(&conn, OBJECT_PATH) {
        let _ = Service::consent_ended(&emitter).await;
    }
}

/// The agent's view of the connector.
#[zbus::proxy(
    interface = "com.threetched.DesktopConnector1",
    default_service = "com.threetched.DesktopConnector",
    default_path = "/com/threetched/DesktopConnector1",
    gen_blocking = false
)]
pub trait Connector {
    #[zbus(property)]
    fn identity(&self) -> zbus::Result<String>;
    fn set_consent(&self, level: &str, record: zbus::zvariant::OwnedFd) -> zbus::Result<()>;
    fn withdraw(&self) -> zbus::Result<()>;
    #[zbus(signal)]
    fn consent_ended(&self) -> zbus::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Channel;
    use serde_json::json;

    const STATUS: &str = "Name:\top-desktop-agen\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t997\t997\t997\n\
        CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
        CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n";

    #[test]
    fn only_the_unelevated_setgid_agent_of_the_owner_passes() {
        let status = parse_status(STATUS).unwrap();
        status.require_agent(1000, 997).unwrap();
        assert!(status.require_agent(1001, 997).is_err());
        assert!(status.require_agent(1000, 998).is_err());
        let impostor = parse_status(&STATUS.replace("1000\t997\t997\t997", "1000\t1000\t1000\t1000")).unwrap();
        assert!(impostor.require_agent(1000, 997).is_err());
        let elevated = parse_status(&STATUS.replace("Uid:\t1000\t1000\t1000\t1000", "Uid:\t1000\t0\t0\t0")).unwrap();
        assert!(elevated.require_agent(1000, 997).is_err());
        let capable = parse_status(&STATUS.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000400")).unwrap();
        assert!(capable.require_agent(1000, 997).is_err());
        assert!(parse_status("Uid:\t1000\n").is_err());
    }

    #[test]
    fn the_launch_scope_must_be_the_owners_login_session() {
        assert_eq!(session_from_cgroup("0::/user.slice/user-1000.slice/session-3.scope\n", 1000).unwrap(), "3");
        for cgroup in [
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n",
            "0::/user.slice/user-1001.slice/session-3.scope\n",
            "0::/system.slice/op-desktop-connector.service\n",
            "12:pids:/user.slice\n0::/user.slice/user-1000.slice/session-3.scope\n",
            "0::/user.slice/user-1000.slice/session-.scope\n",
        ] {
            assert!(session_from_cgroup(cgroup, 1000).is_err(), "{cgroup}");
        }
    }

    #[test]
    fn the_connector_signs_exactly_what_the_bridge_verifies() {
        let (bridge_key, identity) = (SigningKey::from_bytes(&[5; 32]), SigningKey::from_bytes(&[3; 32]));
        let bridge_end = |signer: &SigningKey| {
            Channel::bridge(Subprotocol::App, Keys::new(Signer::from_key(signer.clone()), identity.verifying_key()))
        };
        let provider_end = |signer: &SigningKey| {
            Channel::provider(Subprotocol::App, Keys::new(Signer::from_key(signer.clone()), bridge_key.verifying_key()))
        };
        let open = |bridge: &mut Channel| {
            bridge
                .send(Kind::Challenge, json!({
                    "challenge": wire::encode_bytes(&[4; 32]), "connection_epoch": "8", "role": "connector",
                    "route_generation": "2", "session_epoch": "opaque",
                }).as_object().unwrap().clone())
                .unwrap()
        };
        let mut bridge = bridge_end(&bridge_key);
        let mut connector = provider_end(&identity);
        let challenge = connector.receive(&open(&mut bridge)).unwrap();
        let body = proof_body(&challenge, &[6; 32], Level::Inspect, (5, 1), "inst", 7).unwrap();
        let record = bridge.receive(&connector.send(Kind::Proof, body).unwrap()).unwrap();
        assert_eq!((&record.body["consent"], &record.body["local_floor"]), (&json!("inspect"), &json!("5")));
        assert_eq!(record.body["exporter"], wire::encode_bytes(&[6; 32]));
        // The bridge moved on: the connector adopts its pair and signs the ack.
        let attached = connector.receive(&bridge.send(Kind::Attached, floor_fields((5, 2))).unwrap()).unwrap();
        assert_eq!(attached_pair(&attached).unwrap(), (5, 2));
        let ack = bridge.receive(&connector.send(Kind::Ack, floor_fields((5, 2))).unwrap()).unwrap();
        assert_eq!(ack.body, floor_fields((5, 2)));
        // Any key but the identity's is refused at the proof, and any bridge
        // key but the control plane's at the challenge.
        let mut bridge = bridge_end(&bridge_key);
        let mut stranger = provider_end(&SigningKey::from_bytes(&[8; 32]));
        let challenge = stranger.receive(&open(&mut bridge)).unwrap();
        let proof = stranger.send(Kind::Proof, proof_body(&challenge, &[6; 32], Level::Off, (0, 0), "inst", 7).unwrap()).unwrap();
        assert!(bridge.receive(&proof).is_err());
        let mut impostor = bridge_end(&SigningKey::from_bytes(&[9; 32]));
        assert!(provider_end(&identity).receive(&open(&mut impostor)).is_err());
        // A challenge meant for the executor is never answered.
        let mut wrong = challenge.clone();
        wrong.body.insert("role".into(), json!("executor"));
        assert!(proof_body(&wrong, &[6; 32], Level::Off, (0, 0), "inst", 7).is_err());
    }

    #[test]
    fn levels_are_closed() {
        assert_eq!(Level::parse("control"), Some(Level::Control));
        assert_eq!(Level::parse("Control"), None);
        assert_eq!(Level::parse("on"), None);
    }
}
