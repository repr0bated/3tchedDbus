//! Root host adapter for Decoy-owned browser route carriers.
//!
//! This process terminates only the private, signed BRC1 carrier protocol. It
//! never parses browser bytes and never maps a network address to an identity.
//! A verified frame names an already-admitted login session and lease
//! generation; the adapter owns the matching 3LOGIN1 Unix control connection
//! and passes an OPEN carrier descriptor to the bridge unchanged.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, IoSlice, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use ed25519_dalek::VerifyingKey;
use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
use op_identity::browser_route_carrier::{
    ACK, CarrierFrameKind, FRAME_LEN, MAX_CLOCK_SKEW_SECS, NACK, SignedCarrierFrame,
};
use op_identity::issued_identity::parse_trust_store;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use uuid::Uuid;

const CONTROL_SOCKET: &str = "/run/opdbus/browser-login-owner.sock";
const CONTROL_READY_PATH: &str = "/run/opdbus/runit-ready/browser-login-owner";
const READY_PATH: &str = "/run/opdbus/runit-ready/op-browser-route-adapter";
const LOGIN_MAGIC: &[u8; 8] = b"3LOGIN1\0";
const LOGIN_FRAME_LEN: usize = LOGIN_MAGIC.len() + 16;
const STREAM: u8 = 0x01;

const MAX_ACTIVE_SESSIONS: usize = 128;
const MAX_CONNECTION_TASKS: usize = 64;
const MAX_PENDING_OPENS_PER_SESSION: usize = 8;
const MAX_ACTIVE_REPLAY_ENTRIES: usize = 8_192;
const MAX_ACTIVE_TOMBSTONES: usize = MAX_ACTIVE_REPLAY_ENTRIES;
const MAX_JOURNAL_RECORDS: usize = (MAX_ACTIVE_REPLAY_ENTRIES + MAX_ACTIVE_TOMBSTONES) * 2;
const MAX_REPLAY_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TRUST_FILE_BYTES: u64 = 64 * 1024;
const MAX_OWNER_READY_BYTES: u64 = 4 * 1024;

const FRAME_DEADLINE: Duration = Duration::from_secs(5);
const RESPONSE_DEADLINE: Duration = Duration::from_secs(5);
const CONTROL_CONNECT_DEADLINE: Duration = Duration::from_secs(5);
const CONTROL_ACK_DEADLINE: Duration = Duration::from_secs(10);
// BIND waits for the mounted tls.login receipt, including its durable checkpoint.
// Leave room for the ACK within the Decoy issuer's default 25-second wait.
const LOGIN_ADMISSION_DEADLINE: Duration = Duration::from_secs(20);
const CONTROL_CLOSE_DEADLINE: Duration = Duration::from_secs(5);

const ENV_LISTEN: &str = "OP_BROWSER_ROUTE_ADAPTER_LISTEN";
const ENV_DECOY_PEER: &str = "OP_BROWSER_ROUTE_ADAPTER_DECOY_PEER";
const ENV_INTERFACE: &str = "OP_BROWSER_ROUTE_ADAPTER_INTERFACE";
const ENV_TRUST_STORE: &str = "OP_BROWSER_ROUTE_ADAPTER_TRUST_STORE";
const ENV_REPLAY_STORE: &str = "OP_BROWSER_ROUTE_ADAPTER_REPLAY_STORE";

#[derive(Clone)]
struct Config {
    listen: SocketAddr,
    decoy_peer: IpAddr,
    interface: String,
    trust_store: PathBuf,
    replay_store: PathBuf,
    control_socket: PathBuf,
    ready_path: PathBuf,
}

impl Config {
    fn from_env() -> Result<Self> {
        ensure!(
            nix::unistd::geteuid().is_root(),
            "browser route adapter requires the root service identity"
        );
        let listen = required_env(ENV_LISTEN)?.parse::<SocketAddr>()?;
        let decoy_peer = required_env(ENV_DECOY_PEER)?.parse::<IpAddr>()?;
        let interface = required_env(ENV_INTERFACE)?;
        ensure!(
            !listen.ip().is_unspecified()
                && !listen.ip().is_loopback()
                && !listen.ip().is_multicast(),
            "adapter listen address must be one exact non-local address"
        );
        ensure!(
            !decoy_peer.is_unspecified()
                && !decoy_peer.is_loopback()
                && !decoy_peer.is_multicast(),
            "Decoy peer must be one exact non-local address"
        );
        ensure!(
            listen.is_ipv4() == decoy_peer.is_ipv4(),
            "adapter listen and Decoy peer address families differ"
        );
        ensure!(
            !interface.is_empty()
                && interface.len() < libc::IFNAMSIZ
                && !interface.as_bytes().contains(&0)
                && !interface.contains('/'),
            "invalid adapter interface name"
        );
        ensure!(
            interface == "CloudflareWARP",
            "browser route adapter must remain bound to CloudflareWARP"
        );
        let trust_store = required_path(ENV_TRUST_STORE)?;
        let replay_store = required_path(ENV_REPLAY_STORE)?;
        ensure!(
            trust_store != replay_store,
            "trust and replay stores must be distinct"
        );
        Ok(Self {
            listen,
            decoy_peer,
            interface,
            trust_store,
            replay_store,
            control_socket: PathBuf::from(CONTROL_SOCKET),
            ready_path: PathBuf::from(READY_PATH),
        })
    }
}

fn required_env(name: &str) -> Result<String> {
    let value = std::env::var(name).with_context(|| format!("{name} is required"))?;
    ensure!(
        !value.is_empty() && value.len() <= 4_096 && !value.as_bytes().contains(&0),
        "{name} is empty or oversized"
    );
    Ok(value)
}

fn required_path(name: &str) -> Result<PathBuf> {
    let path = PathBuf::from(required_env(name)?);
    ensure!(normalized_absolute(&path), "{name} must be normalized and absolute");
    Ok(path)
}

fn normalized_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|component| {
            matches!(component, Component::RootDir | Component::Normal(_))
        })
}

fn unix_now() -> Result<i64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).context("system clock exceeds signed Unix seconds")
}

fn protected_parent(path: &Path, label: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .with_context(|| format!("{label} has no parent"))?;
    let canonical = fs::canonicalize(parent)
        .with_context(|| format!("resolve {label} parent {}", parent.display()))?;
    ensure!(
        canonical == parent,
        "{label} parent is not its normalized canonical path"
    );
    let metadata = fs::symlink_metadata(parent)?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == 0
            && metadata.permissions().mode() & 0o022 == 0,
        "{label} parent is not root-owned and protected"
    );
    Ok(())
}

fn load_trust_store(path: &Path) -> Result<HashMap<String, VerifyingKey>> {
    protected_parent(path, "Decoy trust store")?;
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect Decoy trust store {}", path.display()))?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == 0
            && metadata.nlink() == 1
            && metadata.permissions().mode() & 0o022 == 0
            && metadata.len() <= MAX_TRUST_FILE_BYTES,
        "Decoy trust store is not a root-owned, write-protected bounded regular file"
    );
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = options
        .open(path)
        .with_context(|| format!("open Decoy trust store {}", path.display()))?;
    let opened = file.metadata()?;
    ensure!(
        opened.dev() == metadata.dev() && opened.ino() == metadata.ino(),
        "Decoy trust store changed while opening"
    );
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    std::io::Read::by_ref(&mut file)
        .take(MAX_TRUST_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_TRUST_FILE_BYTES,
        "Decoy trust store exceeds its size bound"
    );
    parse_trust_store(&bytes).context("parse Decoy trust store")
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReplayKey {
    key_id: String,
    nonce: [u8; 16],
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayRecord {
    domain: String,
    key_id: String,
    nonce_hex: String,
    expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct GenerationKey {
    session_id: Uuid,
    generation: Uuid,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TombstoneRecord {
    domain: String,
    session_id: Uuid,
    generation: Uuid,
    expires_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum JournalRecord {
    Replay(ReplayRecord),
    Tombstone(TombstoneRecord),
}

struct ReplayStore {
    path: PathBuf,
    file: File,
    _lock: File,
    entries: HashMap<ReplayKey, i64>,
    tombstones: HashMap<GenerationKey, i64>,
    records: usize,
    failed: Option<String>,
}

impl ReplayStore {
    fn open(path: &Path, now: i64) -> Result<Self> {
        ensure!(normalized_absolute(path), "replay-store path is not normalized");
        protected_parent(path, "browser route replay store")?;
        let lock_path = path.with_extension("lock");
        ensure!(lock_path != path, "replay-store lock path aliases data path");
        let lock = open_protected_file(&lock_path, true)?;
        // SAFETY: lock owns a live descriptor and LOCK_NB prevents startup blocking.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error()).context("browser route replay store is in use");
        }
        let mut file = open_protected_file(path, true)?;
        let length = file.metadata()?.len();
        ensure!(
            length <= MAX_REPLAY_FILE_BYTES,
            "browser route replay store exceeds its byte bound"
        );
        file.seek(SeekFrom::Start(0))?;
        let reader = BufReader::new(file.try_clone()?);
        let mut entries: HashMap<ReplayKey, i64> = HashMap::new();
        let mut tombstones: HashMap<GenerationKey, i64> = HashMap::new();
        let mut records = 0usize;
        for line in reader.lines() {
            let line = line.context("read browser route replay record")?;
            ensure!(!line.trim().is_empty(), "empty browser route replay record");
            records = records.checked_add(1).context("replay record count overflow")?;
            ensure!(records <= MAX_JOURNAL_RECORDS, "too many browser route journal records");
            let record: JournalRecord =
                serde_json::from_str(&line).context("parse browser route replay record")?;
            match record {
                JournalRecord::Replay(record) => {
                    ensure!(record.domain == "BRC1", "wrong browser route replay domain");
                    ensure!(
                        !record.key_id.is_empty()
                            && record.key_id.len() <= 64
                            && !record.key_id.as_bytes().contains(&0),
                        "invalid browser route replay key id"
                    );
                    let nonce = hex::decode(&record.nonce_hex)
                        .ok()
                        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
                        .context("invalid browser route replay nonce")?;
                    if record.expires_at.saturating_add(MAX_CLOCK_SKEW_SECS) >= now {
                        let key = ReplayKey {
                            key_id: record.key_id,
                            nonce,
                        };
                        entries
                            .entry(key)
                            .and_modify(|expiry| *expiry = (*expiry).max(record.expires_at))
                            .or_insert(record.expires_at);
                    }
                }
                JournalRecord::Tombstone(record) => {
                    ensure!(
                        record.domain == "BRC1_REVOKED",
                        "wrong browser route tombstone domain"
                    );
                    ensure!(
                        !record.session_id.is_nil() && !record.generation.is_nil(),
                        "browser route tombstone contains a nil UUID"
                    );
                    if record.expires_at.saturating_add(MAX_CLOCK_SKEW_SECS) >= now {
                        let key = GenerationKey {
                            session_id: record.session_id,
                            generation: record.generation,
                        };
                        tombstones
                            .entry(key)
                            .and_modify(|expiry| *expiry = (*expiry).max(record.expires_at))
                            .or_insert(record.expires_at);
                    }
                }
            }
        }
        ensure!(
            entries.len() <= MAX_ACTIVE_REPLAY_ENTRIES,
            "browser route replay capacity is exhausted"
        );
        ensure!(
            tombstones.len() <= MAX_ACTIVE_TOMBSTONES,
            "browser route tombstone capacity is exhausted"
        );
        file.seek(SeekFrom::End(0))?;
        let mut store = Self {
            path: path.to_owned(),
            file,
            _lock: lock,
            entries,
            tombstones,
            records,
            failed: None,
        };
        if store.records != store.entries.len() + store.tombstones.len() {
            store.compact()?;
        }
        Ok(store)
    }

    fn consume(&mut self, frame: &SignedCarrierFrame, now: i64) -> Result<()> {
        if let Some(error) = &self.failed {
            bail!("browser route replay store unavailable: {error}");
        }
        self.entries.retain(|_, expires_at| {
            expires_at.saturating_add(MAX_CLOCK_SKEW_SECS) >= now
        });
        let key = ReplayKey {
            key_id: frame.key_id.clone(),
            nonce: frame.nonce,
        };
        ensure!(!self.entries.contains_key(&key), "replayed browser route frame");
        ensure!(
            self.entries.len() < MAX_ACTIVE_REPLAY_ENTRIES,
            "browser route replay capacity exhausted"
        );
        let record = ReplayRecord {
            domain: "BRC1".to_owned(),
            key_id: key.key_id.clone(),
            nonce_hex: hex::encode(key.nonce),
            expires_at: frame.expires_at,
        };
        let persisted = (|| -> Result<()> {
            serde_json::to_writer(&mut self.file, &record)?;
            self.file.write_all(b"\n")?;
            self.file.sync_data()?;
            Ok(())
        })();
        if let Err(error) = persisted {
            self.failed = Some(error.to_string());
            return Err(error).context("persist browser route replay record");
        }
        self.entries.insert(key, frame.expires_at);
        self.records += 1;
        if self.records >= MAX_JOURNAL_RECORDS {
            if let Err(error) = self.compact() {
                self.failed = Some(error.to_string());
                return Err(error).context("compact browser route replay store");
            }
        }
        Ok(())
    }

    fn is_tombstoned(&mut self, key: GenerationKey, now: i64) -> Result<bool> {
        if let Some(error) = &self.failed {
            bail!("browser route replay store unavailable: {error}");
        }
        self.tombstones.retain(|_, expires_at| {
            expires_at.saturating_add(MAX_CLOCK_SKEW_SECS) >= now
        });
        Ok(self.tombstones.contains_key(&key))
    }

    fn record_tombstone(
        &mut self,
        key: GenerationKey,
        expires_at: i64,
        now: i64,
    ) -> Result<()> {
        if let Some(error) = &self.failed {
            bail!("browser route replay store unavailable: {error}");
        }
        self.tombstones.retain(|_, retained_until| {
            retained_until.saturating_add(MAX_CLOCK_SKEW_SECS) >= now
        });
        if self
            .tombstones
            .get(&key)
            .is_some_and(|retained_until| *retained_until >= expires_at)
        {
            return Ok(());
        }
        ensure!(
            self.tombstones.contains_key(&key)
                || self.tombstones.len() < MAX_ACTIVE_TOMBSTONES,
            "browser route tombstone capacity exhausted"
        );
        let record = TombstoneRecord {
            domain: "BRC1_REVOKED".to_owned(),
            session_id: key.session_id,
            generation: key.generation,
            expires_at,
        };
        let persisted = (|| -> Result<()> {
            serde_json::to_writer(&mut self.file, &record)?;
            self.file.write_all(b"\n")?;
            self.file.sync_data()?;
            Ok(())
        })();
        if let Err(error) = persisted {
            self.failed = Some(error.to_string());
            return Err(error).context("persist browser route generation tombstone");
        }
        self.tombstones
            .entry(key)
            .and_modify(|retained_until| *retained_until = (*retained_until).max(expires_at))
            .or_insert(expires_at);
        self.records += 1;
        if self.records >= MAX_JOURNAL_RECORDS {
            if let Err(error) = self.compact() {
                self.failed = Some(error.to_string());
                return Err(error).context("compact browser route replay store");
            }
        }
        Ok(())
    }

    fn compact(&mut self) -> Result<()> {
        let parent = self
            .path
            .parent()
            .context("replay store has no parent")?
            .to_owned();
        let name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .context("replay-store filename is not UTF-8")?
            .to_owned();
        let temporary = parent.join(format!(".{name}.compact.{}", std::process::id()));
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let mut output = options
            .open(&temporary)
            .with_context(|| format!("create replay compaction file {}", temporary.display()))?;
        let result = (|| -> Result<()> {
            let mut rows = self.entries.iter().collect::<Vec<_>>();
            rows.sort_by(|(left, _), (right, _)| {
                left.key_id
                    .cmp(&right.key_id)
                    .then_with(|| left.nonce.cmp(&right.nonce))
            });
            for (key, expires_at) in rows {
                let record = ReplayRecord {
                    domain: "BRC1".to_owned(),
                    key_id: key.key_id.clone(),
                    nonce_hex: hex::encode(key.nonce),
                    expires_at: *expires_at,
                };
                serde_json::to_writer(&mut output, &record)?;
                output.write_all(b"\n")?;
            }
            let mut tombstones = self.tombstones.iter().collect::<Vec<_>>();
            tombstones.sort_by(|(left, _), (right, _)| {
                left.session_id
                    .as_bytes()
                    .cmp(right.session_id.as_bytes())
                    .then_with(|| left.generation.as_bytes().cmp(right.generation.as_bytes()))
            });
            for (key, expires_at) in tombstones {
                let record = TombstoneRecord {
                    domain: "BRC1_REVOKED".to_owned(),
                    session_id: key.session_id,
                    generation: key.generation,
                    expires_at: *expires_at,
                };
                serde_json::to_writer(&mut output, &record)?;
                output.write_all(b"\n")?;
            }
            output.sync_all()?;
            fs::rename(&temporary, &self.path)?;
            File::open(&parent)?.sync_all()?;
            self.file = open_protected_file(&self.path, false)?;
            self.file.seek(SeekFrom::End(0))?;
            self.records = self.entries.len() + self.tombstones.len();
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

fn open_protected_file(path: &Path, create: bool) -> Result<File> {
    let existed = match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    };
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .append(true)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options
        .open(path)
        .with_context(|| format!("open protected file {}", path.display()))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == 0
            && metadata.nlink() == 1
            && metadata.permissions().mode() & 0o077 == 0,
        "{} is not a protected root-owned regular file",
        path.display()
    );
    if create && !existed {
        file.sync_all()?;
        File::open(path.parent().context("protected file has no parent")?)?.sync_all()?;
    }
    Ok(file)
}

struct OpenCommand {
    carrier: TcpStream,
    completed: oneshot::Sender<Result<()>>,
    deadline: tokio::time::Instant,
}

#[derive(Clone)]
struct ControlHandle {
    token: u64,
    opens: mpsc::Sender<OpenCommand>,
}

struct RouteLease {
    generation: Uuid,
    expires_at: i64,
    control: ControlHandle,
    cancel: watch::Sender<bool>,
    ended: watch::Receiver<bool>,
}

impl RouteLease {
    async fn shutdown(self) {
        let _ = self.cancel.send(true);
        let mut ended = self.ended.clone();
        let _ = tokio::time::timeout(CONTROL_CLOSE_DEADLINE, async move {
            while !*ended.borrow() {
                if ended.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
    }
}

impl Drop for RouteLease {
    fn drop(&mut self) {
        let _ = self.cancel.send(true);
    }
}

struct SessionSlot {
    present: AtomicBool,
    route: AsyncMutex<Option<RouteLease>>,
}

impl SessionSlot {
    fn new() -> Self {
        Self {
            present: AtomicBool::new(true),
            route: AsyncMutex::new(None),
        }
    }
}

struct RouteRegistry {
    sessions: AsyncMutex<HashMap<Uuid, Arc<SessionSlot>>>,
    next_token: AtomicU64,
    control_socket: PathBuf,
    replay: Arc<Mutex<ReplayStore>>,
}

impl RouteRegistry {
    fn new(control_socket: PathBuf, replay: Arc<Mutex<ReplayStore>>) -> Arc<Self> {
        Arc::new(Self {
            sessions: AsyncMutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            control_socket,
            replay,
        })
    }

    async fn tombstoned(&self, key: GenerationKey, now: i64) -> Result<bool> {
        let replay = self.replay.clone();
        tokio::task::spawn_blocking(move || {
            let mut store = replay
                .lock()
                .map_err(|_| anyhow!("browser route replay store lock poisoned"))?;
            store.is_tombstoned(key, now)
        })
        .await
        .context("browser route tombstone worker stopped")?
    }

    async fn record_tombstone(
        &self,
        key: GenerationKey,
        expires_at: i64,
        now: i64,
    ) -> Result<()> {
        let replay = self.replay.clone();
        tokio::task::spawn_blocking(move || {
            let mut store = replay
                .lock()
                .map_err(|_| anyhow!("browser route replay store lock poisoned"))?;
            store.record_tombstone(key, expires_at, now)
        })
        .await
        .context("browser route tombstone worker stopped")?
    }

    async fn slot(self: &Arc<Self>, session_id: Uuid, create: bool) -> Result<Arc<SessionSlot>> {
        let mut sessions = self.sessions.lock().await;
        if let Some(slot) = sessions.get(&session_id) {
            return Ok(slot.clone());
        }
        ensure!(create, "browser route is not bound");
        ensure!(
            sessions.len() < MAX_ACTIVE_SESSIONS,
            "browser route session capacity exhausted"
        );
        let slot = Arc::new(SessionSlot::new());
        sessions.insert(session_id, slot.clone());
        Ok(slot)
    }

    async fn bind(
        self: &Arc<Self>,
        session_id: Uuid,
        generation: Uuid,
        expires_at: i64,
    ) -> Result<()> {
        loop {
            let slot = self.slot(session_id, true).await?;
            let mut route = slot.route.lock().await;
            if !slot.present.load(Ordering::Acquire) {
                continue;
            }
            let now = unix_now()?;
            let key = GenerationKey {
                session_id,
                generation,
            };
            if self.tombstoned(key, now).await? {
                self.remove_empty(session_id, &slot, &route).await;
                bail!("browser route generation is revoked");
            }
            if route
                .as_ref()
                .is_some_and(|lease| lease.expires_at <= now)
            {
                if let Some(expired) = route.take() {
                    expired.shutdown().await;
                }
            }
            if let Some(current) = route.as_mut() {
                if current.generation == generation
                    && !current.control.opens.is_closed()
                    && !*current.ended.borrow()
                {
                    current.expires_at = current.expires_at.max(expires_at);
                    let token = current.control.token;
                    let retained_expiry = current.expires_at;
                    drop(route);
                    self.spawn_expiry(
                        session_id,
                        slot,
                        generation,
                        token,
                        retained_expiry,
                    );
                    return Ok(());
                }
            }
            let replaced = route
                .as_ref()
                .filter(|lease| lease.generation != generation)
                .map(|lease| (lease.generation, lease.expires_at));
            if let Some((replaced_generation, replaced_expiry)) = replaced {
                let replaced_key = GenerationKey {
                    session_id,
                    generation: replaced_generation,
                };
                self.record_tombstone(replaced_key, replaced_expiry, now)
                    .await?;
            }
            if let Some(replaced) = route.take() {
                replaced.shutdown().await;
            }
            let lease = match self
                .establish_control(session_id, generation, expires_at, slot.clone())
                .await
            {
                Ok(lease) => lease,
                Err(error) => {
                    self.remove_empty(session_id, &slot, &route).await;
                    return Err(error);
                }
            };
            let token = lease.control.token;
            *route = Some(lease);
            drop(route);
            self.spawn_expiry(session_id, slot, generation, token, expires_at);
            return Ok(());
        }
    }

    async fn revoke(
        self: &Arc<Self>,
        session_id: Uuid,
        generation: Uuid,
        expires_at: i64,
    ) -> Result<()> {
        let key = GenerationKey {
            session_id,
            generation,
        };
        let now = unix_now()?;
        // The signed exact-generation intent is durable before any in-memory
        // control is closed. Retrying a lost ACK therefore remains idempotent.
        self.record_tombstone(key, expires_at, now).await?;
        loop {
            let Some(slot) = self.sessions.lock().await.get(&session_id).cloned() else {
                return Ok(());
            };
            let mut route = slot.route.lock().await;
            if !slot.present.load(Ordering::Acquire) {
                continue;
            }
            let current = route
                .as_ref()
                .map(|lease| (lease.generation, lease.expires_at));
            if let Some((current_generation, current_expiry)) = current {
                if current_generation != generation {
                    // A late exact-generation REVOKE must not disturb a newer
                    // active generation. Its durable tombstone is still ACKed.
                    return Ok(());
                }
                self.record_tombstone(key, current_expiry.max(expires_at), now)
                    .await?;
            }
            if let Some(revoked) = route.take() {
                revoked.shutdown().await;
            }
            self.remove_empty(session_id, &slot, &route).await;
            return Ok(());
        }
    }

    async fn open(
        self: &Arc<Self>,
        session_id: Uuid,
        generation: Uuid,
        expires_at: i64,
        carrier: TcpStream,
    ) -> Result<()> {
        let carrier = carrier;
        let deadline = tokio::time::Instant::now() + CONTROL_ACK_DEADLINE;
        loop {
            let slot = match self.slot(session_id, false).await {
                Ok(slot) => slot,
                Err(error) => {
                    reject(carrier).await;
                    return Err(error);
                }
            };
            let mut route = slot.route.lock().await;
            if !slot.present.load(Ordering::Acquire) {
                continue;
            }
            let now = match unix_now() {
                Ok(now) => now,
                Err(error) => {
                    drop(route);
                    reject(carrier).await;
                    return Err(error);
                }
            };
            let key = GenerationKey {
                session_id,
                generation,
            };
            match self.tombstoned(key, now).await {
                Ok(false) => {}
                Ok(true) => {
                    drop(route);
                    reject(carrier).await;
                    bail!("browser route generation is revoked");
                }
                Err(error) => {
                    drop(route);
                    reject(carrier).await;
                    return Err(error);
                }
            }
            if route
                .as_ref()
                .is_some_and(|lease| lease.expires_at <= now)
            {
                if let Some(expired) = route.take() {
                    expired.shutdown().await;
                }
                self.remove_empty(session_id, &slot, &route).await;
            }
            // Frames carry a rolling per-connection expiry. A concurrent BIND
            // may already have renewed the same generation later, so accept
            // any still-valid frame expiry within the retained route's.
            let control = route
                .as_ref()
                .filter(|lease| {
                    lease.generation == generation && expires_at <= lease.expires_at
                })
                .map(|lease| lease.control.clone());
            let Some(control) = control else {
                drop(route);
                reject(carrier).await;
                bail!("browser route generation or expiry is not active");
            };
            if control.opens.is_closed() {
                drop(route);
                reject(carrier).await;
                bail!("browser route control is closed");
            }
            let (completed, result) = oneshot::channel();
            let command = OpenCommand {
                carrier,
                completed,
                deadline,
            };
            match control.opens.try_send(command) {
                Ok(()) => {
                    drop(route);
                    return tokio::time::timeout_at(deadline, result)
                        .await
                        .context("browser carrier handoff timed out")?
                        .context("browser carrier control stopped")?;
                }
                Err(error) => {
                    let command = error.into_inner();
                    drop(route);
                    reject(command.carrier).await;
                    bail!("browser route control queue is full or closed");
                }
            }
        }
    }

    async fn establish_control(
        self: &Arc<Self>,
        session_id: Uuid,
        generation: Uuid,
        expires_at: i64,
        slot: Arc<SessionSlot>,
    ) -> Result<RouteLease> {
        let identity = control_socket_identity(&self.control_socket)?;
        let mut stream = tokio::time::timeout(
            CONTROL_CONNECT_DEADLINE,
            UnixStream::connect(&self.control_socket),
        )
        .await
        .context("browser login owner connect timed out")??;
        ensure!(
            control_socket_identity(&self.control_socket)? == identity,
            "browser login owner socket changed during connect"
        );
        ensure!(
            stream.peer_cred()?.uid() == 0,
            "browser login owner peer is not root"
        );
        let mut login = [0u8; LOGIN_FRAME_LEN];
        login[..LOGIN_MAGIC.len()].copy_from_slice(LOGIN_MAGIC);
        login[LOGIN_MAGIC.len()..].copy_from_slice(session_id.as_bytes());
        tokio::time::timeout(CONTROL_ACK_DEADLINE, stream.write_all(&login))
            .await
            .context("browser login owner write timed out")??;
        let mut response = [0u8; 1];
        tokio::time::timeout(LOGIN_ADMISSION_DEADLINE, stream.read_exact(&mut response))
            .await
            .context("browser login owner admission timed out")??;
        ensure!(response[0] == ACK, "browser login owner rejected session");

        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        ensure!(token != 0 && token != u64::MAX, "browser route token space exhausted");
        let (open_tx, open_rx) = mpsc::channel(MAX_PENDING_OPENS_PER_SESSION);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (ended_tx, ended_rx) = watch::channel(false);
        let registry = self.clone();
        tokio::spawn(async move {
            let result = control_actor(stream, open_rx, cancel_rx).await;
            let _ = ended_tx.send(true);
            if let Err(error) = result {
                tracing::warn!(%error, "browser route control ended");
            }
            registry
                .control_ended(session_id, slot, token)
                .await;
        });
        Ok(RouteLease {
            generation,
            expires_at,
            control: ControlHandle {
                token,
                opens: open_tx,
            },
            cancel: cancel_tx,
            ended: ended_rx,
        })
    }

    async fn control_ended(
        self: &Arc<Self>,
        session_id: Uuid,
        slot: Arc<SessionSlot>,
        token: u64,
    ) {
        let mut route = slot.route.lock().await;
        if route
            .as_ref()
            .is_some_and(|lease| lease.control.token == token)
        {
            route.take();
        }
        self.remove_empty(session_id, &slot, &route).await;
    }

    fn spawn_expiry(
        self: &Arc<Self>,
        session_id: Uuid,
        slot: Arc<SessionSlot>,
        generation: Uuid,
        token: u64,
        expires_at: i64,
    ) {
        let registry = self.clone();
        tokio::spawn(async move {
            loop {
                let now = unix_now().unwrap_or(expires_at);
                if now >= expires_at {
                    break;
                }
                let delay = u64::try_from(expires_at.saturating_sub(now)).unwrap_or(1);
                tokio::time::sleep(Duration::from_secs(delay.max(1))).await;
            }
            let mut route = slot.route.lock().await;
            if !slot.present.load(Ordering::Acquire) {
                return;
            }
            let matches = route.as_ref().is_some_and(|lease| {
                lease.generation == generation
                    && lease.control.token == token
                    && lease.expires_at == expires_at
            });
            // A broken wall clock cannot safely extend an identity route.
            if matches && unix_now().map_or(true, |now| now >= expires_at) {
                if let Some(expired) = route.take() {
                    expired.shutdown().await;
                }
                registry.remove_empty(session_id, &slot, &route).await;
            }
        });
    }

    async fn remove_empty(
        &self,
        session_id: Uuid,
        slot: &Arc<SessionSlot>,
        route: &tokio::sync::MutexGuard<'_, Option<RouteLease>>,
    ) {
        if route.is_some() {
            return;
        }
        let mut sessions = self.sessions.lock().await;
        if sessions
            .get(&session_id)
            .is_some_and(|current| Arc::ptr_eq(current, slot))
        {
            slot.present.store(false, Ordering::Release);
            sessions.remove(&session_id);
        }
    }

    async fn shutdown_all(&self) {
        let slots = {
            let mut sessions = self.sessions.lock().await;
            let slots = sessions.values().cloned().collect::<Vec<_>>();
            for slot in &slots {
                slot.present.store(false, Ordering::Release);
            }
            sessions.clear();
            slots
        };
        for slot in slots {
            if let Some(route) = slot.route.lock().await.take() {
                route.shutdown().await;
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SocketIdentity {
    device: u64,
    inode: u64,
    uid: u32,
    ctime: i64,
    ctime_nsec: i64,
}

fn control_socket_identity(path: &Path) -> Result<SocketIdentity> {
    ensure!(normalized_absolute(path), "control socket path is not normalized");
    protected_parent(path, "browser login owner socket")?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.file_type().is_socket()
            && metadata.uid() == 0
            && metadata.nlink() == 1
            && metadata.permissions().mode() & 0o777 == 0o600,
        "browser login owner is not a protected root-owned socket"
    );
    Ok(SocketIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        uid: metadata.uid(),
        ctime: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
    })
}

#[derive(Debug, Deserialize)]
struct OwnerReadyReceipt {
    schema: String,
    pid: u32,
    start_time_ticks: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct OwnerIdentity {
    pid: u32,
    start_time_ticks: u64,
}

fn control_owner_identity(path: &Path) -> Result<OwnerIdentity> {
    ensure!(normalized_absolute(path), "owner readiness path is not normalized");
    protected_parent(path, "browser login owner readiness")?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == 0
            && metadata.nlink() == 1
            && metadata.permissions().mode() & 0o777 == 0o600
            && metadata.len() <= MAX_OWNER_READY_BYTES,
        "browser login owner readiness is not a protected bounded receipt"
    );
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = options.open(path)?;
    let opened = file.metadata()?;
    ensure!(
        opened.dev() == metadata.dev() && opened.ino() == metadata.ino(),
        "browser login owner readiness changed while opening"
    );
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    std::io::Read::by_ref(&mut file)
        .take(MAX_OWNER_READY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_OWNER_READY_BYTES,
        "browser login owner readiness exceeds its byte bound"
    );
    let receipt: OwnerReadyReceipt = serde_json::from_slice(&bytes)?;
    ensure!(
        receipt.schema == "opdbus.browser-login-owner-ready.v1"
            && receipt.pid > 0
            && receipt.start_time_ticks > 0,
        "browser login owner readiness has the wrong contract"
    );
    ensure!(
        process_start_time_ticks(receipt.pid)? == receipt.start_time_ticks,
        "browser login owner process is not live"
    );
    Ok(OwnerIdentity {
        pid: receipt.pid,
        start_time_ticks: receipt.start_time_ticks,
    })
}

fn replay_store_failed(replay: &Arc<Mutex<ReplayStore>>) -> bool {
    match replay.lock() {
        Ok(store) => store.failed.is_some(),
        Err(_) => true,
    }
}

async fn control_actor(
    mut control: UnixStream,
    mut commands: mpsc::Receiver<OpenCommand>,
    mut cancel: watch::Receiver<bool>,
) -> Result<()> {
    loop {
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                let _ = changed;
                bail!("browser route control cancelled");
            }
            command = commands.recv() => {
                let Some(command) = command else { return Ok(()); };
                let OpenCommand {
                    mut carrier,
                    mut completed,
                    deadline,
                } = command;
                if completed.is_closed() {
                    reject_now(&carrier);
                    continue;
                }
                if tokio::time::Instant::now() >= deadline {
                    reject_now(&carrier);
                    let _ = completed.send(Err(anyhow!("browser carrier handoff timed out")));
                    continue;
                }
                let handoff = tokio::select! {
                    biased;
                    changed = cancel.changed() => {
                        let _ = changed;
                        HandoffEvent::ControlCancelled
                    }
                    _ = completed.closed() => HandoffEvent::RequesterCancelled,
                    _ = tokio::time::sleep_until(deadline) => HandoffEvent::Deadline,
                    result = handoff_carrier(&mut control, &mut carrier) => {
                        HandoffEvent::Finished(result)
                    }
                };
                match handoff {
                    HandoffEvent::ControlCancelled => {
                        reject_now(&carrier);
                        let _ = completed.send(Err(anyhow!("browser route control cancelled")));
                        bail!("browser route control cancelled");
                    }
                    HandoffEvent::RequesterCancelled => {
                        // The descriptor may already have crossed SCM_RIGHTS before
                        // cancellation became observable. Closing the control makes
                        // the bridge revoke any such partially admitted stream.
                        reject_now(&carrier);
                        bail!("browser carrier requester cancelled during handoff");
                    }
                    HandoffEvent::Deadline => {
                        reject_now(&carrier);
                        let _ = completed.send(Err(anyhow!("browser carrier handoff timed out")));
                        bail!("browser carrier handoff timed out");
                    }
                    HandoffEvent::Finished(Ok(())) => {
                        if completed.send(Ok(())).is_err() {
                            bail!("browser carrier requester cancelled after handoff");
                        }
                    }
                    HandoffEvent::Finished(Err(HandoffFailure::Carrier(error))) => {
                        if completed.send(Err(error)).is_err() {
                            bail!("browser carrier requester cancelled after handoff failure");
                        }
                    }
                    HandoffEvent::Finished(Err(HandoffFailure::Control(error))) => {
                        let message = error.to_string();
                        let _ = completed.send(Err(error));
                        bail!("browser carrier handoff failed: {message}");
                    }
                }
            }
            ready = control.readable() => {
                ready?;
                let mut byte = [0u8; 1];
                match control.try_read(&mut byte) {
                    Ok(0) => bail!("browser login owner closed control"),
                    Ok(_) => bail!("browser login owner sent unsolicited control data"),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error).context("observe browser login owner control"),
                }
            }
        }
    }
}

enum HandoffEvent {
    ControlCancelled,
    RequesterCancelled,
    Deadline,
    Finished(std::result::Result<(), HandoffFailure>),
}

enum HandoffFailure {
    Control(anyhow::Error),
    Carrier(anyhow::Error),
}

async fn handoff_carrier(
    control: &mut UnixStream,
    carrier: &mut TcpStream,
) -> std::result::Result<(), HandoffFailure> {
    if let Err(error) = send_carrier_fd(control, carrier.as_raw_fd()).await {
        reject_ref(carrier).await;
        return Err(HandoffFailure::Control(error));
    }
    let mut response = [0u8; 1];
    match control.read_exact(&mut response).await {
        Ok(_) if response[0] == ACK => {}
        Ok(_) => {
            reject_ref(carrier).await;
            return Err(HandoffFailure::Control(anyhow!(
                "browser login owner rejected carrier"
            )));
        }
        Err(error) => {
            reject_ref(carrier).await;
            return Err(HandoffFailure::Control(
                anyhow::Error::from(error)
                    .context("read browser login owner carrier acknowledgment"),
            ));
        }
    }
    let response = carrier
        .write_all(&[ACK])
        .await
        .context("write Decoy carrier acknowledgment");
    if let Err(error) = response {
        return Err(HandoffFailure::Carrier(error));
    }
    // Dropping this duplicate after ACK relinquishes the carrier. The bridge's
    // SCM_RIGHTS duplicate remains the sole host owner of the raw duplex TCP stream.
    Ok(())
}

async fn send_carrier_fd(control: &UnixStream, carrier: RawFd) -> Result<()> {
    let byte = [STREAM];
    let descriptors = [carrier];
    loop {
        control.writable().await?;
        let vectors = [IoSlice::new(&byte)];
        let controls = [ControlMessage::ScmRights(&descriptors)];
        match sendmsg::<()>(
            control.as_raw_fd(),
            &vectors,
            &controls,
            MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
            None,
        ) {
            Ok(1) => return Ok(()),
            Ok(_) => bail!("short browser carrier descriptor send"),
            Err(error) if error == nix::errno::Errno::EAGAIN => continue,
            Err(error) => {
                return Err(io::Error::from_raw_os_error(error as i32))
                    .context("send browser carrier descriptor");
            }
        }
    }
}

async fn reject(mut stream: TcpStream) {
    reject_ref(&mut stream).await;
}

async fn reject_ref(stream: &mut TcpStream) {
    let _ = tokio::time::timeout(RESPONSE_DEADLINE, stream.write_all(&[NACK])).await;
}

fn reject_now(stream: &TcpStream) {
    let _ = stream.try_write(&[NACK]);
}

fn interface_has_address(interface: &str, wanted: IpAddr) -> Result<bool> {
    let interface = CString::new(interface).context("interface name contains NUL")?;
    let mut addresses: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes `addresses` on success.
    if unsafe { libc::getifaddrs(&mut addresses) } != 0 {
        return Err(io::Error::last_os_error()).context("enumerate host interfaces");
    }
    let mut current = addresses;
    let mut found = false;
    while !current.is_null() {
        // SAFETY: nodes returned by getifaddrs remain valid until freeifaddrs.
        let entry = unsafe { &*current };
        if !entry.ifa_name.is_null() && !entry.ifa_addr.is_null() {
            // SAFETY: ifa_name is a NUL-terminated interface name.
            let name = unsafe { CStr::from_ptr(entry.ifa_name) };
            if name.to_bytes() == interface.as_bytes() {
                // SAFETY: family selects the concrete sockaddr representation.
                let observed = match unsafe { (*entry.ifa_addr).sa_family as i32 } {
                    libc::AF_INET => {
                        let address = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
                        Some(IpAddr::V4(std::net::Ipv4Addr::from(
                            address.sin_addr.s_addr.to_ne_bytes(),
                        )))
                    }
                    libc::AF_INET6 => {
                        let address = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in6) };
                        Some(IpAddr::V6(std::net::Ipv6Addr::from(
                            address.sin6_addr.s6_addr,
                        )))
                    }
                    _ => None,
                };
                if observed == Some(wanted) {
                    found = true;
                    break;
                }
            }
        }
        current = entry.ifa_next;
    }
    // SAFETY: `addresses` came from successful getifaddrs.
    unsafe { libc::freeifaddrs(addresses) };
    Ok(found)
}

fn bind_listener(config: &Config) -> Result<TcpListener> {
    ensure!(
        interface_has_address(&config.interface, config.listen.ip())?,
        "adapter listen address is not assigned to its configured WARP interface"
    );
    let interface = CString::new(config.interface.as_str())?;
    let socket = if config.listen.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    // SAFETY: socket is live and interface includes its terminating NUL.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            interface.as_ptr().cast(),
            interface.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error()).context("bind adapter to WARP interface");
    }
    socket.bind(config.listen)?;
    socket.listen(128).context("listen for Decoy browser carriers")
}

#[derive(Debug, Serialize, Deserialize)]
struct ReadyReceipt {
    schema: String,
    pid: u32,
    start_time_ticks: u64,
    listen: String,
    decoy_peer: String,
    interface: String,
    control_socket: String,
}

struct ReadyGuard {
    path: PathBuf,
    pid: u32,
    start_time_ticks: u64,
}

impl ReadyGuard {
    fn publish(config: &Config) -> Result<Self> {
        protected_parent(&config.ready_path, "adapter readiness receipt")?;
        let pid = std::process::id();
        let start_time_ticks = process_start_time_ticks(pid)?;
        let receipt = ReadyReceipt {
            schema: "opdbus.browser-route-adapter-ready.v1".to_owned(),
            pid,
            start_time_ticks,
            listen: config.listen.to_string(),
            decoy_peer: config.decoy_peer.to_string(),
            interface: config.interface.clone(),
            control_socket: config.control_socket.display().to_string(),
        };
        let temporary = config.ready_path.with_extension(format!("tmp.{pid}"));
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let mut output = options.open(&temporary)?;
        let result = (|| -> Result<()> {
            serde_json::to_writer(&mut output, &receipt)?;
            output.write_all(b"\n")?;
            output.sync_all()?;
            fs::rename(&temporary, &config.ready_path)?;
            File::open(config.ready_path.parent().context("readiness parent missing")?)?
                .sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result?;
        Ok(Self {
            path: config.ready_path.clone(),
            pid,
            start_time_ticks,
        })
    }
}

impl Drop for ReadyGuard {
    fn drop(&mut self) {
        let ours = fs::read(&self.path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<ReadyReceipt>(&bytes).ok())
            .is_some_and(|receipt| {
                receipt.pid == self.pid && receipt.start_time_ticks == self.start_time_ticks
            });
        if ours {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn process_start_time_ticks(pid: u32) -> Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let tail = stat
        .rsplit_once(") ")
        .map(|(_, tail)| tail)
        .context("process stat has no command terminator")?;
    tail.split_whitespace()
        .nth(19)
        .context("process stat has no start time")?
        .parse::<u64>()
        .context("process start time is invalid")
}

async fn consume_replay(
    replay: Arc<Mutex<ReplayStore>>,
    frame: SignedCarrierFrame,
    now: i64,
) -> Result<SignedCarrierFrame> {
    tokio::task::spawn_blocking(move || {
        let mut store = replay
            .lock()
            .map_err(|_| anyhow!("browser route replay store lock poisoned"))?;
        store.consume(&frame, now)?;
        Ok(frame)
    })
    .await
    .context("browser route replay worker stopped")?
}

async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    trust: Arc<HashMap<String, VerifyingKey>>,
    replay: Arc<Mutex<ReplayStore>>,
    routes: Arc<RouteRegistry>,
) -> Result<()> {
    stream.set_nodelay(true)?;
    if peer.ip() != config.decoy_peer {
        reject(stream).await;
        bail!("browser carrier arrived from the wrong transport peer");
    }
    let mut wire = [0u8; FRAME_LEN];
    match tokio::time::timeout(FRAME_DEADLINE, stream.read_exact(&mut wire)).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => {
            reject(stream).await;
            return Err(error).context("read browser carrier frame");
        }
        Err(error) => {
            reject(stream).await;
            return Err(error).context("browser carrier frame timed out");
        }
    }
    let now = unix_now()?;
    let frame = match SignedCarrierFrame::decode_and_verify(&wire, &trust, now) {
        Ok(frame) => frame,
        Err(error) => {
            reject(stream).await;
            return Err(error.into());
        }
    };
    let frame = match consume_replay(replay, frame, now).await {
        Ok(frame) => frame,
        Err(error) => {
            reject(stream).await;
            return Err(error);
        }
    };
    match frame.kind {
        CarrierFrameKind::Bind => {
            let result = routes
                .bind(frame.session_id, frame.generation, frame.expires_at)
                .await;
            let response = if result.is_ok() { ACK } else { NACK };
            let _ = tokio::time::timeout(RESPONSE_DEADLINE, stream.write_all(&[response])).await;
            result
        }
        CarrierFrameKind::Revoke => {
            let result = routes
                .revoke(frame.session_id, frame.generation, frame.expires_at)
                .await;
            let response = if result.is_ok() { ACK } else { NACK };
            let _ = tokio::time::timeout(RESPONSE_DEADLINE, stream.write_all(&[response])).await;
            result
        }
        CarrierFrameKind::Open => {
            routes
                .open(
                    frame.session_id,
                    frame.generation,
                    frame.expires_at,
                    stream,
                )
                .await
        }
    }
}

async fn shutdown_signal() -> Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = terminate.recv() => {}
        result = tokio::signal::ctrl_c() => { result?; }
    }
    Ok(())
}

async fn run() -> Result<()> {
    let config = Arc::new(Config::from_env()?);
    let trust = Arc::new(load_trust_store(&config.trust_store)?);
    ensure!(!trust.is_empty(), "Decoy trust store contains no keys");
    let now = unix_now()?;
    let replay = Arc::new(Mutex::new(ReplayStore::open(&config.replay_store, now)?));
    control_socket_identity(&config.control_socket)?;
    let owner_ready_path = Path::new(CONTROL_READY_PATH);
    let owner_identity = control_owner_identity(owner_ready_path)?;
    let listener = bind_listener(&config)?;
    let routes = RouteRegistry::new(config.control_socket.clone(), replay.clone());
    let _ready = ReadyGuard::publish(&config)?;
    tracing::info!(
        listen = %config.listen,
        interface = %config.interface,
        "browser route adapter ready"
    );

    let capacity = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTION_TASKS));
    let mut tasks = JoinSet::new();
    let mut owner_liveness = tokio::time::interval(Duration::from_secs(2));
    owner_liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            result = &mut shutdown => {
                result?;
                break;
            }
            _ = owner_liveness.tick() => {
                ensure!(
                    control_socket_identity(&config.control_socket).is_ok()
                        && control_owner_identity(owner_ready_path).is_ok_and(|current| current == owner_identity),
                    "browser login owner changed or stopped"
                );
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        if replay_store_failed(&replay) {
                            return Err(error).context("durable browser route state failed");
                        }
                        tracing::warn!(%error, "browser carrier rejected");
                    }
                    Err(error) => {
                        return Err(error).context("browser carrier task panicked");
                    }
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = accepted.context("accept Decoy browser carrier")?;
                let permit = match capacity.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        reject(stream).await;
                        tracing::warn!("browser carrier capacity exhausted");
                        continue;
                    }
                };
                let config = config.clone();
                let trust = trust.clone();
                let replay = replay.clone();
                let routes = routes.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    handle_connection(
                        stream, peer, config, trust, replay, routes,
                    ).await
                });
            }
        }
    }
    routes.shutdown_all().await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    if let Err(error) = run().await {
        tracing::error!(%error, "browser route adapter stopped");
        std::process::exit(1);
    }
}
