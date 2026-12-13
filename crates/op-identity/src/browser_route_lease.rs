//! Root-owned, bounded browser-route leases shared by the Decoy login issuer
//! and the separate browser carrier process.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use base64::Engine;
use uuid::Uuid;

const MAGIC: &[u8; 4] = b"BRL2";
const RESERVED_LEN: usize = 3;
const DIGEST_LEN: usize = 32;
const LEASE_LEN: usize = 4 + 1 + RESERVED_LEN + 16 + 16 + 8 + DIGEST_LEN + DIGEST_LEN;
const LOCK_NAME: &str = ".writer.lock";
const PUBKEY_DIGEST_CONTEXT: &str = "op-identity browser-route-pubkey v1";
const ROUTE_DIGEST_CONTEXT: &str = "op-identity browser-route-binding v1";

pub const DEFAULT_LEASE_DIR: &str = "/run/opdbus/browser-route-leases";
pub const DEFAULT_MAX_ACTIVE_LEASES: usize = 128;
/// Login-route lifetime written by the issuer. The route lease is independent
/// of the short OIA1 assertion TTL: it ends on logout (Revoking + delete), a
/// changed WireGuard key/route binding (tunnel loss), host revocation or the
/// identity's own expiry enforced by the bridge. Signed frames still carry a
/// rolling expiry of at most `MAX_FRAME_LIFETIME_SECS`.
pub const LOGIN_ROUTE_UNTIL_REVOKED: i64 = i64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BrowserRouteLeaseState {
    Active = 1,
    Revoking = 2,
}

impl TryFrom<u8> for BrowserRouteLeaseState {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Active),
            2 => Ok(Self::Revoking),
            _ => Err(anyhow!("unknown browser route lease state")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserRouteLease {
    pub session_id: Uuid,
    pub generation: Uuid,
    pub expires_at: i64,
    pub state: BrowserRouteLeaseState,
    pubkey_digest: [u8; DIGEST_LEN],
    route_digest: [u8; DIGEST_LEN],
}

/// A writer holds the process lock for its lifetime. Readers never mutate the
/// lease directory and always open the atomically replaced file afresh.
pub struct BrowserRouteLeaseStore {
    root: PathBuf,
    max_active: usize,
    _writer_lock: Option<File>,
}

impl BrowserRouteLeaseStore {
    pub fn open_writer(root: impl AsRef<Path>, max_active: usize) -> Result<Self> {
        ensure!(max_active > 0, "browser route lease capacity must be positive");
        let root = prepare_root(root.as_ref())?;
        let lock_path = root.join(LOCK_NAME);
        let lock = open_protected_file(&lock_path, true)?;
        let result = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("another browser route lease writer is active");
        }
        let store = Self {
            root,
            max_active,
            _writer_lock: Some(lock),
        };
        store.prune_and_count(chrono::Utc::now().timestamp())?;
        Ok(store)
    }

    pub fn open_reader(root: impl AsRef<Path>, max_active: usize) -> Result<Self> {
        ensure!(max_active > 0, "browser route lease capacity must be positive");
        ensure!(
            root.as_ref().exists(),
            "browser route lease directory is not initialized"
        );
        Ok(Self {
            root: prepare_root(root.as_ref())?,
            max_active,
            _writer_lock: None,
        })
    }

    /// Prepare a login lease without publishing it. A live lease for the same
    /// session retains its generation across assertion refreshes.
    pub fn prepare_login(
        &self,
        wireguard_pubkey: &str,
        peer_ip: IpAddr,
        expires_at: i64,
        now: i64,
    ) -> Result<BrowserRouteLease> {
        self.require_writer()?;
        validate_pubkey(wireguard_pubkey)?;
        validate_expiry(now, expires_at)?;
        let session_id = derived_session_uuid(wireguard_pubkey)?;
        let pubkey_digest = digest_pubkey(wireguard_pubkey);
        let route_digest = digest_route(wireguard_pubkey, peer_ip);
        let active = self.prune_and_count(now)?;
        let existing = self.read_session_optional(session_id)?;
        let generation = match existing {
            Some(lease) => {
                ensure!(lease.expires_at > now, "expired lease survived pruning");
                ensure!(
                    lease.pubkey_digest == pubkey_digest,
                    "session id collision across WireGuard keys"
                );
                ensure!(
                    lease.state == BrowserRouteLeaseState::Active,
                    "browser route lease is being revoked"
                );
                lease.generation
            }
            None => {
                ensure!(
                    active < self.max_active,
                    "browser route lease capacity exhausted"
                );
                Uuid::new_v4()
            }
        };
        Ok(BrowserRouteLease {
            session_id,
            generation,
            expires_at,
            state: BrowserRouteLeaseState::Active,
            pubkey_digest,
            route_digest,
        })
    }

    /// Publish a prepared lease with write+fsync+rename+directory-fsync.
    pub fn commit(&self, lease: &BrowserRouteLease) -> Result<()> {
        self.require_writer()?;
        ensure!(
            lease.state == BrowserRouteLeaseState::Active,
            "only an active login lease can be committed"
        );
        self.replace_lease(lease)
    }

    fn replace_lease(&self, lease: &BrowserRouteLease) -> Result<()> {
        validate_lease(lease)?;
        ensure!(
            lease.expires_at > chrono::Utc::now().timestamp(),
            "refusing to publish an expired browser route lease"
        );
        let final_path = self.lease_path(lease.session_id);
        let temp_path = self
            .root
            .join(format!(".tmp-{}-{}", std::process::id(), Uuid::new_v4()));
        let result = (|| -> Result<()> {
            let mut temp = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temp_path)
                .with_context(|| format!("creating {}", temp_path.display()))?;
            temp.write_all(&encode_lease(lease))?;
            temp.sync_all()?;
            std::fs::rename(&temp_path, &final_path).with_context(|| {
                format!(
                    "atomically replacing browser lease {}",
                    final_path.display()
                )
            })?;
            sync_directory(&self.root)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        result
    }

    /// Resolve a later browser connection solely from the exact WireGuard
    /// host-route key supplied by the caller. No request bytes are inspected.
    pub fn lookup_active_route(
        &self,
        wireguard_pubkey: &str,
        peer_ip: IpAddr,
        now: i64,
    ) -> Result<BrowserRouteLease> {
        validate_pubkey(wireguard_pubkey)?;
        let session_id = derived_session_uuid(wireguard_pubkey)?;
        let lease = self
            .read_session_optional(session_id)?
            .ok_or_else(|| anyhow!("no admitted browser route for session"))?;
        ensure!(lease.expires_at > now, "browser route lease expired");
        ensure!(
            lease.pubkey_digest == digest_pubkey(wireguard_pubkey)
                && lease.route_digest == digest_route(wireguard_pubkey, peer_ip),
            "WireGuard route no longer matches browser route lease"
        );
        ensure!(
            lease.state == BrowserRouteLeaseState::Active,
            "browser route lease is being revoked"
        );
        Ok(lease)
    }

    /// Atomically move the exact route's current generation to `Revoking`
    /// before contacting the host. Repeated logout requests return the same
    /// tombstone so each attempt can send a newly signed REVOKE nonce.
    pub fn mark_route_revoking(
        &self,
        wireguard_pubkey: &str,
        peer_ip: IpAddr,
        now: i64,
    ) -> Result<BrowserRouteLease> {
        self.require_writer()?;
        validate_pubkey(wireguard_pubkey)?;
        let session_id = derived_session_uuid(wireguard_pubkey)?;
        let current = self
            .read_session_optional(session_id)?
            .ok_or_else(|| anyhow!("no admitted browser route for session"))?;
        ensure!(current.expires_at > now, "browser route lease expired");
        ensure!(
            current.pubkey_digest == digest_pubkey(wireguard_pubkey)
                && current.route_digest == digest_route(wireguard_pubkey, peer_ip),
            "WireGuard route no longer matches browser route lease"
        );
        match current.state {
            BrowserRouteLeaseState::Active => {
                let revoking = BrowserRouteLease {
                    state: BrowserRouteLeaseState::Revoking,
                    ..current
                };
                self.replace_lease(&revoking)?;
                Ok(revoking)
            }
            BrowserRouteLeaseState::Revoking => Ok(current),
        }
    }

    /// Delete only the exact revoking generation acknowledged by the host. A
    /// stale logout can never remove an active or subsequently replaced lease.
    pub fn delete_revoking_if_generation(
        &self,
        session_id: Uuid,
        generation: Uuid,
    ) -> Result<bool> {
        self.require_writer()?;
        let Some(current) = self.read_session_optional(session_id)? else {
            return Ok(false);
        };
        if current.generation != generation
            || current.state != BrowserRouteLeaseState::Revoking
        {
            return Ok(false);
        }
        std::fs::remove_file(self.lease_path(session_id))?;
        sync_directory(&self.root)?;
        Ok(true)
    }

    fn require_writer(&self) -> Result<()> {
        ensure!(
            self._writer_lock.is_some(),
            "browser route lease store is read-only"
        );
        Ok(())
    }

    fn lease_path(&self, session_id: Uuid) -> PathBuf {
        self.root.join(format!("{session_id}.lease"))
    }

    fn read_session_optional(&self, session_id: Uuid) -> Result<Option<BrowserRouteLease>> {
        let path = self.lease_path(session_id);
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("opening {}", path.display()));
            }
        };
        validate_file_metadata(&file.metadata()?)?;
        let mut bytes = Vec::with_capacity(LEASE_LEN + 1);
        Read::by_ref(&mut file)
            .take((LEASE_LEN + 1) as u64)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() == LEASE_LEN, "malformed browser route lease");
        let lease = decode_lease(&bytes)?;
        ensure!(
            lease.session_id == session_id,
            "browser route lease filename/session mismatch"
        );
        Ok(Some(lease))
    }

    fn prune_and_count(&self, now: i64) -> Result<usize> {
        self.require_writer()?;
        let mut active = 0usize;
        let mut removed = false;
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| anyhow!("non-UTF-8 browser lease filename"))?;
            if name == LOCK_NAME {
                validate_file_metadata(&std::fs::symlink_metadata(entry.path())?)?;
                continue;
            }
            if name.starts_with(".tmp-") {
                validate_file_metadata(&std::fs::symlink_metadata(entry.path())?)?;
                std::fs::remove_file(entry.path())?;
                removed = true;
                continue;
            }
            let session = name
                .strip_suffix(".lease")
                .ok_or_else(|| anyhow!("unexpected file in browser lease directory"))?
                .parse::<Uuid>()
                .context("invalid browser lease filename")?;
            let lease = self
                .read_session_optional(session)?
                .ok_or_else(|| anyhow!("browser lease disappeared during scan"))?;
            if lease.expires_at <= now {
                std::fs::remove_file(entry.path())?;
                removed = true;
            } else {
                active = active
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("browser lease count overflow"))?;
                ensure!(
                    active <= self.max_active,
                    "browser route lease directory exceeds configured capacity"
                );
            }
        }
        if removed {
            sync_directory(&self.root)?;
        }
        Ok(active)
    }
}

fn prepare_root(path: &Path) -> Result<PathBuf> {
    ensure!(unsafe { libc::geteuid() } == 0, "browser route leases require root");
    ensure!(
        path.is_absolute() && path.starts_with("/run/") && path != Path::new("/run"),
        "browser route leases must live below /run"
    );
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating lease parent {}", parent.display()))?;
    }
    if !path.exists() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .with_context(|| format!("creating browser lease directory {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    let metadata = std::fs::symlink_metadata(path)?;
    ensure!(metadata.is_dir(), "browser lease path is not a directory");
    ensure!(metadata.uid() == 0, "browser lease directory is not root-owned");
    ensure!(
        metadata.mode() & 0o7777 == 0o700,
        "browser lease directory mode must be 0700"
    );
    let canonical = std::fs::canonicalize(path)?;
    ensure!(
        canonical.starts_with("/run/") && canonical != Path::new("/run"),
        "browser lease directory resolves outside /run"
    );
    Ok(canonical)
}

fn open_protected_file(path: &Path, create: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(create)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options
        .open(path)
        .with_context(|| format!("opening protected file {}", path.display()))?;
    validate_file_metadata(&file.metadata()?)?;
    Ok(file)
}

fn validate_file_metadata(metadata: &std::fs::Metadata) -> Result<()> {
    ensure!(metadata.is_file(), "browser lease entry is not a regular file");
    ensure!(metadata.uid() == 0, "browser lease file is not root-owned");
    ensure!(
        metadata.mode() & 0o7777 == 0o600,
        "browser lease file mode must be 0600"
    );
    ensure!(metadata.nlink() == 1, "browser lease file has multiple hard links");
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)?.sync_all().context("syncing browser lease directory")
}

fn derived_session_uuid(wireguard_pubkey: &str) -> Result<Uuid> {
    crate::session::derive_session_id(wireguard_pubkey)
        .parse()
        .context("derived session id is not a UUID")
}

fn validate_pubkey(pubkey: &str) -> Result<()> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(pubkey)
        .context("WireGuard public key is not canonical base64")?;
    ensure!(decoded.len() == 32, "WireGuard public key is not 32 bytes");
    ensure!(
        base64::engine::general_purpose::STANDARD.encode(decoded) == pubkey,
        "WireGuard public key is not canonical base64"
    );
    Ok(())
}

fn validate_expiry(now: i64, expires_at: i64) -> Result<()> {
    ensure!(expires_at > now, "browser lease expiry is not in the future");
    Ok(())
}

fn validate_lease(lease: &BrowserRouteLease) -> Result<()> {
    ensure!(!lease.session_id.is_nil(), "browser lease session UUID is nil");
    ensure!(!lease.generation.is_nil(), "browser lease generation UUID is nil");
    ensure!(
        lease.pubkey_digest != [0; DIGEST_LEN] && lease.route_digest != [0; DIGEST_LEN],
        "browser lease contains an empty route digest"
    );
    Ok(())
}

fn digest_pubkey(pubkey: &str) -> [u8; DIGEST_LEN] {
    blake3::derive_key(PUBKEY_DIGEST_CONTEXT, pubkey.as_bytes())
}

fn digest_route(pubkey: &str, peer_ip: IpAddr) -> [u8; DIGEST_LEN] {
    let mut material = Vec::with_capacity(pubkey.len() + 17);
    material.extend_from_slice(pubkey.as_bytes());
    match peer_ip {
        IpAddr::V4(ip) => {
            material.push(4);
            material.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            material.push(6);
            material.extend_from_slice(&ip.octets());
        }
    }
    blake3::derive_key(ROUTE_DIGEST_CONTEXT, &material)
}

fn encode_lease(lease: &BrowserRouteLease) -> [u8; LEASE_LEN] {
    let mut out = [0u8; LEASE_LEN];
    let mut offset = 0;
    out[offset..offset + MAGIC.len()].copy_from_slice(MAGIC);
    offset += MAGIC.len();
    out[offset] = lease.state as u8;
    offset += 1 + RESERVED_LEN;
    out[offset..offset + 16].copy_from_slice(lease.session_id.as_bytes());
    offset += 16;
    out[offset..offset + 16].copy_from_slice(lease.generation.as_bytes());
    offset += 16;
    out[offset..offset + 8].copy_from_slice(&lease.expires_at.to_le_bytes());
    offset += 8;
    out[offset..offset + DIGEST_LEN].copy_from_slice(&lease.pubkey_digest);
    offset += DIGEST_LEN;
    out[offset..offset + DIGEST_LEN].copy_from_slice(&lease.route_digest);
    out
}

fn decode_lease(bytes: &[u8]) -> Result<BrowserRouteLease> {
    ensure!(bytes.len() == LEASE_LEN, "malformed browser route lease");
    ensure!(&bytes[..MAGIC.len()] == MAGIC, "unknown browser route lease version");
    let mut offset = MAGIC.len();
    let state = BrowserRouteLeaseState::try_from(bytes[offset])?;
    offset += 1;
    ensure!(
        bytes[offset..offset + RESERVED_LEN] == [0; RESERVED_LEN],
        "browser route lease reserved bytes are nonzero"
    );
    offset += RESERVED_LEN;
    let session_id = Uuid::from_bytes(read_array::<16>(bytes, &mut offset)?);
    let generation = Uuid::from_bytes(read_array::<16>(bytes, &mut offset)?);
    let expires_at = i64::from_le_bytes(read_array::<8>(bytes, &mut offset)?);
    let pubkey_digest = read_array::<DIGEST_LEN>(bytes, &mut offset)?;
    let route_digest = read_array::<DIGEST_LEN>(bytes, &mut offset)?;
    ensure!(offset == LEASE_LEN, "trailing browser lease bytes");
    let lease = BrowserRouteLease {
        session_id,
        generation,
        expires_at,
        state,
        pubkey_digest,
        route_digest,
    };
    validate_lease(&lease)?;
    Ok(lease)
}

fn read_array<const N: usize>(bytes: &[u8], offset: &mut usize) -> Result<[u8; N]> {
    let end = offset
        .checked_add(N)
        .ok_or_else(|| anyhow!("browser lease offset overflow"))?;
    let value = bytes
        .get(*offset..end)
        .ok_or_else(|| anyhow!("truncated browser route lease"))?
        .try_into()
        .map_err(|_| anyhow!("malformed browser route lease"))?;
    *offset = end;
    Ok(value)
}
