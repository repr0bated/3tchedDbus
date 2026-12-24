//! Decoy transport credential binding. This is not a second identity registry:
//! it maps the kernel-proven derived login peer to the canonical WG root before
//! the existing issuer does any minting. The host's principal/sled/grant
//! checks remain the authority. Never store personal information here.
use anyhow::{Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::IpAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub const STORE_ENV: &str = "OP_PRIVATE_REGISTRATION_STORE";
const MAX_BINDING: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerState {
    Pending,
    Active,
    Suspended,
    Unpaid,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginPeerBinding {
    pub root_public: String,
    pub login_public: String,
    pub generation: u64,
    pub revision: u64,
    pub address: Option<IpAddr>,
    pub expires_at: Option<i64>,
    pub state: PeerState,
}

fn canonical_key(key: &str) -> Result<[u8; 32]> {
    ensure!(key.len() == 44, "invalid WireGuard public key");
    let raw: [u8; 32] = STANDARD.decode(key).map_err(|_| anyhow!("invalid WireGuard public key"))?
        .try_into().map_err(|_| anyhow!("invalid WireGuard public key"))?;
    ensure!(STANDARD.encode(raw) == key, "noncanonical WireGuard public key");
    Ok(raw)
}

fn root_dir(store: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(store)?;
    ensure!(meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o077 == 0,
        "private registration store is not root-private");
    Ok(store.join("login-peers"))
}

fn peer_dir(store: &Path, create: bool) -> Result<PathBuf> {
    let dir = root_dir(store)?;
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => File::open(store)?.sync_all()?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
    }
    let meta = fs::symlink_metadata(&dir)?;
    ensure!(meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o077 == 0,
        "login-peer binding directory is not root-private");
    Ok(dir)
}

fn key_path(dir: &Path, login: &str) -> Result<PathBuf> {
    Ok(dir.join(format!("{}.json", hex::encode(Sha256::digest(canonical_key(login)?)))))
}

impl LoginPeerBinding {
    fn validate(&self) -> Result<()> {
        canonical_key(&self.root_public)?;
        canonical_key(&self.login_public)?;
        ensure!(self.root_public != self.login_public && self.revision != 0, "invalid login-peer binding");
        if self.state == PeerState::Active {
            ensure!(self.address.is_some(), "active peer requires an exact address");
        }
        Ok(())
    }

    /// Reserve before installing the derived login peer into WireGuard, so
    /// pending peers cannot fall through to the legacy internal peer path.
    pub fn reserve(store: &Path, root_public: String, login_public: String, generation: u64, revision: u64) -> Result<Self> {
        let record = Self { root_public, login_public, generation, revision, address: None, expires_at: None, state: PeerState::Pending };
        record.validate()?;
        let dir = peer_dir(store, true)?;
        let path = key_path(&dir, &record.login_public)?;
        write_new(&path, &record)?;
        File::open(&dir)?.sync_all()?;
        Ok(record)
    }

    pub fn read(store: &Path, login: &str) -> Result<Option<Self>> {
        canonical_key(login)?;
        let dir = peer_dir(store, false)?;
        let path = key_path(&dir, login)?;
        let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let meta = file.metadata()?;
        ensure!(meta.is_file() && meta.uid() == 0 && meta.mode() & 0o077 == 0 && meta.nlink() == 1 && meta.len() <= MAX_BINDING,
            "invalid login-peer binding file");
        let mut bytes = Vec::new();
        file.take(MAX_BINDING + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= MAX_BINDING, "oversized login-peer binding");
        let record: Self = serde_json::from_slice(&bytes)?;
        record.validate()?;
        ensure!(record.login_public == login, "login-peer binding mismatch");
        Ok(Some(record))
    }

    /// Only the authorized Decoy owner may activate/restrict a peer, after
    /// the existing kernel owner and principal registry commit. CAS under a
    /// local lock prevents concurrent overwrites. Persist tombstones.
    pub fn transition(
        &self, store: &Path, next_state: PeerState, address: Option<IpAddr>, expires_at: Option<i64>,
    ) -> Result<Self> {
        ensure!(unsafe { libc::geteuid() } == 0, "login-peer mutation requires the Decoy issuer");
        let directory = peer_dir(store, false)?;
        let lock = OpenOptions::new().read(true).write(true).create(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(directory.join(".owner.lock"))?;
        let meta = lock.metadata()?;
        ensure!(meta.is_file() && meta.uid() == 0 && meta.mode() & 0o077 == 0 && meta.nlink() == 1,
            "unsafe login-peer lock");
        use std::os::fd::AsRawFd;
        ensure!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == 0, "login-peer lock unavailable");
        let current = Self::read(store, &self.login_public)?.ok_or_else(|| anyhow!("missing login-peer binding"))?;
        ensure!(&current == self && self.state != PeerState::Revoked, "stale or revoked login-peer binding");
        let updated = Self {
            root_public: self.root_public.clone(),
            login_public: self.login_public.clone(),
            generation: self.generation,
            revision: self.revision.checked_add(1).ok_or_else(|| anyhow!("binding revision exhausted"))?,
            address, expires_at, state: next_state,
        };
        updated.validate()?;
        let target = key_path(&directory, &self.login_public)?;
        let tmp = directory.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
        write_new(&tmp, &updated)?;
        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        File::open(&directory)?.sync_all()?;
        Ok(updated)
    }

    pub fn permits(&self, ip: IpAddr, now: i64) -> bool {
        self.state == PeerState::Active && self.address == Some(ip)
            && self.expires_at.is_none_or(|expiry| now < expiry)
    }
}

fn write_new(path: &Path, record: &LoginPeerBinding) -> Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    f.write_all(&serde_json::to_vec(record)?)?;
    f.sync_all()?;
    Ok(())
}

/// Call only after kernel-authenticated exact-host peer lookup. No caller
/// headers, DNS names or IP alone establish identity. Existing internal
/// peers keep their historical identity when there is no managed binding.
/// The downstream authoritative human registry must still admit the result.
pub fn resolve_kernel_peer(login: &str, ip: IpAddr, now: i64) -> Result<String> {
    canonical_key(login)?;
    let Some(store) = std::env::var_os(STORE_ENV) else { return Ok(login.to_owned()); };
    resolve_at(Path::new(&store), login, ip, now)
}

pub fn resolve_at(store: &Path, login: &str, ip: IpAddr, now: i64) -> Result<String> {
    match LoginPeerBinding::read(store, login)? {
        Some(binding) => {
            ensure!(binding.permits(ip, now), "managed login peer is not currently authorized");
            Ok(binding.root_public)
        }
        None => Ok(login.to_owned()),
    }
}
