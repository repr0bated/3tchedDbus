//! The connector's deny-only revocation record (design §8). It counts
//! disable events, never enables: it is not a copy of grants, consent, app
//! state or credentials, and nothing in it can restore access. The
//! connector is its only writer.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

/// The connector's service-owned `0700` state directory.
pub const DIRECTORY: &str = "/var/lib/op-desktop-connector";
const RECORD: &str = "revocation.json";
const TEMPORARY: &str = ".revocation.json.new";
const MAX_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    binding_id: String,
    binding_revision: u64,
    local_floor: u64,
    remote_floor: u64,
    pending_ack: bool,
}

/// The record for the connector's current binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    directory: PathBuf,
    binding_id: String,
    binding_revision: u64,
    /// Disable events this connector recorded.
    pub local_floor: u64,
    /// Disable events the bridge recorded, as last learned from it.
    pub remote_floor: u64,
    /// The bridge has not yet acknowledged this exact local floor.
    pub pending_ack: bool,
    /// False after missing, corrupt, mismatched or unwritten state, until a
    /// reconciliation with the bridge has been persisted.
    pub trusted: bool,
}

impl Revocation {
    /// The record for this binding. A missing, corrupt or mismatched file
    /// reads as off with reconciliation required; an unusable directory is
    /// an error, so the connector never starts on it.
    pub fn load(directory: &Path, binding_id: &str, binding_revision: u64) -> Result<Self> {
        let metadata = std::fs::symlink_metadata(directory)
            .with_context(|| format!("{} is missing", directory.display()))?;
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        ensure!(metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
            "{} must be the connector's private state directory", directory.display());
        let fresh = Self {
            directory: directory.to_owned(),
            binding_id: binding_id.to_owned(),
            binding_revision,
            local_floor: 0,
            remote_floor: 0,
            pending_ack: true,
            trusted: false,
        };
        let Some(record) = read(&directory.join(RECORD), uid) else { return Ok(fresh) };
        if record.version != 1 || record.binding_id != binding_id || record.binding_revision != binding_revision {
            return Ok(fresh);
        }
        Ok(Self {
            local_floor: record.local_floor,
            remote_floor: record.remote_floor,
            pending_ack: record.pending_ack,
            trusted: true,
            ..fresh
        })
    }

    /// The pair a proof states.
    pub fn pair(&self) -> (u64, u64) {
        (self.local_floor, self.remote_floor)
    }

    /// Same-directory exclusive temporary write, file sync, atomic rename
    /// and directory sync.
    fn persist(&self) -> Result<()> {
        let bytes = serde_json::to_vec(&Record {
            version: 1,
            binding_id: self.binding_id.clone(),
            binding_revision: self.binding_revision,
            local_floor: self.local_floor,
            remote_floor: self.remote_floor,
            pending_ack: self.pending_ack,
        })?;
        let temporary = self.directory.join(TEMPORARY);
        match std::fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, self.directory.join(RECORD))?;
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }

    /// Commit `next`, or fence: an unwritten change leaves nothing trusted.
    fn commit(&mut self, next: Self) -> Result<()> {
        if let Err(error) = next.persist() {
            self.trusted = false;
            self.pending_ack = true;
            return Err(error);
        }
        *self = next;
        Ok(())
    }

    /// One local disable event, durable before anything acknowledges it.
    pub fn disable(&mut self) -> Result<()> {
        let mut next = self.clone();
        next.local_floor = self.local_floor.checked_add(1).context("the local revocation floor is exhausted")?;
        next.pending_ack = true;
        self.commit(next)
    }

    /// The bridge's durably merged pair, merged here by componentwise
    /// maximum and persisted before it is acknowledged.
    pub fn adopt(&mut self, local_floor: u64, remote_floor: u64) -> Result<()> {
        let mut next = self.clone();
        next.local_floor = self.local_floor.max(local_floor);
        next.remote_floor = self.remote_floor.max(remote_floor);
        // Pending clears only once the bridge holds this exact pair.
        next.pending_ack = (local_floor, remote_floor) != next.pair();
        next.trusted = true;
        self.commit(next)
    }
}

fn read(path: &Path, uid: u32) -> Option<Record> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 || metadata.len() > MAX_BYTES {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_BYTES).read_to_string(&mut text).ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const BINDING: &str = "6f1c2c8e-6b1d-4c35-9a4e-0d6b6b2a9f10";

    fn directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("ldi-revocation-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn missing_or_corrupt_state_is_off_until_reconciled() {
        let dir = directory("missing");
        let fresh = Revocation::load(&dir, BINDING, 4).unwrap();
        assert!(!fresh.trusted && fresh.pending_ack && fresh.pair() == (0, 0));
        std::fs::write(dir.join(RECORD), b"{\"version\":1").unwrap();
        std::fs::set_permissions(dir.join(RECORD), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!Revocation::load(&dir, BINDING, 4).unwrap().trusted);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn disables_persist_and_merge_by_maximum_but_never_cross_a_binding() {
        let dir = directory("merge");
        let mut record = Revocation::load(&dir, BINDING, 4).unwrap();
        record.disable().unwrap();
        record.disable().unwrap();
        let reloaded = Revocation::load(&dir, BINDING, 4).unwrap();
        assert_eq!((reloaded.pair(), reloaded.pending_ack, reloaded.trusted), ((2, 0), true, true));
        // The bridge recorded one disable of its own and only our first.
        record.adopt(1, 1).unwrap();
        assert_eq!((record.pair(), record.pending_ack), ((2, 1), true));
        record.adopt(2, 1).unwrap();
        assert!(!record.pending_ack);
        assert_eq!(Revocation::load(&dir, BINDING, 4).unwrap(), record);
        let replaced = Revocation::load(&dir, BINDING, 5).unwrap();
        assert!(!replaced.trusted && replaced.pair() == (0, 0));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exhaustion_and_failed_writes_fence() {
        let dir = directory("fence");
        let mut record = Revocation::load(&dir, BINDING, 4).unwrap();
        record.adopt(u64::MAX, 0).unwrap();
        assert!(record.disable().is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let mut unwritable = Revocation::load(&dir, BINDING, 4).unwrap();
        unwritable.adopt(0, 0).ok();
        if unwritable.disable().is_err() {
            assert!(!unwritable.trusted && unwritable.pending_ack);
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let open = directory("open");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Revocation::load(&open, BINDING, 4).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&open).unwrap();
    }
}
