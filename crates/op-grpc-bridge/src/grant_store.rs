//! Shared publication boundary for the materializer and admitted grant changes.
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use anyhow::{Context, Result, ensure};

pub(crate) const DEFAULT_SOURCE: &str = "/etc/opdbus/capability-grants.json";
pub(crate) const DEFAULT_TARGET: &str = "/dev/shm/opdbus/capability-grants.json";
pub(crate) const DEFAULT_READY: &str = "/run/opdbus/runit-ready/opdbus-grants";
pub(crate) const INVALID_DOCUMENT: &[u8] = b"{}\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconcileState {
    Fresh,
    Materialized,
}

pub(crate) fn validate_document(bytes: &[u8]) -> Result<()> {
    crate::grant_document::validate_grant_document(bytes)
        .map_err(|error| anyhow::anyhow!(error))
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("create projection directory {}", parent.display()))?;

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("projection path has no UTF-8 file name")?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = parent.join(format!(".{file_name}.{}.{nonce}.tmp", std::process::id()));

    let write_result = (|| -> Result<()> {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temporary)
            .with_context(|| format!("create temporary projection {}", temporary.display()))?;
        output
            .write_all(bytes)
            .with_context(|| format!("write temporary projection {}", temporary.display()))?;
        output
            .sync_all()
            .with_context(|| format!("sync temporary projection {}", temporary.display()))?;
        fs::rename(&temporary, path).with_context(|| {
            format!(
                "atomically replace {} with {}",
                path.display(),
                temporary.display()
            )
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .with_context(|| format!("set permissions on {}", path.display()))?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .with_context(|| format!("sync projection directory {}", parent.display()))?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

fn remove_ready(ready: &Path) {
    match fs::remove_file(ready) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => eprintln!("grants materializer: remove {}: {error}", ready.display()),
    }
}

fn mark_ready(ready: &Path) -> Result<()> {
    atomic_write(ready, b"ready\n", 0o644)
}

pub(crate) fn read_valid_source(source: &Path) -> Result<Vec<u8>> {
    let bytes = fs::read(source)
        .with_context(|| format!("durable grant source unreadable: {}", source.display()))?;
    validate_document(&bytes)?;
    Ok(bytes)
}

// Lock the directory rather than the file replaced by atomic rename.
pub(crate) fn lock_source(source: &Path) -> Result<File> {
    let parent = source.parent().context("missing grants directory")?;
    let directory = File::open(if parent.as_os_str().is_empty() { Path::new(".") } else { parent })?;
    directory.lock()?;
    Ok(directory)
}

pub(crate) fn reconcile(source: &Path, target: &Path, ready: &Path) -> Result<ReconcileState> {
    let _lock = lock_source(source).inspect_err(|_| remove_ready(ready))?;
    publish(source, target, ready)
}

fn publish(source: &Path, target: &Path, ready: &Path) -> Result<ReconcileState> {
    let source_bytes = match read_valid_source(source) {
        Ok(bytes) => bytes,
        Err(error) => {
            remove_ready(ready);
            if fs::read(target).ok().as_deref() != Some(INVALID_DOCUMENT) {
                atomic_write(target, INVALID_DOCUMENT, 0o600)
                    .context("publish fail-closed empty grant projection")?;
            }
            return Err(error);
        }
    };

    let target_fresh = fs::read(target)
        .map(|bytes| bytes == source_bytes)
        .unwrap_or(false);
    let target_mode = fs::metadata(target)
        .map(|metadata| metadata.permissions().mode() & 0o777)
        .ok();
    let state = if target_fresh && target_mode == Some(0o600) {
        ReconcileState::Fresh
    } else {
        // Readers pair readiness with the bytes they read. Withdraw it before
        // the projection changes, so a failed publication leaves no ready
        // generation behind and the previous bytes authorize nothing.
        remove_ready(ready);
        atomic_write(target, &source_bytes, 0o600)?;
        ReconcileState::Materialized
    };
    mark_ready(ready)?;
    Ok(state)
}

pub(crate) fn replace_locked(source: &Path, target: &Path, ready: &Path, expected: &[u8; 32], bytes: &[u8]) -> Result<()> {
    validate_document(bytes)?;
    ensure!(bytes.len() <= 8 * 1024 * 1024, "grant projection too large");
    ensure!(blake3::hash(&read_valid_source(source)?).as_bytes() == expected, "durable grants changed");
    fs::remove_file(ready).context("withdraw grant readiness before replacement")?;
    atomic_write(source, bytes, 0o600)?;
    publish(source, target, ready)?;
    ensure!(fs::read(target)? == bytes, "grant projection changed during publication");
    Ok(())
}
