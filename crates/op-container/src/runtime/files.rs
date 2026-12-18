//! Guest names are untrusted. Resolve one component at a time; even reading
//! a device node can have side effects, so inspect with O_PATH first.
use crate::btrfs;
use anyhow::{Context, Result, ensure};
use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, openat, readlinkat, symlinkat, unlinkat};
use std::fs::{File, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub(super) fn entry(parent: &File, name: &str) -> Result<Option<File>> {
    ensure!(!matches!(name, "" | "." | "..") && !name.contains('/'), "unsafe component");
    let fd = match openat(parent, name, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = fd.metadata()?;
    ensure!(
        meta.dev() == parent.metadata()?.dev() && btrfs::mount_id(&fd)? == btrfs::mount_id(parent)?
            && meta.uid() == 0 && (meta.is_symlink() || meta.mode() & 0o022 == 0),
        "untrusted owner, permissions, mount or nested subvolume: {name}"
    );
    Ok(Some(fd))
}

pub(super) fn regular(fd: &File) -> Result<File> {
    let meta = fd.metadata()?;
    ensure!(meta.is_file() && meta.nlink() == 1, "expected a private regular file");
    Ok(File::open(format!("/proc/self/fd/{}", fd.as_raw_fd()))?)
}

pub(super) fn directory(parent: &File, name: &str) -> Result<File> {
    let fd = btrfs::open_dir(parent, name.as_bytes())?.with_context(|| format!("missing {name}"))?;
    ensure!(fd.metadata()?.dev() == parent.metadata()?.dev()
        && btrfs::mount_id(&fd)? == btrfs::mount_id(parent)?, "nested subvolume or mount at {name}");
    Ok(fd)
}

pub(super) fn dir(root: &File, path: &str) -> Result<File> {
    let mut fd = root.try_clone()?;
    for component in path.split('/') {
        ensure!(!matches!(component, "" | "." | ".."), "unsafe directory component");
        fd = directory(&fd, component)?;
    }
    Ok(fd)
}

pub(super) fn lookup(root: &File, path: &str) -> Result<Option<File>> {
    match path.rsplit_once('/') {
        Some((prefix, name)) => entry(&dir(root, prefix)?, name),
        None => entry(root, path),
    }
}

pub(super) fn file(root: &File, path: &str) -> Result<File> {
    regular(&lookup(root, path)?.with_context(|| format!("missing {path}"))?)
        .with_context(|| format!("unsafe {path}"))
}

pub(super) fn read(root: &File, path: &str, limit: u64) -> Result<Vec<u8>> {
    let fd = file(root, path)?;
    let size = fd.metadata()?.len();
    ensure!(size <= limit, "oversized {path}");
    let mut bytes = Vec::with_capacity(size as usize);
    fd.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == size, "{path} changed while reading");
    Ok(bytes)
}

pub(super) fn text(root: &File, path: &str) -> Result<String> {
    Ok(String::from_utf8(read(root, path, 1024 * 1024)?)?)
}

pub(super) fn ensure_dir(parent: &File, name: &str, mode: u32) -> Result<File> {
    if entry(parent, name)?.is_some() {
        return directory(parent, name);
    }
    mkdirat(parent, name, Mode::from_raw_mode(mode))?;
    let fd = directory(parent, name)?;
    fd.set_permissions(Permissions::from_mode(mode))?;
    Ok(fd)
}

fn create(parent: &File, name: &str) -> Result<File> {
    if let Some(old) = entry(parent, name)? {
        regular(&old)?;
        unlinkat(parent, name, AtFlags::empty())?;
    }
    Ok(openat(parent, name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL
        | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::RUSR | Mode::WUSR)?.into())
}

pub(super) fn reflink(src: &File, parent: &File, name: &str, mode: u32) -> Result<()> {
    let dst = create(parent, name)?;
    // SAFETY: FICLONE takes a source fd (not a pointer); both files are held.
    if unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE, src.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error()).context("Btrfs FICLONE required");
    }
    dst.set_permissions(Permissions::from_mode(mode))?;
    Ok(())
}

pub(super) fn write_text(parent: &File, name: &str, value: &str) -> Result<()> {
    let mut dst = create(parent, name)?;
    dst.write_all(value.as_bytes())?;
    dst.set_permissions(Permissions::from_mode(0o644))?;
    ensure!(text(parent, name)? == value, "{name} write differed");
    Ok(())
}

pub(super) fn link(parent: &File, name: &str) -> Result<String> {
    let fd = entry(parent, name)?.with_context(|| format!("missing link {name}"))?;
    ensure!(fd.metadata()?.is_symlink(), "not a symlink: {name}");
    Ok(readlinkat(&fd, "", Vec::new())?.into_string()?)
}

pub(super) fn wire(parent: &File, name: &str, target: &str, install: bool) -> Result<()> {
    if entry(parent, name)?.is_some() {
        let old = link(parent, name)?;
        if old == target || (old == format!("../{name}") && target == format!("/etc/systemd/system/{name}")) {
            return Ok(());
        }
        ensure!(install && target == "/dev/null", "conflicting unit link {name}");
        unlinkat(parent, name, AtFlags::empty())?;
    }
    ensure!(install, "missing unit link {name}");
    symlinkat(target, parent, name)?;
    ensure!(link(parent, name)? == target, "unit link differs: {name}");
    Ok(())
}
