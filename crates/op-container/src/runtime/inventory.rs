use super::files::*;
use crate::btrfs;
use anyhow::{Context, Result, ensure};
use rustix::fs::{AtFlags, unlinkat};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::MetadataExt;

const UI: &str = "usr/local/share/op-browser-ui";
const BLOBS: &str = "usr/share/op-dbus/plugin-blobs";
// Historical received trees include this member in their approved digest.
// Keep it in the hash for inspection only. Never deploy that inventory.
const RETIRED_LOOPBACK: &str = "etc/systemd/system/opdbus-lo.service";
// Runtimes received before the guest desktop agent joined the shared payload
// lack these members; newer ones must carry both, as plain 0644 files.
const DESKTOP_AGENT: &[&str] = &[
    "etc/systemd/system/desktop-agent.service",
    "usr/share/dbus-1/system.d/desktop-agent.conf",
];
// The desktop workspace session joined the payload with `desktop-agent`: its
// PAM stack entry, the session unit and its private native projection, all
// shipped together. Older received trees carry none of them, so the set is
// optional rather than all-or-none.
const DESKTOP_WORKSPACE: &[&str] = &[
    "etc/pam.d/desktop-workspace",
    "etc/systemd/system/desktop-workspace.service",
    "etc/systemd/system/native-3tchedfs.service",
];
// The pinned threetched program joined the payload when guests began running
// the release from read-only mounts; older received trees lack it.
const THREETCHED: &str = "usr/local/libexec/op-dbus/threetched/threetched";
const FILES: &[&str] = &[
    "etc/op-dbus/env/CHAT_UI_DIR",
    "etc/op-dbus/env/OP_UI_LISTEN",
    "etc/op-dbus/env/OP_UI_TLS_CERT_FILE",
    "etc/op-dbus/env/OP_UI_TLS_KEY_FILE",
    "etc/op-dbus/env/no-proxy",
    "etc/op-dbus/env/ssl-cert-file",
    "etc/profile.d/op-dbus-env.sh",
    "etc/resolv.conf",
    "etc/systemd/system/3tchedfs.service",
    "etc/systemd/system/3tchedfs.service.d/10-fuse-first.conf",
    "etc/systemd/system/threetchedfs.service",
    "etc/systemd/system/threetchedfs.service.d/10-fuse-first.conf",
    "etc/systemd/system/desktop-workspace.service",
    "etc/systemd/system/door-tls-init.service",
    "etc/systemd/system/native-3tchedfs.service",
    "etc/systemd/system/nextdns.service",
    "etc/systemd/system/op-grpc-bridge.service",
    "etc/systemd/system/op-tunnel-door.service",
    "etc/sysusers.d/opdbus.conf",
    "etc/tmpfiles.d/opdbus-runtime.conf",
    "etc/tmpfiles.d/opdbus-sockets.conf",
    "usr/bin/nextdns",
    "usr/local/bin/op-identity-accept",
    "usr/local/bin/zcall",
    "usr/local/libexec/op-dbus/bin/3tched-fs",
    "usr/local/libexec/op-dbus/bin/op-grpc-bridge",
    "usr/local/libexec/op-dbus/bin/op-tunnel-door",
    "usr/local/libexec/op-dbus/door-tls-init",
    "usr/local/libexec/op-dbus/guest-env",
    "usr/local/libexec/op-dbus/nextdns-run",
    "usr/local/libexec/op-dbus/op-guest-backend",
    "usr/local/libexec/op-dbus/tunnel-door-run",
    "usr/local/share/op-browser-ui/index.html",
    "usr/share/op-dbus/plugin-blobs/.manifest.json",
];

fn beneath(path: &str, parent: &str) -> bool {
    path.strip_prefix(parent).is_some_and(|tail| tail.starts_with('/'))
}

fn digest(mut fd: File) -> Result<[u8; 32]> {
    let mut sha = Sha256::new();
    let length = fd.metadata()?.len();
    ensure!(std::io::copy(&mut fd, &mut sha)? == length, "file size changed");
    Ok(sha.finalize().into())
}

struct Member {
    mode: u32,
    digest: Option<[u8; 32]>,
}

pub(super) struct Inventory {
    root: File,
    members: BTreeMap<String, Member>,
}

impl Inventory {
    pub(super) fn load(root: File) -> Result<Self> {
        let mut members = BTreeMap::new();
        walk(&root, "", &mut members)?;
        for path in FILES {
            let item = members.get(*path).with_context(|| format!("payload lacks {path}"))?;
            ensure!(item.digest.is_some() && (!path.starts_with("usr/")
                || beneath(path, UI) || beneath(path, BLOBS) || item.mode == 0o755),
                "invalid guest executable or member {path}");
        }
        let agent = DESKTOP_AGENT.iter().filter(|path| members.contains_key(**path)).count();
        ensure!(agent == 0 || agent == DESKTOP_AGENT.len(), "partial guest desktop agent");
        for path in DESKTOP_AGENT.iter().filter(|path| members.contains_key(**path)) {
            let item = &members[*path];
            ensure!(item.digest.is_some() && item.mode == 0o644, "invalid guest desktop agent member {path}");
        }
        let session = DESKTOP_WORKSPACE.iter().filter(|path| members.contains_key(**path)).count();
        ensure!(session == 0 || session == DESKTOP_WORKSPACE.len(), "partial guest desktop session");
        for path in DESKTOP_WORKSPACE.iter().filter(|path| members.contains_key(**path)) {
            let item = &members[*path];
            ensure!(item.digest.is_some() && item.mode == 0o644, "invalid guest desktop session member {path}");
        }
        if let Some(item) = members.get(THREETCHED) {
            ensure!(item.digest.is_some() && item.mode == 0o755, "invalid guest threetched program");
        }
        ensure!(members.keys().any(|path| beneath(path, "usr/local/share/op-browser-ui/assets"))
            && members.keys().any(|path| beneath(path, BLOBS) && path.ends_with(".blob")),
            "missing UI assets or catalog");
        Ok(Self { root, members })
    }

    // Path length, UTF-8 bytes, mode, type, SHA-256 for files. UID/GID are
    // fixed at 0:0. Independent of wall clock, inode numbers and tar versions.
    pub(super) fn sha256(&self) -> String {
        let mut sha = Sha256::new();
        sha.update(b"op-container/guest-inventory/v1\0");
        for (path, member) in &self.members {
            sha.update((path.len() as u64).to_le_bytes());
            sha.update(path.as_bytes());
            sha.update(member.mode.to_le_bytes());
            sha.update([u8::from(member.digest.is_some())]);
            if let Some(hash) = member.digest { sha.update(hash); }
        }
        hex::encode(sha.finalize())
    }

    pub(super) fn apply(&self, root: &File, upgrade: bool, control: bool, install: bool) -> Result<()> {
        ensure!(!install || !self.members.contains_key(RETIRED_LOOPBACK),
            "select a guest runtime without the retired loopback unit before installation");
        // BTreeMap visits every parent before its children. Only the two
        // release-owned trees have dynamic membership (hashed asset names).
        for (path, member) in &self.members {
            let (prefix, name) = path.rsplit_once('/').unwrap_or(("", path));
            let parent = if prefix.is_empty() { root.try_clone()? } else { dir(root, prefix)? };
            let Some(expected) = member.digest else {
                let fd = if install { ensure_dir(&parent, name, member.mode)? }
                    else { directory(&parent, name)? };
                if path == UI || path == BLOBS || beneath(path, UI) || beneath(path, BLOBS) {
                    ensure!(fd.metadata()?.mode() & 0o7777 == member.mode, "directory mode differs: {path}");
                    for raw in btrfs::list(&fd)? {
                        let child = std::str::from_utf8(&raw)?;
                        if !self.members.contains_key(&format!("{path}/{child}")) {
                            ensure!(install && upgrade, "unexpected asset in {path}");
                            remove_asset(&fd, child, 0)?;
                        }
                    }
                }
                continue;
            };
            // No instance settings, projected TLS paths or control flags come
            // from another guest. Existing settings are data, never sourced.
            let instance_setting = prefix == "etc/op-dbus/env"
                || (control && matches!(name, "op-tunnel-door.service" | "tunnel-door-run"));
            if upgrade && instance_setting && entry(&parent, name)?.is_some() {
                let preserved = file(&parent, name)?.metadata()?;
                ensure!(preserved.len() != 0 && (name != "tunnel-door-run"
                    || preserved.mode() & 0o111 != 0), "invalid instance setting: {path}");
                continue;
            }
            if install {
                reflink(&file(&self.root, path)?, &parent, name, member.mode)
                    .with_context(|| format!("installing {path}"))?;
            }
            let installed = file(&parent, name)?;
            let meta = installed.metadata()?;
            ensure!(meta.gid() == 0 && meta.mode() & 0o7777 == member.mode
                && digest(installed)? == expected, "runtime member differs: {path}");
        }
        Ok(())
    }
}

fn walk(dir: &File, prefix: &str, out: &mut BTreeMap<String, Member>) -> Result<()> {
    ensure!(prefix.len() <= 4096 && prefix.matches('/').count() <= 32, "payload nesting limit");
    for raw in btrfs::list(dir)? {
        let name = std::str::from_utf8(&raw)?;
        let path = if prefix.is_empty() { name.into() } else { format!("{prefix}/{name}") };
        let fd = entry(dir, name)?.context("payload member vanished")?;
        let meta = fd.metadata()?;
        let mode = meta.mode() & 0o7777;
        ensure!(meta.gid() == 0 && mode & 0o7000 == 0, "unsafe mode or group: {path}");
        let dynamic = beneath(&path, UI) || beneath(&path, BLOBS);
        let digest = if meta.is_dir() {
            ensure!(dynamic || FILES.iter().chain(DESKTOP_AGENT).chain(DESKTOP_WORKSPACE)
                .any(|member| beneath(member, &path)) || beneath(THREETCHED, &path),
                "unexpected payload directory {path}");
            walk(&directory(dir, name)?, &path, out)?;
            None
        } else {
            ensure!(dynamic || FILES.contains(&path.as_str()) || DESKTOP_AGENT.contains(&path.as_str())
                || DESKTOP_WORKSPACE.contains(&path.as_str()) || path == THREETCHED
                || path == RETIRED_LOOPBACK,
                "unexpected payload file {path}");
            Some(digest(regular(&fd)?)?)
        };
        out.insert(path, Member { mode, digest });
    }
    Ok(())
}

fn remove_asset(parent: &File, name: &str, depth: u8) -> Result<()> {
    ensure!(depth <= 32, "asset nesting limit");
    let old = entry(parent, name)?.context("asset vanished")?;
    if old.metadata()?.is_dir() {
        let fd = directory(parent, name)?;
        for child in btrfs::list(&fd)? {
            remove_asset(&fd, std::str::from_utf8(&child)?, depth + 1)?;
        }
        unlinkat(parent, name, AtFlags::REMOVEDIR)?;
    } else {
        regular(&old)?;
        unlinkat(parent, name, AtFlags::empty())?;
    }
    Ok(())
}
