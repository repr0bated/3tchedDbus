use super::files::*;
use super::{Approval, Inventory, Release};
use crate::btrfs;
use anyhow::{Context, Result, ensure};
use rustix::fs::{AtFlags, Mode, OFlags, ResolveFlags, openat2, unlinkat};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;

const MASKS: &[&str] = &[
    "NetworkManager.service", "NetworkManager-wait-online.service", "networking.service",
    "systemd-networkd.service", "systemd-networkd.socket", "networkd-dispatcher.service",
    "systemd-resolved.service", "systemd-resolved-monitor.socket", "systemd-resolved-varlink.socket",
    "connman.service", "dnscrypt-proxy.service", "dnscrypt-proxy.socket",
    "dnscrypt-proxy-resolvconf.service", "avahi-daemon.service", "avahi-daemon.socket",
];
const SERVICES: &[&str] = &[
    "3tchedfs.service", "threetchedfs.service", "opdbus-lo.service", "door-tls-init.service",
    "op-grpc-bridge.service", "nextdns.service",
];

// Only for read-only OS prerequisites: kernel resolves /lib, /sbin and
// absolute distribution links inside the held guest root, never on the host.
fn prerequisite(root: &File, path: &str) -> Result<File> {
    let fd = File::from(openat2(root, path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV)
        .with_context(|| format!("missing guest prerequisite {path}"))?);
    let meta = fd.metadata()?;
    ensure!(meta.dev() == root.metadata()?.dev() && meta.uid() == 0 && meta.mode() & 0o022 == 0
        && meta.is_file() && meta.len() != 0, "unsafe OS prerequisite {path}");
    Ok(fd)
}

fn systemd(root: &File) -> Result<()> {
    let init = prerequisite(root, "sbin/init")?.metadata()?;
    ensure!(init.mode() & 0o111 != 0
        && init.ino() == prerequisite(root, "lib/systemd/systemd")?.metadata()?.ino(),
        "only systemd guest roots are supported");
    for path in ["usr/sbin/ip", "usr/bin/mountpoint", "usr/bin/test", "usr/bin/openssl", "usr/bin/fusermount3"] {
        ensure!(prerequisite(root, path)?.metadata()?.mode() & 0o111 != 0, "missing executable {path}");
    }
    for unit in ["multi-user.target.wants/dbus.service", "sockets.target.wants/dbus.socket"] {
        prerequisite(root, &format!("lib/systemd/system/{unit}"))?;
    }
    Ok(())
}

pub(super) fn distro(volume: &File) -> Result<()> {
    ensure!(btrfs::list(volume)? == [b"metadata.yaml".as_slice(), b"rootfs".as_slice()],
        "not a distro-only wrapper");
    let metadata: serde_yaml::Value = serde_yaml::from_slice(&read(volume, "metadata.yaml", 1024 * 1024)?)?;
    let properties = &metadata["properties"];
    ensure!(metadata["architecture"] == "x86_64" && properties["distro_only"] == "true"
        && (properties["sanitized"] == "true" || properties["sanitized"].is_null()),
        "expected a clean distro-only amd64 image");
    let root = directory(volume, "rootfs")?;
    let etc = directory(&root, "etc")?;
    let os = if entry(&etc, "os-release")?.is_some() { "etc/os-release" } else { "usr/lib/os-release" };
    let mut release = String::new();
    regular(&prerequisite(&root, os)?)?.take(65537).read_to_string(&mut release)?;
    let field = |key: &str| release.lines().find_map(|line| line.strip_prefix(key))
        .unwrap_or("").trim_matches(['\'', '"']);
    let id = field("ID=");
    ensure!(release.len() <= 65536 && !id.is_empty() && properties["os"].as_str() == Some(id)
        && properties["release"].as_str() == Some(field("VERSION_ID="))
        && std::iter::once(id).chain(field("ID_LIKE=").split_ascii_whitespace())
            .any(|value| matches!(value, "debian" | "ubuntu" | "gnoppix")),
        "distro declaration does not match the approved Debian/Ubuntu family image");
    for name in ["machine-id", "hostname"] {
        ensure!(file(&etc, name)?.metadata()?.len() == 0, "machine identity in OS source");
    }
    for name in ["shadow", "gshadow"] {
        let database = text(&etc, name)?;
        ensure!(!database.is_empty() && database.lines().all(|line| line.split(':').nth(1) == Some("!")),
            "unsanitized account database");
    }
    ensure!(entry(&etc, "op-dbus")?.is_none() && entry(&root, "agent")?.is_none()
        && entry(&etc, "resolv.conf")?.is_none()
        && lookup(&root, "usr/local/share/op-browser-ui")?.is_none()
        && lookup(&root, "usr/share/op-dbus")?.is_none(), "guest state in OS source");
    systemd(&root)
}

fn check_abi(root: &File, approval: &Approval) -> Result<()> {
    for soname in &approval.required_libraries {
        ensure!(soname.contains(".so") && soname.bytes().all(|b| b.is_ascii_alphanumeric()
            || matches!(b, b'+' | b'-' | b'_' | b'.')), "invalid approved library name");
        prerequisite(root, &format!("usr/lib/x86_64-linux-gnu/{soname}"))?;
    }
    let libc = prerequisite(root, "usr/lib/x86_64-linux-gnu/libc.so.6")?;
    ensure!(libc.metadata()?.len() <= 32 * 1024 * 1024, "unexpected libc size");
    let mut bytes = Vec::new();
    regular(&libc)?.take(32 * 1024 * 1024).read_to_end(&mut bytes)?;
    ensure!(bytes.split(|b| *b == 0).any(|s| s == approval.required_glibc.as_bytes()),
        "guest libc lacks {}", approval.required_glibc);
    Ok(())
}

impl Release {
    pub(crate) fn install_new(&self, volume: &File, session: &str) -> Result<()> {
        self.install_new_role(volume, session, false)
    }

    pub(crate) fn install_new_role(
        &self,
        volume: &File,
        session: &str,
        control: bool,
    ) -> Result<()> {
        self.install(volume, false, control)?;
        let etc = dir(volume, "rootfs/etc")?;
        write_text(&etc, "hostname", &format!("{session}\n"))?;
        write_text(&etc, "hosts", &format!("127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n127.0.1.1 {session}\n"))
    }

    pub(super) fn install(&self, volume: &File, upgrade: bool, control: bool) -> Result<()> {
        let root = directory(volume, "rootfs")?;
        systemd(&root)?;
        check_abi(&root, &self.approval)?;
        self.inventory.apply(&root, upgrade, control, true)?;
        wiring(&root, control, true)
    }
}

impl Inventory {
    pub(super) fn verify(&self, volume: &File, upgrade: bool, control: bool) -> Result<()> {
        let root = directory(volume, "rootfs")?;
        systemd(&root)?;
        self.apply(&root, upgrade, control, false)?;
        wiring(&root, control, false)
    }
}

fn wiring(root: &File, control: bool, install: bool) -> Result<()> {
    let units = dir(root, "etc/systemd/system")?;
    let wants = if install { ensure_dir(&units, "multi-user.target.wants", 0o755)? }
        else { directory(&units, "multi-user.target.wants")? };
    let settings = dir(root, "etc/op-dbus/env")?;
    ensure!(text(&settings, "CHAT_UI_DIR")?.trim_end() == "/usr/local/share/op-browser-ui"
        && !text(&settings, "OP_UI_LISTEN")?.trim().is_empty(), "incompatible guest UI settings");
    for setting in ["OP_UI_TLS_CERT_FILE", "OP_UI_TLS_KEY_FILE"] {
        let path = text(&settings, setting)?;
        ensure!(path.trim_end().starts_with('/') && !path.contains("/../"), "unsafe TLS path");
    }
    if !control {
        ensure!(entry(&wants, "op-tunnel-door.service")?.is_none()
            && entry(&settings, "OP_TUNNEL_CONTROL_LEGACY")?.is_none(), "control-only tunnel in ordinary root");
    }
    for service in SERVICES {
        wire(&wants, service, &format!("/etc/systemd/system/{service}"), install)?;
        check_overrides(&units, service)?;
    }
    for name in MASKS { wire(&units, name, "/dev/null", install)?; }
    for raw in btrfs::list(&units)? {
        let name = std::str::from_utf8(&raw)?;
        if !name.ends_with(".wants") && !name.ends_with(".requires") { continue; }
        let target = directory(&units, name)?;
        for mask in MASKS {
            if entry(&target, mask)?.is_some() {
                ensure!(install, "competing network service {mask}");
                link(&target, mask)?;
                unlinkat(&target, *mask, AtFlags::empty())?;
            }
        }
    }
    let bridge = text(&units, "op-grpc-bridge.service")?;
    ensure!(bridge.lines().any(|line| line == "ExecStart=/usr/local/libexec/op-dbus/bin/op-grpc-bridge guest-ui"),
        "not the common guest-ui door");
    for view in ["3tchedfs", "threetchedfs"] {
        ensure!(text(&units, &format!("{view}.service"))?.lines()
            .any(|line| line.starts_with("ExecStart=") && line.contains(" --bus /run/mounts/"))
            && text(&units, &format!("{view}.service.d/10-fuse-first.conf"))?.lines()
                .any(|line| line == "ExecStartPre=/usr/bin/test -S /run/opdbus/bus/plugins.sock"),
            "guest FUSE unit lacks plugins bus");
    }
    Ok(())
}

fn check_overrides(units: &File, service: &str) -> Result<()> {
    let name = format!("{service}.d");
    if entry(units, &name)?.is_none() { return Ok(()); }
    let overrides = directory(units, &name)?;
    for raw in btrfs::list(&overrides)? {
        let name = std::str::from_utf8(&raw)?;
        if !name.ends_with(".conf") || (name == "10-fuse-first.conf"
            && matches!(service, "3tchedfs.service" | "threetchedfs.service")) { continue; }
        let body = text(&overrides, name)?;
        let mut reset = false;
        for line in body.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') { continue; }
            let key = line.split_once('=').context("malformed service override")?.0.trim();
            if key == "ExecStart" && service == "op-grpc-bridge.service" {
                match line {
                    "ExecStart=" if !reset => reset = true,
                    "ExecStart=/usr/local/libexec/op-dbus/bin/op-grpc-bridge guest-ui" if reset => reset = false,
                    _ => anyhow::bail!("conflicting guest-ui override"),
                }
            } else {
                ensure!(!matches!(key, "ExecStart" | "Environment" | "EnvironmentFile" | "PassEnvironment"),
                    "conflicting guest service override");
            }
        }
        ensure!(!reset, "incomplete guest-ui override");
    }
    Ok(())
}
