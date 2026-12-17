//! Fixed guest half of the single-use host admission. No unit, user,
//! package, bus address, or command is supplied by the request.
use std::{
    fs,
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use nix::{
    sys::statvfs::{FsFlags, statvfs},
    unistd::Uid,
};
use op_plugins::state_plugins::identity_sled::{RetireGnoppixCrdInput, RetireGnoppixCrdOutput};
use tokio::net::UnixStream;
use zbus::{Connection, connection::AuthMechanism, fdo::DBusProxy};

#[path = "crd_packagekit.rs"]
mod packagekit;
#[path = "crd_systemd.rs"]
mod systemd;

const UID: u32 = 1000;
const USER: &str = "gnoppix";
const SOCKET: &str = "/run/dbus/system_bus_socket";
const SLED_SESSION: &str = "/agent/user/session_id";

fn isolated_map(map: &str) -> bool {
    let mut fields = map.split_whitespace();
    fields.next() == Some("0")
        && fields.next().and_then(|v| v.parse::<u32>().ok()).is_some_and(|id| id > 0)
        && fields.next().and_then(|v| v.parse::<u32>().ok()).is_some_and(|count| count > UID)
        && fields.next().is_none()
}

fn owns_leader(status: &str) -> bool {
    status.lines().find_map(|line| line.strip_prefix("Uid:"))
        .is_some_and(|ids| ids.split_whitespace().map(str::parse::<u32>)
            .eq([Ok(UID), Ok(UID), Ok(UID), Ok(UID)]))
}

fn gnoppix_release(text: &str) -> bool {
    text.lines().filter(|line| line.trim_start().starts_with("ID=")).eq(["ID=gnoppix"])
}

fn check_image() -> Result<()> {
    // Match the static identity used by prepare-gnoppix-template.sh, not
    // an environment value or an override under /etc.
    let file = fs::File::options().read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open("/usr/lib/os-release")?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
        && metadata.len() <= 16384, "untrusted guest release metadata");
    let mut release = String::new();
    file.take(16385).read_to_string(&mut release)?;
    ensure!(release.len() <= 16384 && gnoppix_release(&release), "wrong guest image");
    Ok(())
}

/// Incus mounts a guest's `/run` tmpfs 1777 by default. The sticky bit stops
/// any other user renaming or unlinking root's `/run/dbus`, which stays
/// strict, so only `/run` may be shared-writable and only when sticky.
fn trusted_dir_mode(dir: &str, mode: u32) -> bool {
    mode & 0o022 == 0 || (dir == "/run" && mode & 0o1000 != 0)
}

fn local_identity(session: &str) -> Result<(u64, u64)> {
    ensure!(Uid::current().is_root() && Uid::effective().is_root()
        && isolated_map(&fs::read_to_string("/proc/self/uid_map")?),
        "requires isolated guest root");
    for ns in ["pid", "mnt", "user"] {
        ensure!(fs::read_link(format!("/proc/self/ns/{ns}"))?
            == fs::read_link(format!("/proc/1/ns/{ns}"))?, "outside guest init namespace");
    }
    let file = fs::symlink_metadata(SLED_SESSION)?;
    ensure!(file.is_file() && file.len() <= 64
        && statvfs(SLED_SESSION)?.flags().contains(FsFlags::ST_RDONLY)
        && fs::read_to_string(SLED_SESSION)?.trim() == session,
        "guest identity mount changed");
    for dir in ["/usr", "/usr/lib", "/run", "/run/dbus"] {
        let metadata = fs::symlink_metadata(dir)?;
        ensure!(metadata.is_dir() && metadata.uid() == 0
            && trusted_dir_mode(dir, metadata.mode()), "untrusted guest directory");
    }
    check_image()?;
    let socket = fs::symlink_metadata(SOCKET)?;
    ensure!(socket.file_type().is_socket() && socket.uid() == 0, "untrusted system bus");
    Ok((socket.dev(), socket.ino()))
}

struct Guest {
    session: String,
    socket: (u64, u64),
    bus: Connection,
    system: String,
    login: String,
    packages: String,
}

impl Guest {
    async fn owner(bus: &Connection, name: &str) -> Result<String> {
        let daemon = DBusProxy::new(bus).await?;
        // Never activate here: only PackageKit is started, by `activate`.
        // Pin all calls and signals to the unique owner, not to the
        // replaceable well-known name.
        let unique = daemon.get_name_owner(name.try_into()?).await?.to_string();
        ensure!(unique.starts_with(':'), "missing unique owner");
        let creds = daemon.get_connection_credentials(unique.as_str().try_into()?).await?;
        let pid = creds.process_id().context("missing guest peer")?;
        ensure!(creds.unix_user_id() == Some(0) && pid > 0
            && (name != systemd::BUS_NAME || pid == 1)
            && fs::read_link(format!("/proc/{pid}/ns/pid"))? == fs::read_link("/proc/1/ns/pid")?,
            "wrong guest provider");
        Ok(unique)
    }

    /// PackageKit is bus-activated and exits once idle, so an earlier
    /// read-only inventory cannot keep it running until the one use is spent.
    /// Ask the guest bus to start only this fixed, root-configured service;
    /// the owner it yields is then pinned and checked like the others.
    async fn activate(bus: &Connection, name: &str) -> Result<()> {
        let started = DBusProxy::new(bus).await?.start_service_by_name(name.try_into()?, 0).await?;
        // DBUS_START_REPLY_SUCCESS (1) or DBUS_START_REPLY_ALREADY_RUNNING (2).
        ensure!(matches!(started, 1 | 2), "guest provider not started");
        Ok(())
    }

    async fn open(session: String) -> Result<Self> {
        let id = uuid::Uuid::parse_str(&session)?;
        ensure!(!id.is_nil() && id.to_string() == session, "invalid target session");
        let socket = local_identity(&session)?;
        let stream = UnixStream::connect(SOCKET).await?;
        ensure!(stream.peer_cred()?.pid().is_some_and(|pid| pid > 0)
            && local_identity(&session)? == socket, "system bus replaced");
        let bus = zbus::connection::Builder::unix_stream(stream)
            .auth_mechanism(AuthMechanism::External).build().await?;
        Self::activate(&bus, packagekit::BUS_NAME).await?;
        Ok(Self {
            system: Self::owner(&bus, systemd::BUS_NAME).await?,
            login: Self::owner(&bus, systemd::LOGIN).await?,
            packages: Self::owner(&bus, packagekit::BUS_NAME).await?,
            session, socket, bus,
        })
    }

    async fn check(&self) -> Result<()> {
        ensure!(local_identity(&self.session)? == self.socket
            && Self::owner(&self.bus, systemd::BUS_NAME).await? == self.system
            && Self::owner(&self.bus, systemd::LOGIN).await? == self.login
            && Self::owner(&self.bus, packagekit::BUS_NAME).await? == self.packages,
            "guest authority changed");
        Ok(())
    }
}

pub(super) async fn run(
    session: String,
    _approval: RetireGnoppixCrdInput,
) -> Result<RetireGnoppixCrdOutput> {
    // All operations share a deadline shorter than the enclosing Incus
    // request. A lost completion consumes the approval; never retry locally.
    tokio::time::timeout(Duration::from_secs(100), async {
        let guest = Guest::open(session).await?;
        let invocation = systemd::preflight(&guest).await?;
        let pin = packagekit::preflight(&guest).await?;
        systemd::retire(&guest, invocation).await?;
        packagekit::remove(&guest, &pin).await?;
        systemd::verify(&guest).await?;
        guest.check().await?;
        Ok(RetireGnoppixCrdOutput {
            service_stopped: true,
            boot_disabled: true,
            package_removed: true,
        })
    }).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_requires_one_exact_gnoppix_id_not_a_friendly_name_or_id_like() {
        assert!(gnoppix_release("ID=gnoppix\nID_LIKE=debian\n"));
        assert!(!gnoppix_release("NAME=Gnoppix\nID=debian\nID_LIKE=gnoppix\n"));
        assert!(!gnoppix_release("ID=gnoppix\nID=debian\n"));
        assert!(!gnoppix_release("ID=gnoppix-dev\n"));
    }

    #[test]
    fn root_must_be_isolated_and_the_designated_user_mapped() {
        assert!(!isolated_map("0 0 4294967295\n"));
        assert!(!isolated_map("0 200000 1000\n"));
        assert!(!isolated_map("0 200000 65536\n65536 0 1\n"));
        assert!(isolated_map("         0    200000      65536\n"));
    }

    #[test]
    fn only_a_sticky_run_may_be_shared_writable() {
        assert!(trusted_dir_mode("/run", 0o40755));
        assert!(trusted_dir_mode("/run", 0o41777));
        assert!(!trusted_dir_mode("/run", 0o40777));
        assert!(!trusted_dir_mode("/run/dbus", 0o41777));
        assert!(!trusted_dir_mode("/usr", 0o41777));
        assert!(!trusted_dir_mode("/usr/lib", 0o40775));
    }

    #[test]
    fn session_leader_cannot_borrow_the_expected_effective_uid() {
        assert!(owns_leader("Uid:\t1000\t1000\t1000\t1000\n"));
        assert!(!owns_leader("Uid:\t0\t1000\t1000\t1000\n"));
        assert!(!owns_leader("Uid:\t1000\t1000\t1000\n"));
    }
}
