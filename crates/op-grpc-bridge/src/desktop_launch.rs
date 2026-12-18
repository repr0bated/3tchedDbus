//! Cold launch contract. Only the guest door can submit this preinstalled
//! unit. No unit, X configuration, PAM stack or package is created here.

use super::{Bus, Guest, Login, Owner, Unit, account, root_directory};
use anyhow::{Context, Result, bail, ensure};
use futures::{FutureExt, StreamExt};
use std::{fs, io::{self, Read}, os::unix::fs::{MetadataExt, OpenOptionsExt}, path::Path};
use uuid::Uuid;
use zbus::{MatchRule, MessageStream, fdo::DBusProxy, message::Type, proxy::MethodFlags,
    zvariant::OwnedObjectPath};

pub(super) const UNIT: &str = "desktop-workspace.service";
pub(super) const PAM: &str = "desktop-workspace";
const FRAGMENT: &str = "/etc/systemd/system/desktop-workspace.service";
const COMMAND: [&str; 8] = [
    "/usr/bin/startx", "/usr/bin/startxfce4", "--", "/usr/lib/xorg/Xorg",
    "-nolisten", "tcp", "-config", "opdbus-desktop.conf",
];
const ENVIRONMENT: [&str; 5] = [
    "XDG_SESSION_TYPE=x11", "XDG_SESSION_CLASS=user", "XDG_SESSION_DESKTOP=xfce",
    "PATH=/usr/bin:/bin", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
];
// Reference for verification only. A matching live property set does not
// excuse undisclosed dependencies, environment or activation edges on disk.
const FRAGMENT_TEXT: &str = "[Unit]
Description=Managed guest desktop
[Service]
Type=exec
User=gnoppix
PAMName=desktop-workspace
WorkingDirectory=/etc/X11
NoNewPrivileges=no
Restart=no
Environment=XDG_SESSION_TYPE=x11 XDG_SESSION_CLASS=user XDG_SESSION_DESKTOP=xfce PATH=/usr/bin:/bin DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
ExecStart=/usr/bin/startx /usr/bin/startxfce4 -- /usr/lib/xorg/Xorg -nolisten tcp -config opdbus-desktop.conf";

fn fixed_fragment(text: &str) -> bool {
    text.lines().filter(|line| !line.is_empty()).eq(FRAGMENT_TEXT.lines())
}

// Modes is one supported size. 1920x1080 is the template, not a forced mode.
const PROFILE: &str = r#"Section "ServerFlags"
    Option "AutoAddDevices" "false"
    Option "AutoEnableDevices" "false"
    Option "AutoAddGPU" "false"
    Option "AutoBindGPU" "false"
    Option "DontVTSwitch" "true"
EndSection
Section "Device"
    Identifier "Virtual"
    Driver "dummy"
    VideoRam 16384
EndSection
Section "Monitor"
    Identifier "VirtualMonitor"
    HorizSync 30-80
    VertRefresh 50-75
EndSection
Section "Screen"
    Identifier "Screen0"
    Device "Virtual"
    Monitor "VirtualMonitor"
    DefaultDepth 24
    SubSection "Display"
        Depth 24
        Modes "1920x1080"
    EndSubSection
EndSection"#;

fn supported_mode(value: &str) -> bool {
    let Some((w, h)) = value.split_once('x') else { return false; };
    let (Ok(width), Ok(height)) = (w.parse::<u32>(), h.parse::<u32>()) else { return false; };
    if !(640..=3840).contains(&width) || !(480..=2160).contains(&height)
        || w != width.to_string() || h != height.to_string() { return false; }
    // A conservative 256-byte pitch boundary, 32 bpp for depth 24.
    width.checked_mul(4).and_then(|row| row.checked_next_multiple_of(256))
        .and_then(|stride| stride.checked_mul(height)).is_some_and(|size| size <= 16 * 1024 * 1024)
}

fn exact_profile(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim);
    for expected in PROFILE.lines().map(str::trim) {
        let Some(line) = lines.next() else { return false; };
        if expected.starts_with("Modes ") {
            let mode = line.strip_prefix("Modes \"").and_then(|v| v.strip_suffix('"'));
            if !mode.is_some_and(supported_mode) { return false; }
        } else if line != expected {
            return false;
        }
    }
    lines.next().is_none()
}

// Debian ships inert input classes and a specific Apple-only output quirk
// in 10-quirks.conf. The dummy profile disables *all* hardware discovery.
// Do not accept another ServerFlags, Device, path, layout or arbitrary driver.
fn vendor_classes(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('#'));
    while let Some(section) = lines.next() {
        match section {
            "Section \"InputClass\"" => loop {
                let Some(line) = lines.next() else { return false; };
                if line == "EndSection" { break; }
                let Some((key, rest)) = line.split_once(char::is_whitespace) else { return false; };
                let rest = rest.trim();
                if key == "Driver" {
                    if !matches!(rest, "\"libinput\"" | "\"evdev\"" | "\"synaptics\"" | "\"wacom\"") {
                        return false;
                    }
                } else {
                    if !(matches!(key, "Identifier" | "Option") || key.starts_with("Match"))
                        || line.contains('\\')
                    {
                        return false;
                    }
                    // One quoted value (two for Option), no trailing tokens.
                    let mut fields = rest;
                    for _ in 0..if key == "Option" { 2 } else { 1 } {
                        let Some((_, tail)) = fields.strip_prefix('"').and_then(|v| v.split_once('"'))
                            else { return false; };
                        fields = tail.trim_start();
                    }
                    if !fields.is_empty() { return false; }
                }
            },
            "Section \"OutputClass\"" => {
                for expected in ["Identifier \"appledrm\"", "MatchDriver \"apple\"",
                    "Driver \"modesetting\"", "Option \"PrimaryGPU\" \"true\"", "EndSection"]
                {
                    if lines.next() != Some(expected) { return false; }
                }
            }
            _ => return false,
        }
    }
    true
}

fn permitted_session(text: &str) -> bool {
    let mut entry = false;
    let mut command = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') { entry = line == "[Desktop Entry]"; }
        if let Some((key, value)) = line.split_once('=')
            && key.trim() == "Exec"
        {
            if !entry || command || value != "startxfce4" { return false; }
            command = true;
        }
    }
    command
}

fn fixed_command(path: &str, argv: &[String], flags: bool) -> bool {
    path == COMMAND[0] && argv == COMMAND && !flags
}

fn protected(path: &str, executable: bool) -> Result<fs::File> {
    for parent in Path::new(path).ancestors().skip(1) {
        root_directory(parent.to_str().context("invalid guest path")?)?;
    }
    let file = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file() && meta.uid() == 0 && meta.gid() == 0 && meta.mode() & 0o6022 == 0
        && (!executable || meta.mode() & 0o001 != 0), "untrusted guest launch input");
    Ok(file)
}

fn text(path: &str) -> Result<String> {
    let mut value = String::new();
    protected(path, false)?.take(65_537).read_to_string(&mut value)?;
    ensure!(value.len() <= 65_536 && !value.contains('\0'), "invalid launch input");
    Ok(value)
}

fn installation() -> Result<()> {
    for path in [COMMAND[0], COMMAND[1], COMMAND[3], "/usr/bin/xinit", "/usr/bin/xauth",
        "/usr/bin/mcookie", "/usr/bin/xfce4-session"]
    {
        protected(path, true)?;
    }
    ensure!(fixed_fragment(&text(FRAGMENT)?), "unexpected launch unit directives");
    protected("/usr/lib/xorg/modules/drivers/dummy_drv.so", false)?;
    protected("/etc/pam.d/common-account", false)?;
    ensure!(text("/etc/pam.d/desktop-workspace")?
        == "@include common-account\nsession required pam_systemd.so\n", "unexpected launch PAM service");
    ensure!(permitted_session(&text("/usr/share/xsessions/xfce.desktop")?)
        && exact_profile(&text("/etc/X11/opdbus-desktop.conf")?), "unapproved graphical configuration");
    // A second administrator profile can silently override the first one.
    for dir in ["/etc/X11/xorg.conf.d", "/usr/share/X11/xorg.conf.d"] {
        match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            other => { other?; }
        }
        root_directory(dir)?;
        for (index, entry) in fs::read_dir(dir)?.enumerate() {
            ensure!(index < 128, "too many display configurations");
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "conf") {
                ensure!(dir == "/usr/share/X11/xorg.conf.d"
                    && vendor_classes(&text(path.to_str().context("unexpected configuration path")?)?),
                    "additional guest display configuration");
            }
        }
    }
    Ok(())
}

fn inactive(unit: &Unit) -> Result<Uuid> {
    ensure!(unit.id == UNIT && unit.load_state == "loaded" && unit.active_state == "inactive"
        && unit.sub_state == "dead" && unit.job.0 == 0 && unit.job.1.as_str() == "/",
        "guest launch already pending or unavailable");
    // systemd's bus_property_get_id128 emits an empty ay before first use.
    // The active-owner path still requires exactly 16 non-nil bytes.
    if unit.invocation.is_empty() { return Ok(Uuid::nil()); }
    Ok(Uuid::from_slice(&unit.invocation)?)
}

fn fresh_invocation(previous: Uuid, next: Uuid) -> bool {
    !next.is_nil() && next != previous
}

fn job_id(path: &str) -> Result<u32> {
    let number = path.strip_prefix("/org/freedesktop/systemd1/job/").context("foreign job path")?;
    let id: u32 = number.parse()?;
    ensure!(id > 0 && id.to_string() == number, "noncanonical job");
    Ok(id)
}

async fn job_stream(guest: &Guest, member: &'static str) -> Result<MessageStream> {
    let rule = MatchRule::builder().msg_type(Type::Signal).sender(guest.system.unique.as_str())?
        .path("/org/freedesktop/systemd1")?.interface("org.freedesktop.systemd1.Manager")?
        .member(member)?.arg(2, UNIT)?.build();
    Ok(MessageStream::for_match_rule(rule, &guest.bus.connection, Some(2)).await?)
}

// The UID 1000 side arms both subscriptions before requesting a launch.
// Neither a lost job acknowledgement nor another unit's success is reusable.
pub(super) struct Jobs {
    created: MessageStream,
    removed: MessageStream,
}

impl Jobs {
    pub(super) async fn arm(guest: &Guest) -> Result<Self> {
        Ok(Self {
            created: job_stream(guest, "JobNew").await?,
            removed: job_stream(guest, "JobRemoved").await?,
        })
    }

    pub(super) async fn completed(&mut self, ticket: Ticket, guest: &Guest) -> Result<(Uuid, u32)> {
        let created = self.created.next().await.context("lost job creation")??;
        let body = created.body();
        let (id, path, unit): (u32, zbus::zvariant::ObjectPath<'_>, &str) = body.deserialize()?;
        ensure!(unit == UNIT && ticket.id == id && job_id(path.as_str())? == id, "unexpected guest job");
        let removed = self.removed.next().await.context("lost launch job")??;
        let body = removed.body();
        let (done, finished, name, result): (u32, zbus::zvariant::ObjectPath<'_>, &str, &str) =
            body.deserialize()?;
        ensure!(done == id && finished == path && name == UNIT && result == "done",
            "guest launch did not complete");
        let owner = guest.external("gnoppix").await?.context("missing workspace owner")?;
        ensure!(owner.pam == PAM && fresh_invocation(ticket.previous, owner.invocation)
            && self.created.next().now_or_never().is_none(), "guest launch owner changed");
        Ok((owner.invocation, owner.main))
    }

    pub(super) async fn replaced(&mut self) {
        let _ = self.created.next().await;
    }
}

pub(super) struct Ticket {
    id: u32,
    previous: Uuid,
}

impl Ticket {
    pub(super) fn encode(&self) -> [u8; 20] {
        let mut bytes = [0; 20];
        bytes[..4].copy_from_slice(&self.id.to_le_bytes());
        bytes[4..].copy_from_slice(self.previous.as_bytes());
        bytes
    }

    pub(super) fn decode(bytes: [u8; 20]) -> Result<Self> {
        let id = u32::from_le_bytes(bytes[..4].try_into()?);
        ensure!(id > 0, "missing job id");
        Ok(Self { id, previous: Uuid::from_slice(&bytes[4..])? })
    }
}

// systemd.Service.ExecStartEx includes flags such as full-privileges; the
// legacy ignore-errors boolean alone cannot certify this command.
type Exec = (String, Vec<String>, Vec<String>, u64, u64, u64, u64, u32, i32, i32);

async fn launch_contract(guest: &Guest, path: &OwnedObjectPath) -> Result<Uuid> {
    let unit: Unit = guest.system.properties(&guest.bus, path).await?;
    let previous = inactive(&unit)?;
    let proxy = zbus::Proxy::new(&guest.bus.connection, guest.system.unique.as_str(),
        path.as_str(), "org.freedesktop.systemd1.Unit").await?;
    ensure!(proxy.get_property::<String>("FragmentPath").await? == FRAGMENT
        && proxy.get_property::<String>("UnitFileState").await? == "static"
        && !proxy.get_property::<bool>("Transient").await?
        && !proxy.get_property::<bool>("NeedDaemonReload").await?
        && proxy.get_property::<Vec<String>>("Names").await? == [UNIT], "untrusted launch unit");
    for key in ["DropInPaths", "TriggeredBy", "Triggers", "RequiredBy", "WantedBy", "BoundBy",
        "UpheldBy", "PartOf", "OnFailure", "OnSuccess"]
    {
        ensure!(proxy.get_property::<Vec<String>>(key).await?.is_empty(), "unexpected unit activation");
    }
    let service = guest.service(path).await?;
    let settings = service.inner();
    ensure!(service.main_pid().await? == 0 && service.user().await? == "gnoppix"
        && service.pam_name().await? == PAM && !service.dynamic_user().await?
        && settings.get_property::<String>("Type").await? == "exec"
        && settings.get_property::<String>("Restart").await? == "no"
        && settings.get_property::<String>("WorkingDirectory").await? == "/etc/X11"
        && !settings.get_property::<bool>("NoNewPrivileges").await?
        && settings.get_property::<Vec<String>>("Environment").await? == ENVIRONMENT
        && settings.get_property::<Vec<(String, bool)>>("EnvironmentFiles").await?.is_empty(),
        "unexpected guest launch service");
    let commands = settings.get_property::<Vec<Exec>>("ExecStartEx").await?;
    ensure!(matches!(commands.as_slice(), [exec] if fixed_command(&exec.0, &exec.1, !exec.2.is_empty())),
        "wrong guest launch command");
    for key in ["ExecConditionEx", "ExecStartPreEx", "ExecStartPostEx", "ExecReloadEx",
        "ExecStopEx", "ExecStopPostEx"]
    {
        ensure!(settings.get_property::<Vec<Exec>>(key).await?.is_empty(), "unexpected launch hook");
    }
    Ok(previous)
}

async fn absence(guest: &Guest) -> Result<()> {
    ensure!(guest.uid == 1000 && account(guest.uid).await? == "gnoppix", "wrong guest user");
    guest.login.check(&guest.bus, 0).await?;
    let login = guest.manager().await?;
    ensure!(matches!(login.get_user(guest.uid).await, Err(zbus::Error::MethodError(name, _, _))
        if name.as_str() == "org.freedesktop.login1.NoSuchUser"), "user already logged in");
    ensure!(login.list_sessions().await?.is_empty() && guest.external("gnoppix").await?.is_none(),
        "guest session not absent");
    let services = guest.services().await?;
    let jobs = services.list_jobs().await?;
    ensure!(jobs.len() <= 256 && jobs.iter().all(|row| !matches!(row.1.as_str(),
        UNIT | "user@1000.service" | "display-manager.service" | "lightdm.service"
        | "chrome-remote-desktop@gnoppix.service")), "competing guest startup");
    for name in ["lightdm.service", "display-manager.service"] {
        ensure!(services.get_unit_file_state(name).await? == "masked", "display manager is not masked");
    }
    match services.get_unit_file_state("chrome-remote-desktop@gnoppix.service").await {
        Ok(state) if matches!(state.as_str(), "disabled" | "masked") => {}
        Err(zbus::Error::MethodError(name, _, _)) if matches!(name.as_str(),
            "org.freedesktop.systemd1.NoSuchUnitFile" | "org.freedesktop.DBus.Error.FileNotFound") => {}
        _ => bail!("competing external service"),
    }
    ensure!(matches!(fs::symlink_metadata("/run/user/1000"), Err(e) if e.kind() == io::ErrorKind::NotFound)
        && super::adapter::single_display()?.is_none(), "graphical ownership uncertain");
    Ok(())
}

// A root door can load metadata, never start an alternate target. Carry
// the pre-decision snapshot through the capacity and grant round trip.
pub(super) struct Plan {
    path: OwnedObjectPath,
    previous: Uuid,
    jobs: MessageStream,
}

impl Plan {
    pub(super) async fn inspect(guest: &Guest) -> Result<Self> {
        let jobs = job_stream(guest, "JobNew").await?;
        let manager = guest.services().await?;
        // Keep a loaded inactive unit from being collected between reads;
        // the guest-bus connection's lifetime owns this reference.
        manager.ref_unit(UNIT).await?;
        let path = manager.get_unit(UNIT).await?;
        tokio::task::spawn_blocking(installation).await??;
        let previous = launch_contract(guest, &path).await?;
        absence(guest).await?;
        Ok(Self { path, previous, jobs })
    }

    pub(super) async fn submit(mut self, guest: &Guest, guard: &_3tched_fs::mounted::DesktopGuard,
        deadline: tokio::time::Instant) -> Result<Ticket>
    {
        tokio::task::spawn_blocking(installation).await??;
        ensure!(launch_contract(guest, &self.path).await? == self.previous, "unit replaced");
        absence(guest).await?;
        let manager = guest.services().await?;
        guest.system.check(&guest.bus, 0).await?;
        ensure!(self.jobs.next().now_or_never().is_none(), "competing guest job");
        super::agent::ensure_prepare(guard, deadline)?;
        let path = manager.start_unit(UNIT, "fail").await?;
        Ok(Ticket { id: job_id(path.as_str())?, previous: self.previous })
    }
}

const XFCE: &str = "org.xfce.SessionManager";
const PATH: &str = "/org/xfce/SessionManager";
const INTERFACE: &str = "org.xfce.Session.Manager";

pub(super) struct Manager {
    pub(super) owner: Owner,
    pub(super) display: String,
}

impl Manager {
    async fn state(user: &Bus, owner: &Owner) -> Result<u32> {
        let proxy = zbus::Proxy::new(&user.connection, owner.unique.as_str(), PATH, INTERFACE).await?;
        proxy.call_with_flags("GetState", MethodFlags::NoAutoStart.into(), &())
            .await?.context("missing session state")
    }

    async fn check_owner(guest: &Guest, login: &Login, user: &Bus, owner: &Owner) -> Result<()> {
        let pid = owner.process.pid;
        let installed = protected("/usr/bin/xfce4-session", true)?.metadata()?;
        ensure!(guest.manager().await?.session_by_pid(pid).await? == login.path
            && guest.invocation(pid, &login.session.scope, false).await? == login.invocation,
            "session manager outside login");
        let actual = fs::metadata(format!("/proc/{pid}/exe"))?;
        ensure!((installed.dev(), installed.ino()) == (actual.dev(), actual.ino()),
            "unexpected session manager");
        owner.check(user, guest.uid).await
    }

    pub(super) async fn ready(guest: &Guest, login: &Login, user: &Bus) -> Result<Self> {
        let mut owners = super::agent::owner_change(&user.connection, XFCE).await?;
        let daemon = DBusProxy::new(&user.connection).await?;
        if !daemon.name_has_owner(XFCE.try_into()?).await? {
            let event = owners.next().await.context("lost session bus")??;
            let body = event.body();
            let (name, old, new): (&str, &str, &str) = body.deserialize()?;
            ensure!(name == XFCE && old.is_empty() && new.starts_with(':'), "manager replaced");
        }
        let owner = Owner::pin(user, XFCE, guest.uid).await?;
        // An acquisition may already be queued if it raced NameHasOwner.
        // Arm a clean stream, then prove the pinned owner again.
        drop(owners);
        let mut owners = super::agent::owner_change(&user.connection, XFCE).await?;
        Self::check_owner(guest, login, user, &owner).await?;
        // Upstream xfsm-manager-dbus.xml: subscribe *before* GetState;
        // never activate a manager or poll it while it restores clients.
        let rule = MatchRule::builder().msg_type(Type::Signal).sender(owner.unique.as_str())?
            .path(PATH)?.interface(INTERFACE)?.member("StateChanged")?.build();
        let mut states = MessageStream::for_match_rule(rule, &user.connection, Some(4)).await?;
        match Self::state(user, &owner).await? {
            1 => {}
            0 => {
                let signal = tokio::select! {
                    biased;
                    _ = owner.process.exited() => bail!("manager exited"),
                    _ = owners.next() => bail!("manager owner changed"),
                    result = states.next() => result.context("manager signal lost")??,
                };
                ensure!(signal.body().deserialize::<(u32, u32)>()? == (0, 1),
                    "session did not become idle");
            }
            _ => bail!("session is not available"),
        }
        let display = super::adapter::single_display()?.context("missing native display")?;
        ensure!(login.session.display.is_empty() || login.session.display == display,
            "native display differs from login");
        let manager = Self { owner, display };
        manager.verify(guest, login, user).await?;
        Ok(manager)
    }

    pub(super) async fn verify(&self, guest: &Guest, login: &Login, user: &Bus) -> Result<()> {
        Self::check_owner(guest, login, user, &self.owner).await?;
        ensure!(Self::state(user, &self.owner).await? == 1, "manager not idle");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_launch_without_one_dead_static_unit_and_empty_ownership_evidence() {
        let mut unit = Unit {
            id: UNIT.into(), load_state: "loaded".into(), active_state: "inactive".into(),
            sub_state: "dead".into(), job: (0, "/".try_into().unwrap()), invocation: Vec::new(),
        };
        assert_eq!(inactive(&unit).unwrap(), Uuid::nil());
        unit.invocation.push(1);
        assert!(inactive(&unit).is_err());
        unit.invocation = vec![0; 16];
        assert_eq!(inactive(&unit).unwrap(), Uuid::nil());
        unit.job.0 = 7;
        assert!(inactive(&unit).is_err());
        unit.job.0 = 0;
        unit.active_state = "activating".into();
        assert!(inactive(&unit).is_err());
        unit.active_state = "inactive".into();
        unit.load_state = "not-found".into();
        assert!(inactive(&unit).is_err());
        assert!(!permitted_session("[Desktop Entry]\nExec=xfce4-session\n"));
        assert!(!permitted_session("[Desktop Entry]\nExec=startxfce4\nExec=other\n"));
        assert!(!permitted_session("[Desktop Entry]\nExec=startxfce4 --switch\n"));
        assert!(!permitted_session("[Desktop Action other]\nExec=startxfce4\n"));
        assert!(permitted_session("[Desktop Entry]\nName=Xfce\nExec=startxfce4\n"));
    }

    #[test]
    fn no_client_server_or_profile_substitution() {
        let mut args = vec!["/usr/bin/startx", "/usr/bin/startxfce4", "--", "/usr/lib/xorg/Xorg",
            "-nolisten", "tcp", "-config", "opdbus-desktop.conf"].into_iter()
            .map(str::to_owned).collect::<Vec<_>>();
        assert!(fixed_command("/usr/bin/startx", &args, false));
        assert!(!fixed_command("/bin/sh", &args, false));
        assert!(!fixed_command("/usr/bin/startx", &args, true));
        for (index, other) in [(1, "sh"), (3, "/usr/bin/Xvfb"), (4, "-listen"), (7, "default.conf")] {
            let original = std::mem::replace(&mut args[index], other.into());
            assert!(!fixed_command("/usr/bin/startx", &args, false));
            args[index] = original;
        }
        args.push("-ac".into());
        assert!(!fixed_command("/usr/bin/startx", &args, false));
        assert!(!exact_profile(&PROFILE.replace("dummy", "modesetting")));
        assert!(!exact_profile(&format!("{PROFILE}\nSection \"InputDevice\"\nEndSection\n")));
    }

    #[test]
    fn the_guest_may_set_one_mode_but_no_extra_devices_or_unit_edges() {
        assert!(exact_profile(PROFILE));
        assert!(exact_profile(&PROFILE.replace("1920x1080", "1280x720")));
        assert!(exact_profile(&PROFILE.replace("1920x1080", "1024x768")));
        // 2049 × 2040 fits unpadded but 2112 × 2040 exceeds 16 MiB.
        for mode in ["1920x1080\" \"800x600", "3840x2160", "2049x2040", "4096x4096", "0x0", "800x600#"] {
            assert!(!exact_profile(&PROFILE.replace("1920x1080", mode)));
        }
        let input = "Section \"InputClass\"\nIdentifier \"Mouse\"\nMatchIsPointer \"on\"\nDriver \"libinput\"\nEndSection";
        assert!(vendor_classes(input));
        assert!(!vendor_classes(&input.replace("InputClass", "Device")));
        assert!(!vendor_classes(&format!("{input}\nSection \"ServerFlags\"\nEndSection")));
        assert!(!vendor_classes(&input.replace("Driver", "ModulePath")));
        assert!(!vendor_classes(&input.replace("Mouse", "Mouse\" EndSection Section \"Device")));
        let quirk = "Section \"OutputClass\"\nIdentifier \"appledrm\"\nMatchDriver \"apple\"\nDriver \"modesetting\"\nOption \"PrimaryGPU\" \"true\"\nEndSection";
        assert!(vendor_classes(quirk));
        assert!(!vendor_classes(&quirk.replace("apple", "dummy")));
        assert!(!fixed_fragment(&FRAGMENT_TEXT.replace("[Unit]", "[Unit]\nWants=other.service")));
        assert!(!fixed_fragment(&format!("{FRAGMENT_TEXT}\n[Install]\nWantedBy=multi-user.target")));
    }

    #[test]
    fn an_existing_or_replaced_invocation_is_not_the_accepted_job() {
        let original = Uuid::new_v4();
        let new = Uuid::new_v4();
        assert!(fresh_invocation(original, new));
        assert!(!fresh_invocation(original, original));
        assert!(!fresh_invocation(original, Uuid::nil()));
        assert_eq!(job_id("/org/freedesktop/systemd1/job/32").unwrap(), 32);
        for wrong in ["/org/freedesktop/systemd1/job/0", "/org/freedesktop/systemd1/job/0032",
            "/org/freedesktop/systemd1/unit/32", "/org/freedesktop/systemd1/job/32/other"] {
            assert!(job_id(wrong).is_err());
        }
    }
}
