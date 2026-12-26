//! The XFCE session agent (design §4). It runs as the desktop owner in the
//! active, unlocked graphical session and is the only place local consent
//! is given. It holds no network socket; it carries the owner's choice to
//! the confined connector over the system bus and withdraws it the moment
//! the session stops being the owner's. Installed setgid to the agent
//! group, which is how the connector recognizes this executable.

use std::process::{ExitCode, Stdio};

use anyhow::{Context, Result, bail, ensure};
use futures::{FutureExt, StreamExt};
use op_linux_desktop::connector::{ConnectorProxy, Level};
use op_linux_desktop::player::{self, Access, Activation, Players};
use op_linux_desktop::session::{SYSTEM_BUS, SessionFacts, SessionWatch};
use zbus::fdo::DBusProxy;
use zbus::names::BusName;

/// The connector's way in: player requests from the connector, and from
/// no one else, answered from the current association only.
struct Agent {
    players: std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<Players>>>>,
}

#[zbus::interface(name = "com.threetched.DesktopAgent1")]
impl Agent {
    async fn player(
        &self,
        request: String,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<String> {
        let dbus = DBusProxy::new(conn).await?;
        let name = BusName::try_from(player::CONNECTOR_NAME)
            .map_err(|_| zbus::fdo::Error::Failed("invalid connector name".into()))?;
        let connector = dbus.get_name_owner(name).await?;
        if header.sender().map(|sender| sender.as_str()) != Some(connector.as_str()) {
            return Err(zbus::fdo::Error::AccessDenied("only the desktop connector asks for player work".into()));
        }
        let current = self.players.lock().ok().and_then(|players| players.clone());
        Ok(match current {
            Some(players) => players.answer(&request).await.to_string(),
            None => serde_json::json!({ "error": player::Code::DesktopUnavailable.name() }).to_string(),
        })
    }
}

/// This session's own bus, and only if the bus itself runs as the owner.
async fn session_bus(uid: u32) -> Result<zbus::Connection> {
    let bus = zbus::Connection::session().await.context("no session bus")?;
    let daemon = DBusProxy::new(&bus).await?
        .get_connection_unix_user(BusName::try_from("org.freedesktop.DBus")?)
        .await?;
    ensure!(daemon == uid, "the session bus does not belong to the desktop owner");
    Ok(bus)
}

const ZENITY: &str = "/usr/bin/zenity";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("op-desktop-agent: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    // SAFETY: getuid and geteuid have no preconditions.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    ensure!(uid != 0 && uid == euid, "the desktop agent never runs elevated");
    let system = zbus::connection::Builder::address(SYSTEM_BUS)?.build().await?;
    let (mut watch, _) = SessionWatch::for_pid(&system, std::process::id()).await?;
    let connector = ConnectorProxy::new(&system).await?;
    let mut ended = connector.receive_consent_ended().await?;
    let current_players = std::sync::Arc::new(std::sync::Mutex::new(None));
    system.object_server().at(player::AGENT_PATH, Agent { players: current_players.clone() }).await?;
    let approved = player::read_policy().unwrap_or_else(|error| {
        eprintln!("op-desktop-agent: no approved players: {error:#}");
        Vec::new()
    });
    loop {
        if let Ok(mut players) = current_players.lock() {
            *players = None;
        }
        let facts = current(&mut watch, uid).await?;
        let identity = connector.identity().await.context("the desktop connector is not running")?;
        let level = ask(&identity, &facts.seat).await?;
        // The choice lands only while the session is still the owner's.
        if watch.read().await.and_then(|facts| facts.require_owner(uid)).is_err() {
            continue;
        }
        // Only an end after this choice counts.
        while let Some(Some(_)) = ended.next().now_or_never() {}
        // A fresh association for this consent: new references, nothing kept.
        let association = match (level, session_bus(uid).await) {
            (Level::Off, _) => None,
            (_, Err(error)) => {
                eprintln!("op-desktop-agent: players unavailable: {error:#}");
                None
            }
            (level, Ok(bus)) => {
                let access = if level == Level::Control { Access::Control } else { Access::Inspect };
                let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
                let players = std::sync::Arc::new(Players::new(
                    bus, approved.clone(), access, Activation::for_user(uid, home.as_deref()),
                    player::login_session(uid, facts.id.clone()),
                ));
                Some((players.clone(), tokio::spawn(players.watch())))
            }
        };
        if let Ok(mut players) = current_players.lock() {
            *players = association.as_ref().map(|(players, _)| players.clone());
        }
        let sender = system.unique_name().context("agent has no system bus name")?;
        let record = op_linux_desktop::connector::consent_record(sender, level)?;
        connector.set_consent(level.name(), record).await?;
        if level == Level::Off {
            return Ok(());
        }
        loop {
            let alive = tokio::select! {
                alive = watch.changed() => alive,
                // The connector ended the handoff: a disable it learned of,
                // or a lost channel. Ask again; nothing carries over.
                _ = ended.next() => break,
            };
            if alive && watch.read().await.and_then(|facts| facts.require_owner(uid)).is_ok() {
                continue;
            }
            let _ = connector.withdraw().await;
            if let Some((_, watching)) = &association {
                watching.abort();
            }
            if !alive {
                bail!("login1 evidence for this session is gone");
            }
            break;
        }
    }
}

/// Wait until this session is the owner's active, unlocked seat session.
async fn current(watch: &mut SessionWatch, uid: u32) -> Result<SessionFacts> {
    loop {
        let facts = watch.read().await?;
        if facts.require_owner(uid).is_ok() {
            return Ok(facts);
        }
        ensure!(watch.changed().await, "login1 evidence for this session is gone");
    }
}

/// The owner's choice, off unless they pick otherwise. The dialog runs
/// without the agent group, so nothing it loads can speak as the agent.
async fn ask(identity: &str, seat: &str) -> Result<Level> {
    // SAFETY: getgid has no preconditions.
    let gid = unsafe { libc::getgid() };
    let text = format!(
        "Let {identity} use apps in this desktop session on {seat}?\n\
         It ends when you lock the screen, log out or switch users."
    );
    let mut command = tokio::process::Command::new(ZENITY);
    command
        .args(["--list", "--radiolist", "--no-markup", "--title", "3tched desktop access", "--text"])
        .arg(text)
        .args(["--column", "", "--column", "Access", "TRUE", "Off", "FALSE", "Inspect apps", "FALSE", "Control apps"])
        .env_remove("GTK_MODULES")
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    // SAFETY: setresgid is async-signal-safe and touches only this child.
    unsafe {
        command.pre_exec(move || {
            if libc::setresgid(gid, gid, gid) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
        });
    }
    let output = command.output().await.context("the consent dialog is unavailable")?;
    if !output.status.success() {
        return Ok(Level::Off);
    }
    Ok(match String::from_utf8_lossy(&output.stdout).trim() {
        "Inspect apps" => Level::Inspect,
        "Control apps" => Level::Control,
        _ => Level::Off,
    })
}
