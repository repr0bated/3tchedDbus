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
use op_linux_desktop::session::{SYSTEM_BUS, SessionFacts, SessionWatch};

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
    loop {
        let facts = current(&mut watch, uid).await?;
        let identity = connector.identity().await.context("the desktop connector is not running")?;
        let level = ask(&identity, &facts.seat).await?;
        // The choice lands only while the session is still the owner's.
        if watch.read().await.and_then(|facts| facts.require_owner(uid)).is_err() {
            continue;
        }
        // Only an end after this choice counts.
        while let Some(Some(_)) = ended.next().now_or_never() {}
        connector.set_consent(level.name()).await?;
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
