//! Unprivileged native viewer. No private-key access or network client here.
#[path = "gnoppix/display.rs"]
mod display;
#[path = "gnoppix/window.rs"]
mod window;

use anyhow::{Context, Result, ensure};
use op_linux_desktop::mount::desktop;
use std::{io::Read, process::ExitCode, time::Duration};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until, timeout};
use uuid::Uuid;
use window::{Event, Window};

// Only fixed, locally defined status text may reach the launcher.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Failure(&'static str);

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Errors from the transport, SDL and the pipe may contain private data.
            let reason = error.downcast_ref::<Failure>().map_or(
                "Desktop unavailable. Check sign-in, the identity mount and desktop permissions.",
                |failure| failure.0,
            );
            eprintln!("Gnoppix desktop: {reason}");
            if !std::io::IsTerminal::is_terminal(&std::io::stderr()) {
                let _ = std::process::Command::new("notify-send")
                    .args(["-u", "critical", "Gnoppix desktop", reason]).status();
            }
            ExitCode::FAILURE
        }
    }
}

/// The launcher writes one canonical UUID and a newline, never an assertion.
/// Keep blocking stdin off the SDL thread, including during a slow Decoy login.
async fn sign_in() -> Result<Uuid> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new().name("desktop-sign-in".into()).spawn(move || {
        let mut line = [0; 37];
        if std::io::stdin().read_exact(&mut line).is_ok() { let _ = tx.send(line); }
    })?;
    let line = timeout(Duration::from_secs(42), rx).await??;
    ensure!(line[36] == b'\n');
    let expected = Uuid::parse_str(std::str::from_utf8(&line[..36])?)?;
    ensure!(!expected.is_nil());
    Ok(expected)
}

async fn run() -> Result<()> {
    desktop::viewer_uid()?;
    let mut window = Window::new()?;
    let mut events = interval(Duration::from_millis(8));
    events.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let login = sign_in();
    tokio::pin!(login);
    let session = loop {
        tokio::select! {
            result = &mut login => break result?,
            _ = events.tick() => if closing(&window) { return Ok(()); },
        }
    };
    window.title(c"Gnoppix - Verifying identity mount");
    let open_deadline = Instant::now() + Duration::from_secs(30);
    let opening = tokio::time::timeout_at(open_deadline, desktop::connect(session));
    tokio::pin!(opening);
    let socket = loop {
        tokio::select! {
            result = &mut opening => break result??,
            _ = events.tick() => if closing(&window) { return Ok(()); },
        }
    };
    window.title(c"Gnoppix - Connecting");
    let (mut reader, mut writer) = socket.into_split();
    let mut display = display::Display::new(open_deadline);
    let mut packet = Vec::new();
    loop {
        // Keep the read future alive across event processing. Cancelling a
        // partial read_exact would lose the framing of subsequent records.
        {
            let incoming = desktop::read_record(&mut reader, desktop::MAX_DISPLAY, &mut packet);
            tokio::pin!(incoming);
            loop {
                tokio::select! {
                    biased;
                    _ = sleep_until(display.deadline()) => anyhow::bail!("desktop deadline expired"),
                    _ = events.tick() => {
                        // Motion is replaceable; never move it across a key,
                        // click, release or focus transition. Bound each turn
                        // so queued local events cannot starve the door.
                        let mut motion = None;
                        for _ in 0..12 {
                            let Some(event) = window.poll() else { break; };
                            if matches!(event, Event::Move(..)) {
                                motion = Some(event);
                                continue;
                            }
                            if let Some(previous) = motion.take() {
                                display.event(previous, &mut window, &mut writer).await?;
                            }
                            if !display.event(event, &mut window, &mut writer).await? { return Ok(()); }
                        }
                        if let Some(last) = motion {
                            display.event(last, &mut window, &mut writer).await?;
                        }
                    }
                    result = &mut incoming => {
                        result.context("desktop channel closed")?;
                        break;
                    }
                }
            }
        }
        if !display.receive(&packet, &mut window, &mut writer).await? { return Ok(()); }
    }
}

fn closing(window: &Window) -> bool {
    while let Some(event) = window.poll() {
        if matches!(event, Event::Quit) { return true; }
    }
    false
}
