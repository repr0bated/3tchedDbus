//! One build at a time across every agent, and no release that leaves out
//! work another agent has already pushed.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::json;
use tokio::process::Command;

use crate::{proto, relay};

async fn git(args: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .args(args)
        .output()
        .await
        .context("git did not start")
}

async fn text(args: &[&str]) -> Result<String> {
    let output = git(args).await?;
    if !output.status.success() {
        bail!("git {} failed", args.join(" "));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Refuse a release whose tree lacks commits that are on origin/dev.
async fn holds_all_pushed_work() -> Result<()> {
    let helper = "credential.helper=!gh auth git-credential";
    text(&["-c", helper, "fetch", "--quiet", "origin", "dev"]).await?;
    let missing = text(&["log", "--oneline", "HEAD..FETCH_HEAD"]).await?;
    if !missing.is_empty() {
        bail!("this tree lacks commits already on origin/dev; pull first:\n{missing}");
    }
    Ok(())
}

/// Builds started outside the line still use the one compiler.
pub fn compiler_busy() -> bool {
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            std::fs::read_to_string(entry.path().join("comm"))
                .is_ok_and(|name| matches!(name.trim(), "cargo" | "rustc"))
        })
}

/// Cargo's output, passed on unchanged while its warnings are noted.
async fn pass_on(
    from: impl tokio::io::AsyncRead + Unpin,
    mut to: impl tokio::io::AsyncWrite + Unpin,
) -> BTreeSet<String> {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
    let mut from = tokio::io::BufReader::new(from);
    let (mut found, mut pending, mut line) = (BTreeSet::new(), None, Vec::new());
    while from
        .read_until(b'\n', &mut line)
        .await
        .is_ok_and(|read| read > 0)
    {
        let _ = to.write_all(&line).await;
        let _ = to.flush().await;
        let text = String::from_utf8_lossy(&line);
        // Only the headline and place of a warning; never the source shown.
        if text.starts_with("warning") {
            pending = Some(text.trim_end().to_owned());
        } else if let Some(place) = text.trim_start().strip_prefix("--> ")
            && let Some(warning) = pending.take()
            && found.len() < 500
        {
            found.insert(format!("{} {warning}", place.trim_end()));
        }
        line.clear();
    }
    found
}

pub async fn run(
    socket: &Path,
    from: &str,
    release: bool,
    lint: bool,
    command: &[String],
) -> Result<()> {
    if release {
        holds_all_pushed_work().await?;
    }
    let head = text(&["rev-parse", "HEAD"]).await.unwrap_or_default();
    let short = head.get(..8).unwrap_or("no commit");
    // The program and its first word only: arguments can hold private values.
    let program = Path::new(&command[0])
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let verb = command
        .get(1)
        .filter(|word| !word.starts_with(['-', '+']))
        .cloned();
    let what = format!(
        "{} {program} {} at {short}",
        if release {
            "release"
        } else if lint {
            "lint"
        } else {
            "build"
        },
        verb.unwrap_or_default()
    );
    let mut names = vec![if lint { "lint" } else { "build" }.to_owned(), what.clone()];
    if release {
        names.push(head.clone());
    }
    let mut client = crate::connect(socket).await?;
    let mut turns = client
        .subscribe_signals(proto::SubscribeSignalsRequest {
            plugin_id: relay::PLUGIN.into(),
            object_path: from.into(),
            signal_names: names,
        })
        .await?
        .into_inner();
    loop {
        let signal = turns
            .message()
            .await?
            .context("the relay closed the build line")?;
        let place = signal
            .arguments
            .first()
            .map(relay::from_proto)
            .unwrap_or_default();
        if place["turn"] != true {
            match place["holder"].as_str() {
                Some(holder) => eprintln!(
                    "waiting: {holder} is on {}",
                    place["what"].as_str().unwrap_or_default()
                ),
                None => eprintln!("waiting for idle time"),
            }
            continue;
        }
        let done = place["released"].as_str().unwrap_or_default();
        if release
            && !done.is_empty()
            && text(&["status", "--porcelain"]).await?.is_empty()
            && git(&["merge-base", "--is-ancestor", &head, done])
                .await?
                .status
                .success()
        {
            println!(
                "{short} is already in the release {} just made",
                place["released_by"]
            );
            return Ok(());
        }
        break;
    }
    if compiler_busy() {
        eprintln!("your turn; waiting for a build started outside the line");
        while compiler_busy() {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }
    if release {
        // Someone may have pushed while this one waited.
        holds_all_pushed_work().await?;
    }
    let mut command_line = Command::new(&command[0]);
    command_line
        .args(&command[1..])
        // dev-release.sh joins the line unless it already has its turn. Without
        // this it would queue behind the very command that is running it.
        .env("OP_BUILD_TURN", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if lint {
        // Its own group, so that all of it can be stopped at once.
        command_line.process_group(0);
    }
    let mut child = command_line
        .spawn()
        .context("the build command did not start")?;
    let group = child.id().unwrap_or_default();
    let output = child.stdout.take().context("no build output")?;
    let errors = child.stderr.take().context("no build output")?;
    let reading = async {
        tokio::join!(
            pass_on(output, tokio::io::stdout()),
            pass_on(errors, tokio::io::stderr())
        )
    };
    let mut reading = std::pin::pin!(reading);
    let ((mut warnings, more), status) = loop {
        tokio::select! {
            found = &mut reading => break (found, child.wait().await?),
            signal = turns.message(), if lint => {
                let stop = signal.ok().flatten()
                    .and_then(|signal| signal.arguments.first().map(relay::from_proto))
                    .is_none_or(|event| event["stop"] == true);
                if stop && group != 0 {
                    let target = format!("-{group}");
                    let _ = Command::new("kill").args(["-TERM", "--", &target]).status().await;
                    let _ = child.wait().await;
                    eprintln!("stopped: a build needs the compiler; run this again later");
                    std::process::exit(75);
                }
            }
        }
    };
    warnings.extend(more);
    let report = json!({"id": from, "ok": status.success(), "warnings": warnings});
    if let Err(error) = crate::call(&mut client, "built", report).await {
        eprintln!("the build ended but the relay was not told: {error:#}");
    }
    std::process::exit(status.code().unwrap_or(1));
}
