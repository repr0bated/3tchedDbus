//! The chat agents' shell, redirected to the tracker.
//!
//! ZeroClaw's shell tool runs `<runtime.shell> -c <command>` with
//! `ZEROCLAW_SESSION_ID` set to the gateway session key. `runtime.shell` is
//! `op-chat-shell` (`src/bin/op-chat-shell.rs`), which runs nothing itself:
//! it sends the session and the command here, over a root-only socket, and
//! prints what comes back. Here the command takes the identity tool path
//! (`identity_mcp::shell_command`): the session names the running chat turn,
//! JEV admits or refuses the command, the execution tracker runs it in the
//! identity's own guest under the turn's operation, and the result is drawn
//! on the turn and returned as the command's output.
//!
//! The control-plane chatbot is the one exception: it keeps its own root
//! shell (owner, 2026-12-18), so for its turns the reply says `own_shell`
//! and `op-chat-shell` runs the command itself with `/bin/sh`.
//!
//! One JSON line each way: `{"session","command"}` in,
//! `{"exit_code","stdout","stderr"}` (and `"own_shell": true` for the
//! control plane) out. A command with no running turn, from a non-root
//! peer, or refused on the way is not run.

use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use op_plugins::state_plugins::identity_sled::ExecuteInOwnedContainerOutput;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use crate::runtime::Runtime;

const DEFAULT_SOCKET: &str = "/run/opdbus/chat-shell.sock";
/// A request is one command (16 KiB on the exec path) and a session key.
const MAX_REQUEST: u64 = 64 * 1024;
/// Exit status of a command that was not run (`sh`: cannot execute).
pub(crate) const NOT_RUN: i64 = 126;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShellRequest {
    session: String,
    command: String,
}

/// What the agent's shell tool reads as the command's output.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ShellReply {
    pub(crate) exit_code: i64,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    /// The control-plane chatbot's turn: `op-chat-shell` runs the command
    /// in its own root shell instead of printing this reply.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) own_shell: bool,
}

impl ShellReply {
    /// Not run: the reason is the command's error output.
    pub(crate) fn refused(reason: &str) -> Self {
        Self {
            exit_code: NOT_RUN,
            stdout: String::new(),
            stderr: format!("not run: {reason}\n"),
            own_shell: false,
        }
    }

    /// The control-plane chatbot keeps its root shell: nothing ran here,
    /// and `op-chat-shell` runs the command itself.
    pub(crate) fn own_shell() -> Self {
        Self {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            own_shell: true,
        }
    }

    /// Run by the tracker in the identity's own guest. A truncated stream
    /// says so at its end.
    pub(crate) fn ran(output: ExecuteInOwnedContainerOutput) -> Self {
        let mut stdout = output.stdout;
        let mut stderr = output.stderr;
        if output.stdout_truncated {
            stdout.push_str(&format!("\n[output cut at its bound; {} bytes in all]\n", output.stdout_bytes));
        }
        if output.stderr_truncated {
            stderr.push_str(&format!("\n[error output cut at its bound; {} bytes in all]\n", output.stderr_bytes));
        }
        Self {
            exit_code: output.exit_code,
            stdout,
            stderr,
            own_shell: false,
        }
    }
}

/// The gateway session key ZeroClaw passes (`gw_<session>`) back to the
/// session id the turn was bound with.
fn turn_session(key: &str) -> &str {
    key.strip_prefix("gw_").unwrap_or(key)
}

fn socket_path() -> Result<PathBuf> {
    let raw = crate::container_ui::setting("OP_CHAT_SHELL_SOCKET")?
        .unwrap_or_else(|| DEFAULT_SOCKET.to_owned());
    let path = PathBuf::from(raw);
    ensure!(path.is_absolute(), "OP_CHAT_SHELL_SOCKET is not an absolute path");
    Ok(path)
}

/// Bind the root-only socket and serve until `stop` flips.
pub(crate) async fn serve(runtime: Runtime, mut stop: watch::Receiver<bool>) -> Result<()> {
    let path = socket_path()?;
    let listener = bind(&path)?;
    tracing::info!(path = %path.display(), "chat shell listening");
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(%error, "chat shell accept failed");
                        continue;
                    }
                };
                let runtime = runtime.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle(&runtime, stream).await {
                        tracing::debug!(error = %format!("{error:#}"), "chat shell request ended");
                    }
                });
            }
        }
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

/// A socket left by an earlier bridge is replaced; any other file is not.
fn bind(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create {}", parent.display()))?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(meta.file_type().is_socket(), "{} exists and is not a socket", path.display());
            std::fs::remove_file(path).with_context(|| format!("remove stale {}", path.display()))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("bind chat shell {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restrict chat shell {}", path.display()))?;
    Ok(listener)
}

async fn handle(runtime: &Runtime, stream: UnixStream) -> Result<()> {
    // The gateway runs as root; nothing else may ask for a command.
    let peer = stream.peer_cred().context("chat shell peer credentials")?;
    let (read, mut write) = stream.into_split();
    let reply = if peer.uid() != 0 {
        ShellReply::refused("the chat shell answers the gateway only")
    } else {
        let mut line = String::new();
        BufReader::new(read.take(MAX_REQUEST))
            .read_line(&mut line)
            .await
            .context("read chat shell request")?;
        match serde_json::from_str::<ShellRequest>(&line) {
            Ok(request) => {
                crate::identity_mcp::shell_command(
                    runtime,
                    turn_session(&request.session),
                    &request.command,
                )
                .await
            }
            Err(_) => ShellReply::refused("the request is not one session and one command"),
        }
    };
    let mut out = serde_json::to_vec(&reply).context("encode chat shell reply")?;
    out.push(b'\n');
    write.write_all(&out).await.context("write chat shell reply")?;
    write.shutdown().await.ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gateway_key_names_the_turn_session() {
        assert_eq!(turn_session("gw_op-1234"), "op-1234");
        assert_eq!(turn_session("op-1234"), "op-1234");
    }

    #[test]
    fn a_refusal_is_not_run() {
        let reply = ShellReply::refused("no running chat turn for this session");
        assert_eq!(reply.exit_code, NOT_RUN);
        assert!(reply.stdout.is_empty());
        assert_eq!(reply.stderr, "not run: no running chat turn for this session\n");
        let encoded = serde_json::to_value(&reply).unwrap();
        assert!(encoded.get("own_shell").is_none());
    }

    #[test]
    fn the_control_plane_keeps_its_own_shell() {
        let encoded = serde_json::to_value(ShellReply::own_shell()).unwrap();
        assert_eq!(encoded["own_shell"], true);
    }

    #[test]
    fn a_cut_stream_says_so() {
        let reply = ShellReply::ran(ExecuteInOwnedContainerOutput {
            operation_id: "o".into(),
            session_id: "s".into(),
            native_uuid: "n".into(),
            exit_code: 0,
            stdout: "abc".into(),
            stderr: String::new(),
            stdout_bytes: 2_000_000,
            stderr_bytes: 0,
            stdout_truncated: true,
            stderr_truncated: false,
            replayed: false,
        });
        assert!(reply.stdout.starts_with("abc\n[output cut"));
        assert!(reply.stderr.is_empty());
    }
}
