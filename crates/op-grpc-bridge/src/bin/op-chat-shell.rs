//! `op-chat-shell`: the shell ZeroClaw's chat agents run (`[runtime] shell`).
//!
//! ZeroClaw invokes `op-chat-shell -c <command>` with `ZEROCLAW_SESSION_ID`
//! set to the gateway session. This program runs nothing itself. It hands
//! the session and the command to the bridge's chat shell socket, where the
//! command takes the identity tool path: JEV admits or refuses it and the
//! execution tracker runs it in the identity's own guest under the chat
//! turn's operation. What comes back is printed as the command's output, and
//! its exit status is this program's. A command that is not run exits 126.
//!
//! The control-plane chatbot keeps its root shell (owner, 2026-12-18): for
//! its turns the bridge answers `own_shell`, and this program replaces
//! itself with `/bin/sh -c <command>`.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::process::ExitCode;
use std::time::Duration;

const DEFAULT_SOCKET: &str = "/run/opdbus/chat-shell.sock";
const SESSION_ENV: &str = "ZEROCLAW_SESSION_ID";
const OWN_SHELL: &str = "/bin/sh";
const NOT_RUN: u8 = 126;
/// The tracked exec has its own bound; this only stops a reply that never comes.
const REPLY_WAIT: Duration = Duration::from_secs(30 * 60);
/// Exec output is bounded at 1 MiB per stream; JSON escaping can double it.
const MAX_REPLY: u64 = 8 * 1024 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match args.as_slice() {
        [flag, command] if flag == "-c" => command.clone(),
        _ => return not_run("usage: op-chat-shell -c <command>"),
    };
    let Ok(session) = std::env::var(SESSION_ENV) else {
        return not_run("no chat session: a shell command runs only inside a chat turn");
    };
    let socket = std::env::var("OP_CHAT_SHELL_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET.into());
    match ask(&socket, &session, &command) {
        Ok(reply) if reply.get("own_shell").and_then(serde_json::Value::as_bool) == Some(true) => {
            let error = std::process::Command::new(OWN_SHELL).arg("-c").arg(&command).exec();
            not_run(&format!("{OWN_SHELL}: {error}"))
        }
        Ok(reply) => print_reply(&reply),
        Err(reason) => not_run(&reason),
    }
}

fn ask(socket: &str, session: &str, command: &str) -> Result<serde_json::Value, String> {
    let mut stream =
        UnixStream::connect(socket).map_err(|_| "the chat shell is not reachable".to_owned())?;
    stream
        .set_read_timeout(Some(REPLY_WAIT))
        .map_err(|error| error.to_string())?;
    let mut request = serde_json::to_vec(&serde_json::json!({
        "session": session,
        "command": command,
    }))
    .map_err(|error| error.to_string())?;
    request.push(b'\n');
    stream
        .write_all(&request)
        .map_err(|_| "the chat shell closed before the command was sent".to_owned())?;
    let mut line = String::new();
    std::io::Read::take(BufReader::new(stream), MAX_REPLY)
        .read_line(&mut line)
        .map_err(|_| "no answer from the chat shell; the outcome is unknown".to_owned())?;
    serde_json::from_str(&line).map_err(|_| "the chat shell answer is unreadable".to_owned())
}

fn print_reply(reply: &serde_json::Value) -> ExitCode {
    let text = |key: &str| reply.get(key).and_then(serde_json::Value::as_str).unwrap_or("");
    let _ = std::io::stdout().write_all(text("stdout").as_bytes());
    let _ = std::io::stderr().write_all(text("stderr").as_bytes());
    let code = reply
        .get("exit_code")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(i64::from(NOT_RUN));
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(NOT_RUN))
}

fn not_run(reason: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "not run: {reason}");
    ExitCode::from(NOT_RUN)
}
