//! The orchestrator's base Zerolang step, which picks the worker for a job.
//!
//! The step is a pure function over fixed buffers with no input or output of
//! its own. It runs in Zerolang's isolated guest, never in this process. The
//! relay offers only workers that qualify and checks that the answer is one of
//! them. The byte positions are those of `op-agents/src/step.rs`; the pinned
//! digest refuses any other step.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};

const STEP_HEX: &str = include_str!("../../op-agents/steps/base/source.hex");
/// The reviewed base step and the pinned Zerolang 0.18.2 guest.
const STEP_SHA256: &str = "f98330b6813280a17265d7b88152902c36f857defb6ac37e32c90ace01d41d04";
const GUEST_SHA256: &str = "ad9ccb6bddcb857f0c5d0d1473ef13753ea3b74256797c974ee642a56fad267d";

pub const STATE: usize = 16 * 1024;
const ACTIONS: usize = 4096;
const MESSAGE: usize = 1024;
const FACTS: usize = 32 * 1024;
const TOTAL: usize = STATE + ACTIONS + STATE + MESSAGE + FACTS;
const MAX_FACTS: usize = 256;
/// Where the guest maps its input; the buffer is aligned to the region's end.
const GUEST_INPUT: usize = 0x2000_1000;
const TIMEOUT_MS: u64 = 2_000;

const REQUEST: u16 = 1;
const FACT_AGENT: u16 = 1;
const FACT_COMPONENT: u16 = 9;
const ALLOWED: u16 = 1 << 1;
const ACTION_ASK: u16 = 3;
const ACTION_REVIEW: u16 = 12;

fn put(buffer: &mut [u8], at: usize, bytes: &[u8]) {
    buffer[at..at + bytes.len()].copy_from_slice(bytes);
}

/// The step studies before its first answer; the relay has nothing to study.
pub fn fresh_state() -> Vec<u8> {
    let mut state = vec![0; STATE];
    put(&mut state, 0, &1u16.to_le_bytes());
    put(&mut state, 4, &1u32.to_le_bytes());
    state
}

/// Private to this account and removed when the run ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(base: &Path) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt as _;
        let path = base.join(format!("step-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Offer `count` workers, best first. Returns the chosen one, or none when the
/// step finds no worker, and the step's next state. One caller at a time.
pub async fn choose(dir: &Path, state: &[u8], count: usize) -> Result<(Option<usize>, Vec<u8>)> {
    ensure!(state.len() == STATE, "step state has the wrong length");
    let count = count.min(MAX_FACTS - 1);
    let mut buffer = vec![0u8; TOTAL];
    put(&mut buffer, STATE + ACTIONS, state);
    let message = STATE + ACTIONS + STATE;
    put(&mut buffer, message, &1u16.to_le_bytes());
    put(&mut buffer, message + 2, &REQUEST.to_le_bytes());
    put(&mut buffer, message + 12, &1u32.to_le_bytes());
    let facts = message + MESSAGE;
    put(&mut buffer, facts, &1u16.to_le_bytes());
    put(&mut buffer, facts + 2, &(count as u16 + 1).to_le_bytes());
    // First the job, which the relay does not own; then each worker.
    for entry in 0..=count {
        let at = facts + 128 + entry * 64;
        let (kind, flags) = if entry == 0 {
            (FACT_COMPONENT, 0)
        } else {
            (FACT_AGENT, ALLOWED)
        };
        put(&mut buffer, at, &kind.to_le_bytes());
        put(&mut buffer, at + 2, &flags.to_le_bytes());
        put(&mut buffer, at + 4, &(entry as u32 + 1).to_le_bytes());
    }
    let output = run(dir, &buffer).await?;
    let next = output[..STATE].to_vec();
    ensure!(
        next[..2] == 1u16.to_le_bytes(),
        "the step returned a broken state"
    );
    let action = &output[STATE..STATE + 64];
    match u16::from_le_bytes([action[0], action[1]]) {
        ACTION_ASK => {
            let handle = u32::from_le_bytes([action[4], action[5], action[6], action[7]]) as usize;
            let index = handle.checked_sub(2).filter(|index| *index < count);
            Ok((
                Some(index.context("the step named a worker it was not offered")?),
                next,
            ))
        }
        ACTION_REVIEW => Ok((None, next)),
        other => bail!("the step answered with action {other}"),
    }
}

async fn digest(path: &Path) -> Result<String> {
    let output = tokio::process::Command::new("/usr/bin/sha256sum")
        .arg(path)
        .output()
        .await?;
    ensure!(output.status.success(), "cannot read {}", path.display());
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_start_matches('\\')
        .to_owned())
}

async fn run(dir: &Path, buffer: &[u8]) -> Result<Vec<u8>> {
    let guest = std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".zerolang/bin/guest-exec"))
        .context("HOME is not set")?;
    ensure!(
        digest(&guest).await? == GUEST_SHA256,
        "the Zerolang guest is not the pinned one"
    );
    let code: Vec<u8> = STEP_HEX
        .split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16))
        .collect::<Result<_, _>>()?;
    let scratch = Scratch::new(dir)?;
    let (code_path, input, output) = (
        scratch.0.join("step.bin"),
        scratch.0.join("in.bin"),
        scratch.0.join("out.bin"),
    );
    std::fs::write(&code_path, code)?;
    ensure!(
        digest(&code_path).await? == STEP_SHA256,
        "the step is not the reviewed one"
    );
    std::fs::write(&input, buffer)?;
    let out_state = GUEST_INPUT + buffer.len().next_multiple_of(4096) - buffer.len();
    let (out_actions, state) = (out_state + STATE, out_state + STATE + ACTIONS);
    let (message, facts) = (state + STATE, state + STATE + MESSAGE);
    let mut command = tokio::process::Command::new(guest);
    command
        .env_clear()
        .current_dir(&scratch.0)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .arg("--code")
        .arg(&code_path)
        .arg("--regs")
        .arg(format!(
            "rdi={out_state:#x},rsi={out_actions:#x},rdx={state:#x},rcx={message:#x},r8={facts:#x}"
        ))
        .args([
            "--max-input",
            &buffer.len().to_string(),
            "--rw-input",
            "--dump-input",
        ])
        .arg(&output)
        .arg("--stdin")
        .arg(&input)
        .args([
            "--timeout-ms",
            &TIMEOUT_MS.to_string(),
            "--cpu-ms",
            &TIMEOUT_MS.to_string(),
        ])
        .args(["--rss-bytes", "67108864", "--stack-bytes", "262144"])
        .args(["--stdout-cap", "4096", "--stderr-cap", "4096"]);
    let finished =
        tokio::time::timeout(Duration::from_millis(TIMEOUT_MS + 1_000), command.output())
            .await
            .context("the step timed out")?
            .context("the Zerolang guest did not start")?;
    let receipt: serde_json::Value =
        serde_json::from_slice(&finished.stdout).context("the guest gave no receipt")?;
    ensure!(
        receipt["ok"] == true && receipt["outcome"] == "returned" && receipt["result"] == "0x0",
        "the step did not finish"
    );
    let output = std::fs::read(&output)?;
    ensure!(output.len() == TOTAL, "step output has the wrong length");
    Ok(output)
}
