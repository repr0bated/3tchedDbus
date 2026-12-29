//! Pinned, isolated launcher for Zerolang agent steps.
//!
//! Step bytes are never loaded into the bridge as executable code and never
//! started as a native program. Every run crosses the pinned `guest-exec`
//! helper with fixed arguments, a private buffer file, an unprivileged guest
//! user, an empty environment and hard time/memory/output limits.
use crate::runtime::{Runtime, RuntimeError};
use anyhow::{Context, Result, anyhow, ensure};
use op_agents::agent::step_key;
use op_agents::step::{
    ACTION_BYTES, FACTS_BYTES, MAX_FACT_ENTRIES, MESSAGE_BYTES, OUT_ACTIONS_BYTES, STATE_BYTES,
    STEP_FORM_VERSION,
};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

/// Resolve against the running executable, never a mutable "current" symlink
/// or a developer account's home. Rollback selects the old tools atomically.
fn release_tools() -> PathBuf {
    std::env::current_exe()
        .map(|path| path.with_file_name("agent-tools"))
        .unwrap_or_default()
}
pub const ZERO_VERSION: &str = "0.18.2";
pub const ZERO_SHA256: &str =
    "adcc07325ce762a45d3f6f5f8b1c156a964884b7fab65f35f2f23bef5dfc4f84";
pub const GUEST_EXEC_SHA256: &str =
    "ad9ccb6bddcb857f0c5d0d1473ef13753ea3b74256797c974ee642a56fad267d";

/// Unprivileged launcher identity; guest-exec provides the isolation boundary.
pub const STEP_GUEST_USER: &str = "nobody";

/// The built-in steps are the only paths admitted without prior gate records.
pub const BASE_STEP_HEX: &str =
    include_str!("../../op-agents/steps/base/source.hex");
/// SHA-256 of the decoded base step bytes. Kept in sync by the controller's
/// gate and verified before every base-step launch.
pub const BASE_STEP_DIGEST: &str =
    "2c0393b3cb444a5aa3f6cf6cc98538cbd0d628abba4bbfb3c046b30ca636b621";

/// The search agent's first step (`steps/search/intent.md`).
pub const SEARCH_STEP_HEX: &str =
    include_str!("../../op-agents/steps/search/source.hex");
pub const SEARCH_STEP_DIGEST: &str =
    "395b0d5ef3dc0c44ca6ac7fbdb0824aa565837a7cd829fe36a976e6fa2e06211";

pub const STEP_CONTRACT: &str =
    include_str!("../../op-agents/steps/base/contract.json");

/// Total length of the single private input buffer file:
/// out_state (16 KiB) | out_actions (4 KiB) | state (16 KiB) |
/// message (1 KiB) | facts (32 KiB).
pub const STEP_BUFFER_BYTES: usize =
    STATE_BYTES + OUT_ACTIONS_BYTES + STATE_BYTES + MESSAGE_BYTES + FACTS_BYTES;
const GUEST_INPUT_BASE: u64 = 0x2000_1000;
const PAGE_BYTES: u64 = 4096;
const GUEST_RSS_BYTES: usize = 64 * 1024 * 1024;
const GUEST_STACK_BYTES: usize = 256 * 1024;
const GUEST_OUTPUT_CAP: usize = 4096;
const MAX_STEP_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferOffsets {
    pub out_state: u64,
    pub out_actions: u64,
    pub state: u64,
    pub message: u64,
    pub facts: u64,
}

impl BufferOffsets {
    /// `guest-exec` maps one page-rounded input region at a fixed base and
    /// right-aligns the input bytes to its end. The host mirrors that exact
    /// arithmetic instead of guessing addresses.
    pub fn for_input_len(input_len: usize) -> Result<Self> {
        ensure!(
            input_len == STEP_BUFFER_BYTES,
            "step buffer length differs from the fixed form"
        );
        let base = input_base(input_len);
        let out_state = base;
        let out_actions = out_state + STATE_BYTES as u64;
        let state = out_actions + OUT_ACTIONS_BYTES as u64;
        let message = state + STATE_BYTES as u64;
        let facts = message + MESSAGE_BYTES as u64;
        ensure!(
            facts + FACTS_BYTES as u64 == base + input_len as u64,
            "step buffer offsets overflow"
        );
        Ok(Self {
            out_state,
            out_actions,
            state,
            message,
            facts,
        })
    }
}

#[derive(Debug, Clone)]
pub struct StepInputs {
    pub state: [u8; STATE_BYTES],
    pub message: [u8; MESSAGE_BYTES],
    pub facts: [u8; FACTS_BYTES],
}

impl StepInputs {
    pub fn encode_buffers(&self, offsets: BufferOffsets) -> [u8; STEP_BUFFER_BYTES] {
        let mut buf = [0u8; STEP_BUFFER_BYTES];
        let state_start = STATE_BYTES + OUT_ACTIONS_BYTES;
        debug_assert_eq!(offsets.state, offsets.out_state + state_start as u64);
        buf[state_start..state_start + STATE_BYTES].copy_from_slice(&self.state);
        let message_start = state_start + STATE_BYTES;
        buf[message_start..message_start + MESSAGE_BYTES].copy_from_slice(&self.message);
        let facts_start = message_start + MESSAGE_BYTES;
        buf[facts_start..facts_start + FACTS_BYTES].copy_from_slice(&self.facts);
        buf
    }

    pub fn decode_outputs(
        buffer: &[u8],
    ) -> Result<([u8; STATE_BYTES], [u8; OUT_ACTIONS_BYTES]), RuntimeError> {
        if buffer.len() != STEP_BUFFER_BYTES {
            return Err(RuntimeError::before_effect(anyhow!(
                "guest step output buffer has the wrong length"
            )));
        }
        let mut out_state = [0u8; STATE_BYTES];
        let mut out_actions = [0u8; OUT_ACTIONS_BYTES];
        out_state.copy_from_slice(&buffer[..STATE_BYTES]);
        out_actions.copy_from_slice(&buffer[STATE_BYTES..STATE_BYTES + OUT_ACTIONS_BYTES]);
        Ok((out_state, out_actions))
    }
}

fn input_base(len: usize) -> u64 {
    let len = len as u64;
    GUEST_INPUT_BASE + (len.next_multiple_of(PAGE_BYTES) - len)
}

/// Multi-buffer System V ABI: one writable output, then up to five inputs.
/// Only use a digest from a compiled-in pin or an admitted version record.
/// No addresses, command arguments or file names come from a candidate.
pub(crate) async fn run_pinned_leaf(
    source_hex: &str,
    expected_digest: &str,
    output_bytes: usize,
    inputs: &[&[u8]],
    timeout_ms: u64,
) -> Result<(u64, Vec<u8>), RuntimeError> {
    let launcher = StepLauncher::default();
    let size = inputs.iter().try_fold(output_bytes, |total, input| total.checked_add(input.len()));
    let Some(size) = size.filter(|size| *size <= launcher.max_input_bytes) else {
        return Err(RuntimeError::before_effect(anyhow!("leaf buffers exceed the step bound")));
    };
    if output_bytes == 0 || !(1..=5).contains(&inputs.len()) || inputs.iter().any(|b| b.is_empty())
        || source_hex.len() > 256 * 1024
        || !(1..=MAX_STEP_TIMEOUT_MS).contains(&timeout_ms)
    {
        return Err(RuntimeError::before_effect(anyhow!("invalid leaf buffer form or deadline")));
    }
    let (bytes, digest) = op_agents::step::step_source_digest(source_hex)
        .map_err(|error| RuntimeError::before_effect(anyhow!(error)))?;
    if digest != expected_digest {
        return Err(RuntimeError::before_effect(anyhow!("leaf differs from its admitted digest")));
    }
    let base = input_base(size);
    let mut buffer = Vec::with_capacity(size);
    buffer.resize(output_bytes, 0);
    let mut registers = format!("rdi={base:#x}");
    for (reg, input) in ["rsi", "rdx", "rcx", "r8", "r9"].into_iter().zip(inputs) {
        use std::fmt::Write as _;
        write!(registers, ",{reg}={:#x}", base + buffer.len() as u64).unwrap();
        buffer.extend_from_slice(input);
    }
    let (result, mut dump, _) = launcher.launch(&bytes, &buffer, registers, timeout_ms, false).await?;
    if dump[output_bytes..] != buffer[output_bytes..] {
        return Err(RuntimeError::before_effect(anyhow!("leaf overwrote an input buffer")));
    }
    dump.truncate(output_bytes);
    Ok((result, dump))
}

#[derive(Debug, Clone)]
pub struct StepLauncher {
    pub binary_dir: PathBuf,
    pub timeout_ms: u64,
    pub max_input_bytes: usize,
}

impl Default for StepLauncher {
    fn default() -> Self {
        Self {
            binary_dir: release_tools(),
            timeout_ms: 2_000,
            max_input_bytes: 128 * 1024,
        }
    }
}

impl StepLauncher {
    pub fn verify_toolchain(&self) -> Result<()> {
        let guest_exec = self.binary_dir.join("guest-exec");
        verify_pinned_binary(&guest_exec, GUEST_EXEC_SHA256)?;
        Ok(())
    }

    pub fn verify_gate_toolchain(&self) -> Result<()> {
        let zero = self.binary_dir.join("zero");
        verify_pinned_binary(&zero, ZERO_SHA256)?;
        verify_pinned_binary(&self.binary_dir.join("guest-exec"), GUEST_EXEC_SHA256)?;
        Ok(())
    }

    /// Run the guest over one fixed private buffer. The returned bytes are the
    /// modified input region (out_state followed by out_actions).
    pub async fn run(
        &self,
        source_bytes: &[u8],
        inputs: &StepInputs,
        timeout_ms: Option<u64>,
    ) -> Result<(u16, Vec<u8>), RuntimeError> {
        self.run_step(source_bytes, inputs, timeout_ms, false)
            .await
            .map(|(status, bytes, _)| (status, bytes))
    }

    pub(crate) async fn run_covered(
        &self,
        source_bytes: &[u8],
        inputs: &StepInputs,
        timeout_ms: Option<u64>,
    ) -> Result<(u16, Vec<u8>, Vec<u64>), RuntimeError> {
        self.run_step(source_bytes, inputs, timeout_ms, true).await
    }

    async fn run_step(
        &self,
        source_bytes: &[u8],
        inputs: &StepInputs,
        timeout_ms: Option<u64>,
        coverage: bool,
    ) -> Result<(u16, Vec<u8>, Vec<u64>), RuntimeError> {
        let offsets = BufferOffsets::for_input_len(STEP_BUFFER_BYTES)
            .map_err(RuntimeError::before_effect)?;
        let registers = format!(
            "rdi={:#x},rsi={:#x},rdx={:#x},rcx={:#x},r8={:#x}",
            offsets.out_state, offsets.out_actions, offsets.state, offsets.message, offsets.facts,
        );
        let buffer = inputs.encode_buffers(offsets);
        let (status, dumped, hits) = self.launch(
            source_bytes, &buffer, registers,
            timeout_ms.unwrap_or(self.timeout_ms).clamp(1, MAX_STEP_TIMEOUT_MS),
            coverage,
        ).await?;
        let read_start = STATE_BYTES + OUT_ACTIONS_BYTES;
        if dumped[read_start..] != buffer[read_start..] {
            return Err(RuntimeError::before_effect(anyhow!("step overwrote an input buffer")));
        }
        if status == u64::from(op_agents::step::STATUS_STATE_FORM_UNKNOWN) {
            return Err(RuntimeError::before_effect(anyhow!(
                "step reported state form unknown; message remains unread"
            )));
        }
        if status > u64::from(op_agents::step::STATUS_NEEDS_REVIEW) {
            return Err(RuntimeError::before_effect(anyhow!("step returned an unsupported status")));
        }
        Ok((status as u16, dumped, hits))
    }

    async fn launch(
        &self,
        source_bytes: &[u8],
        buffers: &[u8],
        registers: String,
        timeout_ms: u64,
        coverage: bool,
    ) -> Result<(u64, Vec<u8>, Vec<u64>), RuntimeError> {
        self.verify_toolchain().map_err(|error| {
            RuntimeError::unsupported_before_effect(format!("step toolchain refused: {error}"))
        })?;
        if source_bytes.is_empty() || source_bytes.len() > 64 * 1024 {
            return Err(RuntimeError::before_effect(anyhow!(
                "step code is empty or exceeds its bound"
            )));
        }
        let guest = guest_identity().map_err(|error| {
            RuntimeError::unsupported_before_effect(format!("guest identity unavailable: {error}"))
        })?;
        let dir = PrivateStepDir::create(guest.uid, guest.gid).map_err(|error| {
            RuntimeError::before_effect(anyhow!("step private directory: {error}"))
        })?;
        let code_path = dir.path().join("step.bin");
        let input_path = dir.path().join("input.bin");
        let output_path = dir.path().join("output.bin");
        write_private(&code_path, source_bytes, guest.uid, guest.gid).map_err(|error| {
            RuntimeError::before_effect(anyhow!("step code staging: {error}"))
        })?;
        write_private(&input_path, buffers, guest.uid, guest.gid).map_err(|error| {
            RuntimeError::before_effect(anyhow!("step input staging: {error}"))
        })?;
        let mut command = guest_command(&self.binary_dir, "guest-exec", &guest, dir.path());
        if coverage {
            command.args(["--coverage", "--max-coverage-steps", "1000000"]);
        }
        command
            .arg("--code")
            .arg(&code_path)
            .arg("--regs")
            .arg(registers)
            .arg("--max-input")
            .arg(buffers.len().to_string())
            .arg("--rw-input")
            .arg("--dump-input")
            .arg(&output_path)
            .arg("--stdin")
            .arg(&input_path)
            .arg("--timeout-ms")
            .arg(timeout_ms.to_string())
            .arg("--cpu-ms")
            .arg(timeout_ms.to_string())
            .arg("--rss-bytes")
            .arg(GUEST_RSS_BYTES.to_string())
            .arg("--stack-bytes")
            .arg(GUEST_STACK_BYTES.to_string())
            .arg("--stdout-cap")
            .arg(GUEST_OUTPUT_CAP.to_string())
            .arg("--stderr-cap")
            .arg(GUEST_OUTPUT_CAP.to_string());
        let output = tokio::time::timeout(
            Duration::from_millis(timeout_ms.saturating_add(1_000)),
            command.output(),
        )
        .await
        .map_err(|_| RuntimeError::before_effect(anyhow!("guest step timed out")))?
        .map_err(|error| RuntimeError::before_effect(anyhow!("guest step failed to start: {error}")))?;
        let receipt_cap = if coverage { 8 * 1024 * 1024 } else { 256 * 1024 };
        if !output.status.success() || output.stdout.len() > receipt_cap {
            return Err(RuntimeError::before_effect(anyhow!(
                "guest step failed or returned an oversized receipt"
            )));
        }
        let receipt: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| RuntimeError::before_effect(anyhow!("guest step returned no JSON receipt")))?;
        if receipt.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
            || receipt.get("outcome").and_then(serde_json::Value::as_str) != Some("returned")
            || receipt.get("exit").and_then(serde_json::Value::as_i64) != Some(0)
        {
            return Err(RuntimeError::before_effect(anyhow!(
                "guest step failed or timed out; message remains unread"
            )));
        }
        let status = receipt
            .get("result")
            .and_then(serde_json::Value::as_str)
            .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
            .ok_or_else(|| RuntimeError::before_effect(anyhow!("guest step returned no status")))?;
        let expected_input = format!("{:#x}", input_base(buffers.len()));
        if let Some(address) = receipt
            .get("addresses")
            .and_then(|a| a.get("input"))
            .and_then(serde_json::Value::as_str)
        {
            if address != expected_input {
                return Err(RuntimeError::before_effect(anyhow!(
                    "guest input address differs from the pinned layout"
                )));
            }
        }
        let dumped = read_bounded(&output_path, buffers.len()).map_err(|error| {
            RuntimeError::before_effect(anyhow!("guest step output unavailable: {error}"))
        })?;
        if dumped.len() != buffers.len() {
            return Err(RuntimeError::before_effect(anyhow!(
                "guest step output has the wrong length"
            )));
        }
        let mut hits = Vec::new();
        if coverage {
            let proof = &receipt["coverage"];
            let invalid = || RuntimeError::before_effect(anyhow!("guest coverage incomplete"));
            if proof["truncated"] != false || proof["saturated"] != false {
                return Err(invalid());
            }
            let rows = proof["insns"].as_array().ok_or_else(invalid)?;
            if rows.is_empty() || rows.len() > source_bytes.len() {
                return Err(invalid());
            }
            hits.reserve(rows.len());
            for row in rows {
                let offset = row[0].as_u64().ok_or_else(invalid)?;
                if offset >= source_bytes.len() as u64 || row[1].as_u64().is_none_or(|n| n == 0) {
                    return Err(invalid());
                }
                hits.push(offset);
            }
        }
        Ok((status, dumped, hits))
    }
}

pub struct AdmittedStepSource {
    pub source_hex: String,
    pub bytes: Vec<u8>,
    pub gate_passed: bool,
}

/// Built-in base and search steps have pinned digests. Other digests need a
/// committed `step:<digest>` record whose gate passed.
pub fn load_admitted_step(
    runtime: &Runtime,
    digest: &str,
) -> Result<AdmittedStepSource, RuntimeError> {
    op_agents::agent::validate_hex_digest(digest)
        .map_err(|error| RuntimeError::before_effect(anyhow!(error)))?;
    let builtin = match digest {
        BASE_STEP_DIGEST => Some(BASE_STEP_HEX),
        SEARCH_STEP_DIGEST => Some(SEARCH_STEP_HEX),
        _ => None,
    };
    if let Some(source) = builtin {
        let (bytes, actual) = op_agents::step::step_source_digest(source)
            .map_err(|error| RuntimeError::unsupported_before_effect(error.to_string()))?;
        if actual != digest {
            return Err(RuntimeError::unsupported_before_effect(
                "pinned step digest differs from its source",
            ));
        }
        return Ok(AdmittedStepSource {
            source_hex: source.to_owned(),
            bytes,
            gate_passed: true,
        });
    }
    let key = step_key(digest);
    let record = runtime
        .core()
        .agent_shared_get(&key)
        .map_err(|error| RuntimeError::before_effect(anyhow!(error)))?
        .ok_or_else(|| {
            RuntimeError::before_effect(anyhow!("step digest has no passed gate record"))
        })?;
    let value = &record.value;
    if value.get("digest").and_then(serde_json::Value::as_str) != Some(digest)
        || value.get("gate_passed").and_then(serde_json::Value::as_bool) != Some(true)
    {
        return Err(RuntimeError::before_effect(anyhow!(
            "step digest has no passed gate record"
        )));
    }
    let source_hex = value
        .get("source_hex")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| RuntimeError::before_effect(anyhow!("step record lacks its source")))?;
    let (bytes, actual) = op_agents::step::step_source_digest(source_hex)
        .map_err(|error| RuntimeError::before_effect(anyhow!(error)))?;
    if actual != digest {
        return Err(RuntimeError::before_effect(anyhow!(
            "step record source differs from its digest"
        )));
    }
    Ok(AdmittedStepSource {
        source_hex: source_hex.to_owned(),
        bytes,
        gate_passed: true,
    })
}

pub fn verify_pinned_binary(path: &Path, expected_sha256: &str) -> Result<()> {
    ensure!(
        path.is_absolute(),
        "pinned Zerolang path must be absolute"
    );
    let parent = std::fs::symlink_metadata(path.parent().context("missing tool directory")?)?;
    ensure!(parent.is_dir() && parent.uid() == 0 && parent.mode() & 0o022 == 0,
        "untrusted Zerolang release directory");
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("pinned Zerolang binary missing: {}", path.display()))?;
    ensure!(
        metadata.file_type().is_file() && !metadata.file_type().is_symlink(),
        "pinned Zerolang binary must be a regular file"
    );
    ensure!(
        metadata.uid() == 0 && metadata.permissions().mode() & 0o022 == 0,
        "pinned Zerolang binary must not be group- or world-writable"
    );
    ensure!(
        metadata.permissions().mode() & 0o111 != 0,
        "pinned Zerolang binary is not executable"
    );
    let mut file = File::open(path)
        .with_context(|| format!("pinned Zerolang binary unreadable: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    let actual: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    ensure!(
        actual == expected_sha256,
        "Zerolang toolchain digest mismatch"
    );
    Ok(())
}

struct GuestIdentity {
    uid: u32,
    gid: u32,
}

fn guest_identity() -> Result<GuestIdentity> {
    let user = nix::unistd::User::from_name(STEP_GUEST_USER)?
        .ok_or_else(|| anyhow!("dedicated guest user is absent"))?;
    ensure!(user.uid.as_raw() != 0 && user.gid.as_raw() != 0, "guest must be unprivileged");
    Ok(GuestIdentity {
        uid: user.uid.as_raw(),
        gid: user.gid.as_raw(),
    })
}

fn guest_command(tools: &Path, binary: &str, guest: &GuestIdentity, dir: &Path) -> Command {
    let mut cmd = Command::new(tools.join(binary));
    cmd.uid(guest.uid)
        .gid(guest.gid)
        .env_clear()
        .env("ZERO_CATALOG_DIR", tools.join("catalog"))
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // SAFETY: post-fork setup uses only syscalls; Command's uid switch
    // discards supplementary groups before these checks.
    unsafe {
        cmd.pre_exec(|| {
            if libc::getgroups(0, std::ptr::null_mut()) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) < 0
            {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            Ok(())
        });
    }
    cmd
}

struct PrivateStepDir {
    path: PathBuf,
}

impl PrivateStepDir {
    fn create(uid: u32, gid: u32) -> Result<Self> {
        let base = std::env::temp_dir();
        use std::os::unix::fs::DirBuilderExt;
        let path = base.join(format!("op-agents-step-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let dir = Self { path };
        nix::unistd::chown(dir.path(), Some(nix::unistd::Uid::from_raw(uid)), Some(nix::unistd::Gid::from_raw(gid)))?;
        Ok(dir)
    }
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateStepDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn write_private(path: &Path, bytes: &[u8], uid: u32, gid: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    // Ownership follows the inode we created, never a path that could have
    // been replaced in the guest-writable scratch directory.
    std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
    Ok(())
}

fn read_bounded(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file() && metadata.nlink() == 1, "step output is not a private file");
    ensure!(
        metadata.len() as usize <= maximum,
        "step output exceeds the fixed buffer bound"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= maximum, "step output grew past its bound");
    Ok(bytes)
}

/// Gate step 2: run pinned `zero fmt --check` and `zero lint` on candidate bytes.
pub async fn verify_format_and_lint(source_hex: &str) -> Result<(), String> {
    let launcher = StepLauncher::default();
    launcher
        .verify_gate_toolchain()
        .map_err(|error| format!("pinned toolchain refused: {error}"))?;
    let _ = op_agents::step::step_source_digest(source_hex).map_err(|error| error.to_string())?;
    let guest = guest_identity().map_err(|error| format!("guest identity unavailable: {error}"))?;
    let dir = PrivateStepDir::create(guest.uid, guest.gid)
        .map_err(|error| format!("step format directory: {error}"))?;
    let source_path = dir.path().join("candidate.hex");
    write_private(&source_path, source_hex.as_bytes(), guest.uid, guest.gid)
        .map_err(|error| format!("step format staging: {error}"))?;
    for arguments in [
        vec![
            "fmt".to_string(),
            "--file".to_string(),
            source_path.display().to_string(),
            "--check".to_string(),
        ],
        vec![
            "lint".to_string(),
            "--file".to_string(),
            source_path.display().to_string(),
        ],
    ] {
        let mut command = guest_command(&launcher.binary_dir, "zero", &guest, dir.path());
        command.args(&arguments);
        let output = tokio::time::timeout(Duration::from_secs(10), command.output())
            .await
            .map_err(|_| "zero fmt/lint subprocess timed out".to_string())?
            .map_err(|error| format!("zero fmt/lint subprocess failed: {error}"))?;
        if !output.status.success() {
            let mut detail = String::from_utf8_lossy(&output.stdout).into_owned();
            if detail.len() > 1024 {
                detail.truncate(1024);
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.is_empty() {
                detail.push_str(" stderr=");
                detail.extend(stderr.chars().take(256));
            }
            return Err(format!("zero fmt/lint refused candidate: {detail}"));
        }
    }
    Ok(())
}

/// Run the pinned Zerolang form/lint/contract checks on candidate step bytes.
/// This is the gate's executable hook, not a full self-improvement loop.
pub async fn verify_source_contract(source_hex: &str) -> Result<(), String> {
    verify_leaf_contract(source_hex, STEP_CONTRACT).await
}

pub(crate) async fn verify_leaf_contract(source_hex: &str, contract_json: &str) -> Result<(), String> {
    verify_leaf(source_hex, contract_json, false).await.map(|_| ())
}

pub(crate) async fn verified_step_offsets(source_hex: &str) -> Result<Vec<u64>, String> {
    verify_leaf(source_hex, STEP_CONTRACT, true).await
}

async fn verify_leaf(source_hex: &str, contract_json: &str, offsets: bool) -> Result<Vec<u64>, String> {
    let launcher = StepLauncher::default();
    launcher
        .verify_gate_toolchain()
        .map_err(|error| format!("pinned toolchain refused: {error}"))?;
    let (bytes, digest) =
        op_agents::step::step_source_digest(source_hex).map_err(|error| error.to_string())?;
    let guest = guest_identity().map_err(|error| format!("guest identity unavailable: {error}"))?;
    let dir = PrivateStepDir::create(guest.uid, guest.gid)
        .map_err(|error| format!("step gate private directory: {error}"))?;
    let source_path = dir.path().join("candidate.hex");
    let contract_path = dir.path().join("contract.json");
    let mut contract: serde_json::Value =
        serde_json::from_str(contract_json).map_err(|error| error.to_string())?;
    if !contract.is_object() {
        return Err("step contract must be an object".into());
    }
    contract["code_sha256"] = serde_json::Value::String(format!("sha256:{digest}"));
    contract["code_bytes"] = serde_json::Value::from(bytes.len());
    write_private(
        &source_path,
        source_hex.as_bytes(),
        guest.uid,
        guest.gid,
    )
    .map_err(|error| format!("step gate source staging: {error}"))?;
    write_private(
        &contract_path,
        serde_json::to_string(&contract)
            .map_err(|error| error.to_string())?
            .as_bytes(),
        guest.uid,
        guest.gid,
    )
    .map_err(|error| format!("step gate contract staging: {error}"))?;
    for arguments in [
        vec![
            "lint".to_string(),
            "--file".to_string(),
            source_path.display().to_string(),
        ],
        vec![
            "verify-leaf".to_string(),
            "--profile".to_string(),
            "zerolang-module-v1".to_string(),
            "--file".to_string(),
            source_path.display().to_string(),
            "--contract".to_string(),
            contract_path.display().to_string(),
        ],
    ] {
        let mut command = guest_command(&launcher.binary_dir, "zero", &guest, dir.path());
        command.args(&arguments);
        let decode = offsets && arguments[0] == "verify-leaf";
        if decode {
            command.arg("--no-compact");
        }
        let output = tokio::time::timeout(Duration::from_secs(10), command.output())
            .await
            .map_err(|_| "zero gate subprocess timed out".to_string())?
            .map_err(|error| format!("zero gate subprocess failed: {error}"))?;
        if !output.status.success() {
            let mut detail = String::from_utf8_lossy(&output.stdout).into_owned();
            if detail.len() > 1024 {
                detail.truncate(1024);
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.is_empty() {
                detail.push_str(" stderr=");
                detail.extend(stderr.chars().take(256));
            }
            return Err(format!("zero gate refused candidate: {detail}"));
        }
        if decode {
            let report: serde_json::Value = serde_json::from_slice(&output.stdout)
                .map_err(|_| "missing Zero decoder report")?;
            let instructions = report["instructions"].as_array().ok_or("missing Zero instructions")?;
            if report["ok"] != true || instructions.is_empty()
                || report["facts"]["instructions"].as_u64() != Some(instructions.len() as u64)
            {
                return Err("unconfirmed Zero instruction count".into());
            }
            let mut offsets = Vec::with_capacity(instructions.len());
            let mut position = 0usize;
            for insn in instructions {
                if insn["offset"].as_u64() != Some(position as u64) {
                    return Err("non-contiguous Zero instruction offsets".into());
                }
                let length = insn["length"].as_u64().filter(|n| (1..=15).contains(n))
                    .ok_or("invalid x86 instruction length")?;
                offsets.push(position as u64);
                position += length as usize;
            }
            if position != bytes.len() {
                return Err("decoder did not cover the candidate".into());
            }
            return Ok(offsets);
        }
    }
    Ok(Vec::new())
}

/// Construct the v2 five-buffer case directly from the independent expected
/// bytes. An actions-only rule deliberately makes no claim about private state.
fn catalog_case(index: usize, case: &op_agents::orchestration::StepCase) -> Result<serde_json::Value> {
    use op_agents::improvement::unpack;
    use serde_json::json;
    let size = STATE_BYTES + MESSAGE_BYTES + FACTS_BYTES;
    let input = unpack(&case.input_hex, size)?;
    ensure!(input.len() == size, "wrong case input size");
    let expected = unpack(&case.output_hex, STATE_BYTES + OUT_ACTIONS_BYTES)?;
    let mut post = json!({});
    let actions = if expected.len() == STATE_BYTES + OUT_ACTIONS_BYTES {
        post["out_state"] = hex::encode(&expected[..STATE_BYTES]).into();
        &expected[STATE_BYTES..]
    } else {
        ensure!(expected.len() == OUT_ACTIONS_BYTES, "wrong case output size");
        expected.as_slice()
    };
    post["out_actions"] = hex::encode(actions).into();
    let mut buffers = json!({});
    let mut params = json!({});
    for (name, len, data) in [
        ("out_state", STATE_BYTES, None),
        ("out_actions", OUT_ACTIONS_BYTES, None),
        ("state", STATE_BYTES, Some(&input[..STATE_BYTES])),
        ("message", MESSAGE_BYTES, Some(&input[STATE_BYTES..STATE_BYTES + MESSAGE_BYTES])),
        ("facts", FACTS_BYTES, Some(&input[STATE_BYTES + MESSAGE_BYTES..])),
    ] {
        buffers[name] = data.map(hex::encode).unwrap_or_else(|| "00".repeat(len)).into();
        params[name] = json!({"buffer":name,"offset":0,"len":len});
    }
    Ok(json!({
        "name":format!("rule_{index}"), "buffers":buffers, "params":params,
        "returns":{"status":op_agents::step::STATUS_DONE}, "post":post,
    }))
}

/// A private v1 catalog bundle, never placed into the release catalog. Keep
/// fixture and artifact digests independent per Zerolang 0.18.2 §12.
fn step_bundle(
    dir: &Path,
    source: &str,
    cases: &[op_agents::orchestration::StepCase],
) -> Result<PathBuf> {
    use std::collections::BTreeMap;
    use std::os::unix::fs::DirBuilderExt;
    use serde_json::json;
    ensure!((1..=256).contains(&cases.len()), "expected 1..256 rules");
    let (bytes, digest) = op_agents::step::step_source_digest(source)?;
    let mut contract: serde_json::Value = serde_json::from_str(STEP_CONTRACT)?;
    contract["code_sha256"] = format!("sha256:{digest}").into();
    contract["code_bytes"] = bytes.len().into();
    let bundle = dir.join("agents/step_base@0.0.0");
    for path in [dir.join("agents"), bundle.clone(), bundle.join("tests"), bundle.join("x86_64")] {
        std::fs::DirBuilder::new().mode(0o755).create(&path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    }
    let mut files = BTreeMap::new();
    let mut put = |name: &'static str, data: &[u8]| -> Result<()> {
        let path = bundle.join(name);
        let mut file = OpenOptions::new().create_new(true).write(true).mode(0o400).open(path)?;
        file.write_all(data)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o444))?;
        files.insert(name, format!("sha256:{:x}", Sha256::digest(data)));
        Ok(())
    };
    put("contract.json", &serde_json::to_vec(&contract)?)?;
    put("intent.md", include_bytes!("../../op-agents/steps/base/intent.md"))?;
    put("x86_64/code.hex", source.as_bytes())?;
    put("x86_64/convention.md", b"SysV: rdi,rsi writable outputs; rdx,rcx,r8 read-only inputs. rax status. See contract.json for bounds and clobbers.\n")?;
    put("x86_64/proof-card.md", format!("Candidate {digest}, {} bytes. No performance claim. Requires static verification and all supplied rules in guest-exec.\n", bytes.len()).as_bytes())?;
    // Stream one case at a time; each expands to a full input and post-image.
    let mut fixtures = OpenOptions::new().create_new(true).write(true).mode(0o400)
        .open(bundle.join("tests/public.json"))?;
    let mut fixture_hash = Sha256::new();
    let mut append = |data: &[u8]| -> Result<()> {
        fixtures.write_all(data)?;
        fixture_hash.update(data);
        Ok(())
    };
    append(br#"{"schema":"zerolang-catalog-cases-v2","cases":["#)?;
    for (index, case) in cases.iter().enumerate() {
        if index != 0 { append(b",")?; }
        append(&serde_json::to_vec(&catalog_case(index, case)?)?)?;
    }
    append(b"]}")?;
    fixtures.set_permissions(std::fs::Permissions::from_mode(0o444))?;
    files.insert("tests/public.json", format!("sha256:{:x}", fixture_hash.finalize()));
    let mut artifact = Sha256::new();
    let mut tests = Sha256::new();
    for (name, hash) in &files {
        let part = if name.starts_with("tests/") { &mut tests } else { &mut artifact };
        part.update(format!("{name} {hash}\n"));
    }
    let manifest = json!({
        "schema":"zerolang-manifest-v1", "id":contract["id"], "version":contract["version"],
        "files":files, "bundle_digest":format!("sha256:{:x}",artifact.finalize()),
        "tests_digest":format!("sha256:{:x}",tests.finalize()),
    });
    let mut file = OpenOptions::new().create_new(true).write(true).mode(0o400)
        .open(bundle.join("manifest.json"))?;
    serde_json::to_writer(&mut file, &manifest)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o444))?;
    Ok(bundle)
}

pub(crate) async fn verify_catalog_cases(
    source: &str,
    cases: &[op_agents::orchestration::StepCase],
) -> Result<(), String> {
    let launcher = StepLauncher::default();
    launcher.verify_gate_toolchain().map_err(|e| e.to_string())?;
    let guest = guest_identity().map_err(|e| e.to_string())?;
    // Stage exclusively as root. The guest may traverse, never edit, the
    // bundle. The directory disappears even on cancellation or timeout.
    let dir = PrivateStepDir::create(0, guest.gid).map_err(|e| e.to_string())?;
    let bundle = step_bundle(dir.path(), source, cases)
        .map_err(|_| "cannot stage bounded step bundle")?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o710))
        .map_err(|_| "cannot enable guest traversal")?;
    let mut command = guest_command(&launcher.binary_dir, "zero", &guest, dir.path());
    command.args(["catalog", "verify", "--dir"]).arg(bundle);
    let output = tokio::time::timeout(Duration::from_secs(30), command.output()).await
        .map_err(|_| "catalog gate timed out")?
        .map_err(|_| "catalog verifier unavailable")?;
    // Reports may contain hidden examples. Never include report text or
    // stderr in a refusal; static-only success is not a case pass.
    if !output.status.success() || output.stdout.len() > 1024 * 1024 {
        return Err("catalog verification refused the candidate or its cases".into());
    }
    let result: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| "missing catalog report")?;
    let proof = &result["cases"];
    if result["ok"] != true || result["code"] != "verified"
        || proof["executed"].as_u64() != Some(cases.len() as u64)
        || proof["skipped"] != 0 || proof["failed"] != 0
    {
        return Err("catalog gate did not execute and pass every case".into());
    }
    Ok(())
}

pub fn expected_buffer_offsets_for_tests() -> BufferOffsets {
    BufferOffsets::for_input_len(STEP_BUFFER_BYTES).expect("fixed step buffer length is valid")
}

pub fn step_form_version() -> u16 {
    STEP_FORM_VERSION
}

pub fn max_fact_handles() -> usize {
    MAX_FACT_ENTRIES
}

pub fn action_slot_bytes() -> usize {
    ACTION_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_offsets_are_fixed_and_bounded() {
        let offsets = BufferOffsets::for_input_len(STEP_BUFFER_BYTES).unwrap();
        assert_eq!(offsets.out_state, 0x2000_1c00);
        assert_eq!(offsets.out_actions, offsets.out_state + STATE_BYTES as u64);
        assert_eq!(offsets.facts + FACTS_BYTES as u64, 0x2000_1c00 + STEP_BUFFER_BYTES as u64);
    }
}
