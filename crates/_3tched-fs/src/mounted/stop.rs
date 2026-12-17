//! A single private exchange on an existing set_mode call description.
//! No paths, principal IDs, commands or credentials travel in either direction.

use super::{MountedNamespace, read_descriptor};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{io::Write, os::fd::AsRawFd};
use uuid::Uuid;

pub const SIZE: usize = 33;
pub const REPLY: usize = 17;
pub const SUBMIT: u32 = (2 << 30) | ((SIZE as u32) << 16) | ((b'3' as u32) << 8) | 0x61;
pub const FINISH: u32 = (1 << 30) | ((REPLY as u32) << 16) | ((b'3' as u32) << 8) | 0x62;
pub const EXIT: u32 = (1 << 30) | (16 << 16) | ((b'3' as u32) << 8) | 0x63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopTarget {
    AbsentOnly,
    Starting(Uuid),
    Running(Uuid),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopResult { Pending, Gone }

pub fn request(operation: Uuid, target: StopTarget) -> [u8; SIZE] {
    let (kind, generation) = match target {
        StopTarget::AbsentOnly => (1, Uuid::nil()),
        StopTarget::Starting(job) => (2, job),
        StopTarget::Running(invocation) => (3, invocation),
    };
    let mut bytes = [0; SIZE];
    bytes[..16].copy_from_slice(operation.as_bytes());
    bytes[16] = kind;
    bytes[17..].copy_from_slice(generation.as_bytes());
    bytes
}

fn decode(bytes: &[u8; SIZE]) -> Result<Option<(Uuid, StopTarget)>> {
    if *bytes == [0; SIZE] { return Ok(None); }
    let operation = Uuid::from_slice(&bytes[..16])?;
    let id = Uuid::from_slice(&bytes[17..])?;
    ensure!(!operation.is_nil(), "missing settings operation");
    let target = match bytes[16] {
        1 if id.is_nil() => StopTarget::AbsentOnly,
        2 if !id.is_nil() => StopTarget::Starting(id),
        3 if !id.is_nil() => StopTarget::Running(id),
        _ => anyhow::bail!("invalid stop target"),
    };
    Ok(Some((operation, target)))
}

fn answer(operation: Uuid, result: StopResult) -> [u8; REPLY] {
    let mut bytes = [0; REPLY];
    bytes[..16].copy_from_slice(operation.as_bytes());
    bytes[16] = u8::from(result == StopResult::Gone);
    bytes
}

pub fn response(bytes: &[u8], operation: Uuid) -> Option<StopResult> {
    if bytes.len() != REPLY || !bytes.starts_with(operation.as_bytes()) { return None; }
    match bytes[16] {
        0 => Some(StopResult::Pending),
        1 => Some(StopResult::Gone),
        _ => None,
    }
}

impl MountedNamespace {
    /// The helper issues SUBMIT before fsync so the host can name one target
    /// without leaving this call. Logout runs only on the helper thread.
    pub fn invoke_settings(&self, path: &str, arguments: Value,
        observe: impl FnOnce(StopTarget) -> StopResult + Send + 'static) -> Result<Value>
    {
        self.invoke_with(path, arguments, true, |plugin, method, decl, args| {
            ensure!(plugin == crate::dispatch::DESKTOP_PLUGIN && method == "set_mode",
                "not a desktop setting");
            self.call_with(plugin, method, decl, args, |mut file, bytes| {
                file.write_all(bytes)?;
                let mut door = file.try_clone().context("settings descriptor could not be shared")?;
                let (ready_tx, ready_rx) = std::sync::mpsc::channel();
                let helper = std::thread::Builder::new().name("desktop-stop".into()).spawn(move || {
                    let _ = ready_tx.send(());
                    let mut out = [0u8; SIZE];
                    // SAFETY: SUBMIT writes exactly SIZE bytes into this array.
                    let rc = unsafe { libc::ioctl(door.as_raw_fd(), SUBMIT as libc::c_ulong, out.as_mut_ptr()) };
                    if rc != 0 { return; }
                    let Ok(Some((operation, target))) = decode(&out) else { return; };
                    let bytes = answer(operation, observe(target));
                    // SAFETY: FINISH reads exactly REPLY immutable bytes.
                    let _ = unsafe { libc::ioctl(door.as_raw_fd(), FINISH as libc::c_ulong, bytes.as_ptr()) };
                }).context("settings helper could not start")?;
                let _ = ready_rx.recv();
                let receipt = read_descriptor(&file, plugin, method, decl)?;
                let _ = helper.join();
                Ok(receipt)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_target_is_not_a_wildcard_or_a_truncated_generation() {
        let operation = Uuid::new_v4();
        let id = Uuid::new_v4();
        for target in [StopTarget::AbsentOnly, StopTarget::Starting(id), StopTarget::Running(id)] {
            let bytes = request(operation, target);
            assert_eq!(decode(&bytes).unwrap(), Some((operation, target)));
        }
        let mut bytes = request(operation, StopTarget::Running(id));
        bytes[16] = 1;
        assert!(decode(&bytes).is_err());
        bytes[16] = 0;
        assert!(decode(&bytes).is_err());
        assert!(decode(&request(operation, StopTarget::Starting(Uuid::nil()))).is_err());
        assert!(decode(&request(Uuid::nil(), StopTarget::Running(id))).is_err());
        assert_eq!(decode(&[0; SIZE]).unwrap(), None);
    }

    #[test]
    fn stale_operation_or_reserved_bytes_never_mean_completed() {
        let operation = Uuid::new_v4();
        let mut payload = answer(operation, StopResult::Gone);
        assert_eq!(response(&payload, operation), Some(StopResult::Gone));
        assert_eq!(response(&payload, Uuid::new_v4()), None);
        assert_eq!(response(&payload[..16], operation), None);
        payload[16] = 2;
        assert_eq!(response(&payload, operation), None);
    }
}
