//! One settings call, one door thread. The host names the target. The guest
//! door is the only process that may answer, and only as itself.

use std::{
    collections::HashMap,
    fs,
    sync::{Mutex, mpsc},
    time::{Duration, Instant},
};

use _3tched_fs::mounted::{StopResult, stop};
use fuser::ReplyIoctl;
use uuid::Uuid;

struct Slot {
    pid: u32,
    operation: Option<Uuid>,
    reply: Option<ReplyIoctl>,
    parked: Option<Vec<u8>>,
    result: Option<mpsc::Sender<Vec<u8>>>,
}

#[derive(Default)]
struct Board {
    by_fh: HashMap<(Uuid, u64), Slot>,
    by_op: HashMap<Uuid, (Uuid, u64)>,
}

static BOARD: Mutex<Board> = Mutex::new(Board {
    by_fh: HashMap::new(),
    by_op: HashMap::new(),
});

fn board() -> std::sync::MutexGuard<'static, Board> {
    BOARD.lock().unwrap_or_else(|error| error.into_inner())
}

fn door_thread(pid: u32) -> bool {
    if pid == 0 { return false; }
    let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) else { return false };
    if exe.file_name().and_then(|name| name.to_str()) != Some("op-grpc-bridge") { return false; }
    let Ok(command) = fs::read(format!("/proc/{pid}/cmdline")) else { return false };
    command.split(|byte| *byte == 0).any(|arg| arg == b"guest-ui")
}

pub(crate) fn arm(mount: Uuid, fh: u64, pid: u32, reply: ReplyIoctl) -> bool {
    if !door_thread(pid) {
        reply.error(libc::EACCES);
        return false;
    }
    let mut board = board();
    let slot = board.by_fh.entry((mount, fh)).or_insert(Slot {
        pid: 0, operation: None, reply: None, parked: None, result: None,
    });
    if slot.pid != 0 && slot.pid != pid {
        reply.error(libc::EACCES);
        return false;
    }
    slot.pid = pid;
    if let Some(request) = slot.parked.take() {
        reply.ioctl(0, &request);
        return true;
    }
    slot.reply = Some(reply);
    true
}

pub(crate) fn bind(mount: Uuid, fh: u64, operation: Uuid) {
    let mut board = board();
    let slot = board.by_fh.entry((mount, fh)).or_insert(Slot {
        pid: 0, operation: None, reply: None, parked: None, result: None,
    });
    slot.operation = Some(operation);
    board.by_op.insert(operation, (mount, fh));
}

pub(crate) fn finish(mount: Uuid, fh: u64, pid: u32, data: &[u8]) -> bool {
    let mut board = board();
    let Some(slot) = board.by_fh.get_mut(&(mount, fh)) else { return false };
    if slot.pid != pid { return false; }
    let Some(sender) = slot.result.take() else { return false };
    sender.send(data.to_vec()).is_ok()
}

fn take_reply(mount: Uuid, operation: Uuid) -> Option<ReplyIoctl> {
    let mut board = board();
    let key = *board.by_op.get(&operation)?;
    if key.0 != mount { return None; }
    board.by_fh.get_mut(&key)?.reply.take()
}

fn park_sender(mount: Uuid, operation: Uuid, sender: mpsc::Sender<Vec<u8>>) -> bool {
    let mut board = board();
    let Some(key) = board.by_op.get(&operation).copied() else { return false };
    if key.0 != mount { return false; }
    let Some(slot) = board.by_fh.get_mut(&key) else { return false };
    slot.result = Some(sender);
    true
}

/// Answer the door. A zero request means there is nothing to stop. A real
/// target waits for that same door thread to report the evidence.
pub(crate) fn exchange(mount: Uuid, operation: Uuid, request: &[u8]) -> StopResult {
    let deadline = Instant::now() + Duration::from_millis(400);
    let reply = loop {
        if let Some(reply) = take_reply(mount, operation) { break reply; }
        if Instant::now() >= deadline {
            let mut board = board();
            if let Some(&(mount_key, fh)) = board.by_op.get(&operation)
                && mount_key == mount
                && let Some(slot) = board.by_fh.get_mut(&(mount, fh))
            {
                slot.parked = Some(request.to_vec());
            }
            return StopResult::Pending;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let wait = request.len() == stop::SIZE && request.iter().any(|byte| *byte != 0);
    let (sender, receiver) = mpsc::channel();
    if wait && !park_sender(mount, operation, sender) {
        reply.error(libc::EIO);
        return StopResult::Pending;
    }
    reply.ioctl(0, request);
    let result = if !wait {
        StopResult::Pending
    } else {
        match receiver.recv_timeout(Duration::from_secs(2)) {
            Ok(bytes) => stop::response(&bytes, operation).unwrap_or(StopResult::Pending),
            Err(_) => StopResult::Pending,
        }
    };
    let mut board = board();
    if let Some((mount_key, fh)) = board.by_op.remove(&operation) {
        if mount_key == mount { board.by_fh.remove(&(mount, fh)); }
    }
    result
}
