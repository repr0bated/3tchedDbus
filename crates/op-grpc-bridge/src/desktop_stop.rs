//! One settings call, one door thread. The host names the target. The guest
//! door is the only process that may answer, and only as itself.

use std::{
    collections::{HashMap, VecDeque},
    fs,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    sync::{LazyLock, Mutex, mpsc},
    time::{Duration, Instant},
};

use _3tched_fs::mounted::{StopResult, stop};
use fuser::ReplyIoctl;
use uuid::Uuid;

struct Slot {
    pid: u32,
    started: u64,
    init_pid: u32,
    init_started: u64,
    operation: Option<Uuid>,
    reply: Option<ReplyIoctl>,
    result: Option<mpsc::Sender<Vec<u8>>>,
}

#[derive(Default)]
struct Board {
    by_fh: HashMap<(Uuid, u64), Slot>,
    by_op: HashMap<Uuid, (Uuid, u64)>,
    finished: VecDeque<(Uuid, u64)>,
}

// HashMap::new is not const (RandomState), so the board is built on first use.
static BOARD: LazyLock<Mutex<Board>> = LazyLock::new(|| Mutex::new(Board::default()));

fn board() -> std::sync::MutexGuard<'static, Board> {
    BOARD.lock().unwrap_or_else(|error| error.into_inner())
}

const BRIDGE: &str = "/usr/local/libexec/op-dbus/bin/op-grpc-bridge";
const SLOT_LIMIT: usize = 32;

fn start_ticks(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn namespace(pid: u32) -> Option<(u64, u64)> {
    let metadata = fs::metadata(format!("/proc/{pid}/ns/pid")).ok()?;
    Some((metadata.dev(), metadata.ino()))
}

/// The guest has its own copy of the bridge. Compare the caller with that
/// file through the container init root, not the host's binary.
pub(crate) fn door_confirmed(pid: u32, init_pid: u32, init_started: u64) -> Option<u64> {
    door_thread(pid, init_pid, init_started)
}

fn door_thread(pid: u32, init_pid: u32, init_started: u64) -> Option<u64> {
    if pid == 0 || init_pid <= 1 || start_ticks(init_pid)? != init_started { return None; }
    let path = format!("/proc/{init_pid}/root{BRIDGE}");
    let pinned = std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW).open(path).ok()?.metadata().ok()?;
    if !pinned.is_file() { return None; }
    let actual = fs::metadata(format!("/proc/{pid}/exe")).ok()?;
    if (pinned.dev(), pinned.ino()) != (actual.dev(), actual.ino()) { return None; }
    let caller = namespace(pid)?;
    if caller != namespace(init_pid)? || caller == namespace(std::process::id())? { return None; }
    let command = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if !command.split(|byte| *byte == 0).any(|arg| arg == b"guest-ui") { return None; }
    start_ticks(pid)
}

pub(crate) fn arm(mount: Uuid, fh: u64, pid: u32, init_pid: u32, init_started: u64,
    reply: ReplyIoctl) -> bool
{
    let Some(started) = door_thread(pid, init_pid, init_started) else {
        reply.error(libc::EACCES);
        return false;
    };
    let mut board = board();
    if board.finished.iter().any(|key| *key == (mount, fh)) {
        drop(board);
        reply.ioctl(0, &[0; stop::SIZE]);
        return true;
    }
    if !board.by_fh.contains_key(&(mount, fh)) && board.by_fh.len() >= SLOT_LIMIT {
        drop(board);
        reply.error(libc::EBUSY);
        return false;
    }
    let slot = board.by_fh.entry((mount, fh)).or_insert(Slot {
        pid: 0, started: 0, init_pid: 0, init_started: 0, operation: None, reply: None, result: None,
    });
    if slot.pid != 0 && (slot.pid != pid || slot.started != started
        || slot.init_pid != init_pid || slot.init_started != init_started)
    {
        reply.error(libc::EACCES);
        return false;
    }
    slot.pid = pid;
    slot.started = started;
    slot.init_pid = init_pid;
    slot.init_started = init_started;
    slot.reply = Some(reply);
    true
}

pub(crate) fn bind(mount: Uuid, fh: u64, operation: Uuid) {
    let mut board = board();
    if board.by_fh.len() >= SLOT_LIMIT && !board.by_fh.contains_key(&(mount, fh)) { return; }
    let slot = board.by_fh.entry((mount, fh)).or_insert(Slot {
        pid: 0, started: 0, init_pid: 0, init_started: 0, operation: None, reply: None, result: None,
    });
    slot.operation = Some(operation);
    board.by_op.insert(operation, (mount, fh));
}

pub(crate) fn finish(mount: Uuid, fh: u64, pid: u32, data: &[u8]) -> bool {
    let mut board = board();
    let Some(slot) = board.by_fh.get_mut(&(mount, fh)) else { return false };
    if slot.pid != pid || start_ticks(pid) != Some(slot.started)
        || door_thread(pid, slot.init_pid, slot.init_started) != Some(slot.started)
    {
        return false;
    }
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
            retire(mount, operation);
            return StopResult::Pending;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let wait = request.len() == stop::SIZE && request.iter().any(|byte| *byte != 0);
    let (sender, receiver) = mpsc::channel();
    if wait && !park_sender(mount, operation, sender) {
        reply.error(libc::EIO);
        retire(mount, operation);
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
    retire(mount, operation);
    result
}

fn retire(mount: Uuid, operation: Uuid) {
    let mut board = board();
    let Some((mount_key, fh)) = board.by_op.remove(&operation) else { return };
    if mount_key != mount { return; }
    board.by_fh.remove(&(mount, fh));
    board.finished.push_back((mount, fh));
    while board.finished.len() > 64 { board.finished.pop_front(); }
}
