//! Restricted desktop guard ABI. Fixed-size little-endian records, no
//! variable payloads, operation selectors, display data or identity fields.

use super::*;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::unix::AsyncFd;
use uuid::Uuid;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_agent_accepts_only_the_container_bound_operations_surface() {
        let (directory, namespace, _) = crate::mounted::tests::fixture();
        let mut metadata = namespace.metadata.clone();
        let open = |value: &Value| {
            std::fs::write(directory.path().join(".3tchedfs.json"), value.to_string()).unwrap();
            MountedNamespace::open_pinned(directory.path().to_owned(), namespace.probe.clone(),
                agent_identity)
        };
        metadata["surface"] = Surface::Our.as_str().into();
        metadata["mount_name"] = Surface::Our.mount_name().into();
        assert!(open(&metadata).is_err()); // even a matching HostSession is not transferable
        metadata["session_id"] = Value::Null;
        for mode in [MountIdentity::Credential, MountIdentity::GuestKernel, MountIdentity::Unbound] {
            metadata["mount_identity"] = serde_json::to_value(mode).unwrap();
            assert!(open(&metadata).is_err());
        }
        metadata["mount_identity"] = serde_json::to_value(MountIdentity::ContainerBound).unwrap();
        assert_eq!(open(&metadata).unwrap().instance_uuid().unwrap(), namespace.instance_uuid().unwrap());
        metadata["mount_name"] = Surface::Binary.mount_name().into();
        assert!(open(&metadata).is_err());
        metadata["mount_name"] = Surface::Our.mount_name().into();
        metadata["surface"] = Surface::Binary.as_str().into();
        assert!(open(&metadata).is_err());
    }

    #[test]
    fn guard_rejects_another_kernel_mount_and_wrong_access_before_join() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let open = |path: &Path, write, flags| OpenOptions::new().read(true).write(write)
            .custom_flags(flags).open(path).unwrap();
        let guard = open(temp.path(), false, libc::O_NONBLOCK);
        let id = fd_mount_id(&guard).unwrap();
        guard_description(&guard, &id).unwrap();
        let foreign = open(Path::new("/proc/self/status"), false, libc::O_NONBLOCK);
        assert!(guard_description(&foreign, &id).is_err());
        assert!(guard_description(&open(temp.path(), true, libc::O_NONBLOCK), &id).is_err());
        assert!(guard_description(&open(temp.path(), false, 0), &id).is_err());
    }

    #[test]
    fn commands_cannot_smuggle_payloads_or_substitute_an_unknown_decision() {
        let job = Uuid::new_v4();
        let generation = Uuid::new_v4();
        for command in [
            DesktopCommand::NeedStart(job),
            DesktopCommand::Ready { job, generation },
            DesktopCommand::Report(DesktopReport::StartAccepted(job)),
            DesktopCommand::Report(DesktopReport::Existing(generation)),
            DesktopCommand::ReserveBytes(1024),
            DesktopCommand::Check(DesktopRight::Input, 42),
        ] {
            let wire = command.encode();
            assert_eq!(DesktopCommand::decode(&wire), Some(command));
            assert!(DesktopCommand::decode(&wire[..wire.len() - 1]).is_none());
        }
        let mut wire = DesktopCommand::Report(DesktopReport::Denied).encode();
        wire[32] = 1;
        assert!(DesktopCommand::decode(&wire).is_none());
        assert!(DesktopCommand::decode(&DesktopCommand::NeedStart(Uuid::nil()).encode()).is_none());
        assert!(DesktopCommand::decode(&[0; COMMAND_SIZE]).is_none());
        assert!(DesktopDecision::decode(99).is_err());
    }
}

const VERSION: u8 = 1;
const COMMAND_SIZE: usize = 33;
pub(crate) const STATUS_SIZE: usize = 43;
pub(crate) const PROOF_SIZE: usize = 88;
const GROUP: u32 = (b'3' as u32) << 8;
pub(crate) const OFFER_GUARD: u32 = (2 << 30) | DESKTOP_IOCTL | 0x53;
pub(crate) const BIND_GUARD: u32 = (3 << 30) | DESKTOP_IOCTL | 0x54;
pub(crate) const STATUS: u32 = (2 << 30) | ((STATUS_SIZE as u32) << 16) | GROUP | 0x55;
pub(crate) const COMMAND: u32 = (1 << 30) | ((COMMAND_SIZE as u32) << 16) | GROUP | 0x56;
pub(crate) const CLOSE: u32 = GROUP | 0x57;
pub(crate) const CONFIRM: u32 = (1 << 30) | ((PROOF_SIZE as u32) << 16) | GROUP | 0x58;
pub(crate) const OBSERVE: u32 = (2 << 30) | ((STATUS_SIZE as u32) << 16) | GROUP | 0x59;
pub(crate) const JOIN_AGENT: u32 = (2 << 30) | ((STATUS_SIZE as u32) << 16) | GROUP | 0x5a;
pub(crate) const AGENT_OBSERVE: u32 = (2 << 30) | ((STATUS_SIZE as u32) << 16) | GROUP | 0x5b;

#[repr(u8)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DesktopPhase {
    #[default]
    Pending = 1,
    Prepare,
    ActiveView,
    ActiveControl,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopStatus {
    pub phase: DesktopPhase,
    pub revision: u64,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopRefusal {
    Denied = 1,
    Off,
    Busy,
    AlreadyInUse,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopRight {
    Capture,
    Deliver,
    Input,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopReport {
    Existing(Uuid),
    StartAccepted(Uuid),
    Busy,
    Unavailable,
    Denied,
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopDecision {
    Denied = 0,
    Allowed,
    Busy,
    Unavailable,
}

impl DesktopDecision {
    fn decode(value: i32) -> io::Result<Self> {
        match value {
            0 => Ok(Self::Denied),
            1 => Ok(Self::Allowed),
            2 => Ok(Self::Busy),
            3 => Ok(Self::Unavailable),
            _ => Err(io::Error::from_raw_os_error(libc::EPROTO)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopCommand {
    NeedStart(Uuid),
    Report(DesktopReport),
    Ready { job: Uuid, generation: Uuid },
    ReserveBytes(u64),
    Check(DesktopRight, u64),
}

impl DesktopCommand {
    fn encode(self) -> [u8; COMMAND_SIZE] {
        use DesktopReport::*;
        let mut record = [0; COMMAND_SIZE];
        match self {
            Self::NeedStart(id) | Self::Report(Existing(id) | StartAccepted(id)) => {
                record[0] = match self {
                    Self::NeedStart(_) => 1,
                    Self::Report(Existing(_)) => 2,
                    _ => 3,
                };
                record[1..17].copy_from_slice(id.as_bytes());
            }
            Self::Report(Busy) => record[0] = 4,
            Self::Report(Unavailable) => record[0] = 5,
            Self::Report(Denied) => record[0] = 6,
            Self::Ready { job, generation } => {
                record[0] = 7;
                record[1..17].copy_from_slice(job.as_bytes());
                record[17..].copy_from_slice(generation.as_bytes());
            }
            Self::ReserveBytes(value) | Self::Check(_, value) => {
                record[0] = match self {
                    Self::ReserveBytes(_) => 8,
                    Self::Check(DesktopRight::Capture, _) => 9,
                    Self::Check(DesktopRight::Deliver, _) => 10,
                    _ => 11,
                };
                record[1..9].copy_from_slice(&value.to_le_bytes());
            }
        }
        record
    }

    pub(crate) fn decode(record: &[u8]) -> Option<Self> {
        use DesktopReport::*;
        let record: &[u8; COMMAND_SIZE] = record.try_into().ok()?;
        let id = |bytes: &[u8]| Uuid::from_slice(bytes).ok().filter(|id| !id.is_nil());
        let value = || u64::from_le_bytes(record[1..9].try_into().expect("fixed command field"));
        let command = match record[0] {
            1 => Self::NeedStart(id(&record[1..17])?),
            2 => Self::Report(Existing(id(&record[1..17])?)),
            3 => Self::Report(StartAccepted(id(&record[1..17])?)),
            4 => Self::Report(Busy),
            5 => Self::Report(Unavailable),
            6 => Self::Report(Denied),
            7 => Self::Ready { job: id(&record[1..17])?, generation: id(&record[17..])? },
            8 if value() > 0 => Self::ReserveBytes(value()),
            9 => Self::Check(DesktopRight::Capture, value()),
            10 => Self::Check(DesktopRight::Deliver, value()),
            11 => Self::Check(DesktopRight::Input, value()),
            _ => return None,
        };
        // Require canonical zero padding, including commands with no operand.
        (command.encode() == *record).then_some(command)
    }
}

pub(crate) struct Snapshot {
    pub operation: Uuid,
    pub instance: Uuid,
    pub status: DesktopStatus,
    pub refusal: Option<DesktopRefusal>,
}

impl Snapshot {
    pub(crate) fn encode(&self) -> [u8; STATUS_SIZE] {
        let mut record = [0; STATUS_SIZE];
        record[0] = VERSION;
        record[1] = self.status.phase as u8;
        record[2] = self.refusal.map_or(0, |reason| reason as u8);
        record[3..11].copy_from_slice(&self.status.revision.to_le_bytes());
        record[11..27].copy_from_slice(self.operation.as_bytes());
        record[27..].copy_from_slice(self.instance.as_bytes());
        record
    }

    fn read(file: &File, command: u32) -> io::Result<Self> {
        let mut bytes = [0u8; STATUS_SIZE];
        // SAFETY: the snapshot ioctls copy exactly STATUS_SIZE bytes into
        // our writable buffer. We hold the descriptor during the transfer.
        if unsafe { libc::ioctl(file.as_raw_fd(), command as libc::c_ulong, bytes.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let invalid = || io::Error::from_raw_os_error(libc::EPROTO);
        let phase = match bytes[1] {
            1 => DesktopPhase::Pending,
            2 => DesktopPhase::Prepare,
            3 => DesktopPhase::ActiveView,
            4 => DesktopPhase::ActiveControl,
            5 => DesktopPhase::Closed,
            _ => return Err(invalid()),
        };
        let refusal = match bytes[2] {
            0 => None,
            1 => Some(DesktopRefusal::Denied),
            2 => Some(DesktopRefusal::Off),
            3 => Some(DesktopRefusal::Busy),
            4 => Some(DesktopRefusal::AlreadyInUse),
            5 => Some(DesktopRefusal::Unavailable),
            _ => return Err(invalid()),
        };
        let revision = u64::from_le_bytes(bytes[3..11].try_into().map_err(|_| invalid())?);
        let operation = Uuid::from_slice(&bytes[11..27]).map_err(|_| invalid())?;
        let instance = Uuid::from_slice(&bytes[27..]).map_err(|_| invalid())?;
        if bytes[0] != VERSION || revision == 0 || operation.is_nil() || instance.is_nil()
            || (refusal.is_some() && phase != DesktopPhase::Closed)
        {
            return Err(invalid());
        }
        Ok(Self { operation, instance, status: DesktopStatus { phase, revision }, refusal })
    }
}

pub(crate) fn proof(operation: Uuid, event: u64, hash: &str) -> Option<[u8; PROOF_SIZE]> {
    if event == 0 || !op_state_store::method_receipt::valid_event_hash(hash) {
        return None;
    }
    let mut bytes = [0; PROOF_SIZE];
    bytes[..16].copy_from_slice(operation.as_bytes());
    bytes[16..24].copy_from_slice(&event.to_le_bytes());
    bytes[24..24 + hash.len()].copy_from_slice(hash.as_bytes());
    Some(bytes)
}

impl DesktopReceipt {
    pub fn confirm(self) -> Result<()> {
        self.call.namespace.verify_binding()?;
        let proof = proof(self.operation_id(), self.receipt.terminal_event_id, &self.receipt.terminal_event_hash)
            .context("desktop terminal proof invalid")?;
        // SAFETY: CONFIRM reads a single fixed-size proof from this array.
        if unsafe { libc::ioctl(self.call.file.as_raw_fd(), CONFIRM as libc::c_ulong, proof.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error()).context("confirm mounted desktop receipt");
        }
        Ok(())
    }
}

/// The only transferable authority. No method writes, carrier access or
/// receipt reads are possible on the guard's file description.
pub struct DesktopGuard {
    file: AsyncFd<File>,
    operation: Uuid,
    observed: AtomicU64,
    observe: u32,
}

impl AsFd for DesktopGuard {
    fn as_fd(&self) -> BorrowedFd<'_> { self.file.get_ref().as_fd() }
}

impl DesktopGuard {
    pub fn operation_id(&self) -> Uuid { self.operation }

    pub fn status(&self) -> io::Result<DesktopStatus> {
        Snapshot::read(self.file.get_ref(), STATUS).map(|view| view.status)
    }

    pub fn refusal(&self) -> io::Result<Option<DesktopRefusal>> {
        Snapshot::read(self.file.get_ref(), STATUS).map(|view| view.refusal)
    }

    /// Register with epoll before sampling. Revocation is sticky and wakes
    /// independently of the call FD's blocked fsync and all decision replies.
    pub async fn changed(&self) -> io::Result<DesktopStatus> {
        let previous = self.observed.load(Ordering::Acquire);
        loop {
            let view = Snapshot::read(self.file.get_ref(), self.observe)?;
            if view.status.revision != previous || view.status.phase == DesktopPhase::Closed {
                self.observed.store(view.status.revision, Ordering::Release);
                return Ok(view.status);
            }
            self.file.readable().await?.clear_ready();
        }
    }

    /// One current decision, not a cached grant. Use a blocking worker.
    pub fn request(&self, command: DesktopCommand) -> io::Result<DesktopDecision> {
        let bytes = command.encode();
        // SAFETY: COMMAND reads exactly this initialized fixed-size record.
        let result = unsafe { libc::ioctl(self.as_fd().as_raw_fd(), COMMAND as libc::c_ulong, bytes.as_ptr()) };
        if result < 0 { Err(io::Error::last_os_error()) } else { DesktopDecision::decode(result) }
    }

    pub fn close(&self) -> io::Result<()> {
        // SAFETY: CLOSE has no argument and does not close the fd itself.
        if unsafe { libc::ioctl(self.as_fd().as_raw_fd(), CLOSE as libc::c_ulong, 0usize) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for DesktopGuard {
    fn drop(&mut self) {
        // A retained copy of this description must not defeat peer loss.
        let _ = self.close();
    }
}

fn agent_identity(mode: &MountIdentity, metadata: &Value) -> Result<()> {
    guest_surface(metadata)?;
    IdentityMode::ContainerBound.check(mode, None, metadata)?;
    ensure!(
        metadata["mount_identity"] == serde_json::to_value(MountIdentity::ContainerBound)?,
        "noncanonical agent mount identity"
    );
    Ok(())
}

fn guard_description(file: &File, mount_id: &str) -> Result<()> {
    ensure!(fd_mount_id(file)? == mount_id, "foreign desktop guard mount");
    // SAFETY: F_GETFL takes no pointer and only queries the owned fd.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let restricted = libc::O_NONBLOCK | libc::O_ACCMODE | libc::O_PATH | libc::O_APPEND | libc::O_ASYNC;
    ensure!(flags >= 0 && flags & restricted == libc::O_NONBLOCK, "not a restricted guard description");
    Ok(())
}

impl MountedNamespace {
    /// An agent can join only its fixed container-bound mount. Unlike the
    /// door it neither supports a host session selector nor reads a sled.
    pub fn open_desktop_agent() -> Result<Self> {
        Self::open_pinned(GUEST_UI_MOUNT.into(), Arc::new(probe_mount), agent_identity)
    }

    pub fn bind_desktop(self, carrier: &BrowserCarrier) -> Result<(DesktopCall, DesktopGuard)> {
        let call = self.pair_desktop(carrier)?;
        let namespace = &call.namespace;
        let path = format!(
            "plugins/{}/operations/{}/call",
            encode_component(dispatch::DESKTOP_PLUGIN),
            encode_component(dispatch::DESKTOP_OPEN),
        );
        let file = open_relative_flags(&namespace.root, &path, libc::O_RDONLY | libc::O_NONBLOCK)?;
        let offer = exchange_id(&call.file, OFFER_GUARD, Uuid::nil())?;
        let operation = exchange_id(&file, BIND_GUARD, offer)?;
        ensure!(operation == call.operation_id(), "guard belongs to another operation");
        let guard = namespace.accept_guard(file, DesktopPhase::Pending)?;
        ensure!(guard.operation_id() == operation, "guard operation changed");
        Ok((call, guard))
    }

    /// Called by the pinned guest agent after receiving the restricted FD.
    pub fn desktop_guard(&self, fd: OwnedFd) -> Result<DesktopGuard> {
        self.accept_guard(File::from(fd), DesktopPhase::Prepare)
    }

    fn accept_guard(&self, file: File, expected: DesktopPhase) -> Result<DesktopGuard> {
        self.verify_binding()?;
        guard_description(&file, &self.mount_id)?;
        let file = AsyncFd::with_interest(file, tokio::io::Interest::READABLE)?;
        let agent = expected == DesktopPhase::Prepare;
        let snapshot = Snapshot::read(file.get_ref(), if agent { JOIN_AGENT } else { STATUS })?;
        ensure!(snapshot.instance == self.instance_uuid()? && snapshot.status.phase == expected,
            "inactive or substituted desktop guard");
        self.verify_attachment()?;
        Ok(DesktopGuard {
            file,
            operation: snapshot.operation,
            observed: AtomicU64::new(snapshot.status.revision),
            observe: if agent { AGENT_OBSERVE } else { OBSERVE },
        })
    }
}
