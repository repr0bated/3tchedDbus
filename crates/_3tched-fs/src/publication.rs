//! Read-only projection. One opened file binds one native caller. No method,
//! path, credential, state scope or proposed value is accepted on this ABI.
use std::{future::Future, pin::Pin, fs::File, os::fd::AsRawFd, os::unix::fs::FileExt};
use serde::{Deserialize, Serialize};

pub const NODE: &str = "publications";
pub const MAX_DOCUMENT: usize = 16 * 1024 * 1024;
/// An equality check against the guest's own sled, not an identity selector
/// or bearer token. No credential or principal is returned to the browser.
pub fn binding_tag(session: &str) -> [u8; 32] {
    blake3::derive_key("3tchedFS native projection session", session.as_bytes())
}
pub(crate) const CMD_SIZE: usize = 256;
pub(crate) const IOCTL: u32 = (1 << 30) | ((CMD_SIZE as u32) << 16) | ((b'3' as u32) << 8) | 0x43;
pub(crate) const WAIT: u32 = ((b'3' as u32) << 8) | 0x44;
pub(crate) const END: u32 = ((b'3' as u32) << 8) | 0x45;
/// Both catalog and notice results carry the sealed schema pin. The FUSE
/// owner intersects these entries with its immutable typed object manifest.
pub type PluginPins = std::collections::BTreeMap<String, String>;
pub const HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(15);
#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    Binding, Check, Catalog, Schema(String), Initial(String), Current(String), Subscribe, Next,
    /// An isolated subscription, never part of Catalog or Subscribe.
    SubscribeDesktop,
    /// The caller's own pending proposals only; exclusive like the desktop
    /// selection and never part of Catalog, Subscribe or model streams. The
    /// UUID names the caller's own open browser carrier descriptor (from its
    /// `tls::CARRIER` ioctl); the mount resolves it and binds delivery to
    /// that live connection. It is never forwarded as provenance.
    SubscribeConfirmations(uuid::Uuid),
}
impl Request {
    pub fn plugin(&self) -> Option<&str> {
        match self {
            Self::Schema(p) | Self::Initial(p) | Self::Current(p) => Some(p),
            Self::SubscribeDesktop => Some("browser_desktop"),
            Self::SubscribeConfirmations(_) => Some("gemma_brain"),
            _ => None,
        }
    }
}

pub type Pending<'a, T> = Pin<Box<dyn Future<Output = Result<T, i32>> + Send + 'a>>;
/// No document or selector: wakes on the publisher or the heartbeat deadline.
pub trait Readiness: Send + Sync {
    fn wait(&self) -> Pending<'_, bool>;
}
/// The live browser connection a confirmations selection is delivered to.
/// A hosted mount hands the bridge's own connection object across; a remote
/// mount holds a single-use rendezvous that the connection's own sender
/// issued, so the publication sender can name it without sharing a bus name.
pub enum CarrierRef {
    Local(std::sync::Arc<dyn std::any::Any + Send + Sync>),
    Rendezvous(uuid::Uuid),
}

/// The backend retains the current response's disclosure guard until the next
/// selection. Check repeats that guard without changing the observation.
pub trait Source: Send {
    fn query(&mut self, req: Request, schema_pin: Option<String>) -> Pending<'_, Vec<u8>>;
    fn readiness(&self) -> Result<std::sync::Arc<dyn Readiness>, i32>;
    /// Bind confirmation delivery to one live browser connection before the
    /// exclusive selection. A backend without proposals refuses.
    fn bind_carrier(&mut self, _carrier: CarrierRef) -> Pending<'_, ()> {
        Box::pin(async { Err(libc::EOPNOTSUPP) })
    }
}

pub struct Reader(pub(crate) File);
impl Reader {
    pub fn duplicate(&self) -> std::io::Result<Self> { self.0.try_clone().map(Self) }
    fn control(&self, command: u32) -> std::io::Result<i32> {
        let result = unsafe { libc::ioctl(self.0.as_raw_fd(), command as libc::c_ulong) };
        if result < 0 { Err(std::io::Error::last_os_error()) } else { Ok(result) }
    }
    pub fn wait(&self) -> std::io::Result<bool> { self.control(WAIT).map(|n| n != 0) }
    pub fn end(&self) -> std::io::Result<()> { self.control(END).map(drop) }
    pub fn query(&mut self, req: Request) -> std::io::Result<Vec<u8>> {
        let mut command = [0u8; CMD_SIZE];
        serde_json::to_writer(&mut command[..], &req)?;
        let n = unsafe { libc::ioctl(self.0.as_raw_fd(), IOCTL as libc::c_ulong, command.as_ptr()) };
        if n < 0 { return Err(std::io::Error::last_os_error()); }
        if n as usize > MAX_DOCUMENT { return Err(std::io::Error::from_raw_os_error(libc::EFBIG)); }
        let mut bytes = vec![0; n as usize];
        self.0.read_exact_at(&mut bytes, 0)?;
        Ok(bytes)
    }
}
