//! Bind a read of tls.get_connection to the open TLS carrier. The fixed
//! transport record contains only public selections from the guest's TLS
//! engine. No TLS record, credential or key enters a call argument.

use super::*;

pub(crate) const CARRIER: u32 = (2 << 30) | ID_IOCTL | 0x64;
pub(crate) const BIND: u32 = (1 << 30) | (24 << 16) | ((b'3' as u32) << 8) | 0x65;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedTls {
    pub version: u16,
    pub cipher: u16,
    pub group: Option<u16>,
    /// One-based index into the door's ALPN list. Zero means no selection.
    pub alpn: u8,
    pub resumed: bool,
}

impl NegotiatedTls {
    pub fn encode(self) -> [u8; 8] {
        let mut bytes = [0; 8];
        bytes[..2].copy_from_slice(&self.version.to_be_bytes());
        bytes[2..4].copy_from_slice(&self.cipher.to_be_bytes());
        bytes[4..6].copy_from_slice(&self.group.unwrap_or(0).to_be_bytes());
        bytes[6] = self.alpn;
        bytes[7] = u8::from(self.resumed);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let [v1, v2, c1, c2, g1, g2, alpn, resumed @ 0..=1] = *bytes else { return None };
        let group = u16::from_be_bytes([g1, g2]);
        Some(Self {
            version: u16::from_be_bytes([v1, v2]),
            cipher: u16::from_be_bytes([c1, c2]),
            group: (group != 0).then_some(group),
            alpn,
            resumed: resumed != 0,
        })
    }
}

impl MountedNamespace {
    pub fn read_tls_connection(&self, carrier: &BrowserCarrier, info: NegotiatedTls) -> Result<Value> {
        ensure!(self.instance_uuid()? == carrier.instance, "TLS carrier mount changed");
        let stream = carrier.file.upgrade().context("TLS carrier ended")?;
        self.invoke_with("plugins/tls/operations/get_connection/call", serde_json::json!({}), false,
            |plugin, method, declaration, args| {
                self.call_with(plugin, method, declaration, args, |file, bytes| {
                    let id = exchange_id(stream.get_ref(), CARRIER, uuid::Uuid::nil())?;
                    let mut record = [0u8; 24];
                    record[..16].copy_from_slice(id.as_bytes());
                    record[16..].copy_from_slice(&info.encode());
                    // SAFETY: BIND reads exactly this initialized 24-byte record.
                    let rc = unsafe {
                        libc::ioctl(file.as_raw_fd(), BIND as libc::c_ulong, record.as_ptr())
                    };
                    if rc != 0 { return Err(std::io::Error::last_os_error().into()); }
                    drop(stream);
                    execute_descriptor(&file, bytes, plugin, method, declaration)
                })
            },
        )
    }
}
