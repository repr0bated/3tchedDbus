//! A Linux provider's attachment travels only on the open carrier that
//! holds its connection. The guest names that carrier by the descriptor ID
//! only its holder can read, and the call file is bound to it before any
//! argument byte, with an operation ID the mount allocates.

use super::*;

pub(crate) const PLUGIN: &str = "browser_carrier";
pub(crate) const BEGIN: &str = "begin_provider_attachment";
pub(crate) const COMPLETE: &str = "complete_provider_attachment";
pub(crate) const ACKNOWLEDGE: &str = "acknowledge_provider_revocation";
pub(crate) const BIND: u32 = (1 << 30) | ID_IOCTL | 0x67;

pub(crate) fn is_attachment(plugin: &str, method: &str) -> bool {
    plugin == PLUGIN && matches!(method, BEGIN | COMPLETE | ACKNOWLEDGE)
}

impl MountedNamespace {
    /// One step of `challenge → proof → attached` for the provider on this
    /// carrier: begin, complete, or acknowledge the merged revocation pair.
    pub fn attach_provider(&self, carrier: &BrowserCarrier, method: &str, arguments: Value) -> Result<Value> {
        ensure!(is_attachment(PLUGIN, method), "not a provider attachment step");
        ensure!(self.instance_uuid()? == carrier.instance, "provider carrier mount changed");
        let stream = carrier.file.upgrade().context("provider carrier ended")?;
        let path = format!("plugins/{PLUGIN}/operations/{method}/call");
        self.invoke_with(&path, arguments, true, |plugin, method, declaration, args| {
            self.call_with(plugin, method, declaration, args, |file, bytes| {
                let id = exchange_id(stream.get_ref(), tls::CARRIER, uuid::Uuid::nil())?;
                // SAFETY: BIND reads exactly this initialized 16-byte ID.
                let rc = unsafe {
                    libc::ioctl(file.as_raw_fd(), BIND as libc::c_ulong, id.as_bytes().as_ptr())
                };
                if rc != 0 { return Err(std::io::Error::last_os_error().into()); }
                execute_descriptor(&file, bytes, plugin, method, declaration)
            })
        })
    }
}
