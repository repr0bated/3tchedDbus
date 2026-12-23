//! A human proposal decision travels only on the open browser carrier that
//! received the proposal. The guest names that carrier by the descriptor ID
//! only its holder can read; no header, client ID or JSON property can.

use super::*;

pub(crate) const PLUGIN: &str = "gemma_brain";
pub(crate) const DECIDE: &str = "decide_ui_proposal";
pub(crate) const BIND: u32 = (1 << 30) | ID_IOCTL | 0x66;

impl MountedNamespace {
    /// The exclusive confirmations selection, delivered to this carrier.
    pub fn confirmations_selection(&self, carrier: &BrowserCarrier) -> Result<crate::publication::Request> {
        ensure!(self.instance_uuid()? == carrier.instance, "confirmation carrier mount changed");
        let stream = carrier.file.upgrade().context("confirmation carrier ended")?;
        let id = exchange_id(stream.get_ref(), tls::CARRIER, uuid::Uuid::nil())?;
        Ok(crate::publication::Request::SubscribeConfirmations(id))
    }

    /// Submit `{proposal_id, revision, decision}` through the call file,
    /// bound to this carrier before any argument byte is written.
    pub fn decide_ui_proposal(&self, carrier: &BrowserCarrier, arguments: Value) -> Result<Value> {
        ensure!(self.instance_uuid()? == carrier.instance, "decision carrier mount changed");
        let stream = carrier.file.upgrade().context("decision carrier ended")?;
        let path = format!("plugins/{PLUGIN}/operations/{DECIDE}/call");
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
