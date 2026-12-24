//! Host privacy fabric provisioning belongs to an admitted backend plugin.
//! Web enrollment has no sealed method for this multi-step operation.

use anyhow::{Result, bail};

/// Whether a verified sign-up can be given its container on this host. Sign-up
/// stays closed while this is false, so nobody is sent a link that cannot be
/// finished. It must change together with `ensure_host_privacy_network`.
pub const PROVISIONING_AVAILABLE: bool = false;

pub async fn ensure_host_privacy_network() -> Result<()> {
    bail!("privacy network provisioning requires a schema-declared backend method")
}
