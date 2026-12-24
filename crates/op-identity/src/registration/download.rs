//! Encrypted, expiring, single-use delivery of ordinary WireGuard configuration.
//! The existing issuer/ingress must authorize ticket creation and check
//! current eligibility and generation at redemption. This module deliberately
//! exposes no listener, email path, reverse proxy, or identity mint.

use aes_gcm::{Aes256Gcm, Nonce, aead::{Aead, KeyInit, Payload}};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"WGD1";
const HEADER_LEN: usize = 4 + 32 + 32 + 8 + 8 + 12;
const MAX_CONFIG: usize = 8192;
const MAX_TTL: i64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DownloadBinding {
    pub root_public: [u8; 32],
    pub login_public: [u8; 32],
    pub login_generation: u64,
}

/// Bearer secret; no Debug, Clone or Serialize. Convey the string only in
/// the approved link fragment or secret response, not a logged request URL.
pub struct DownloadToken(Zeroizing<[u8; 32]>);

impl DownloadToken {
    pub fn from_fragment(value: &str) -> Result<Self> {
        ensure!(value.len() == 43, "invalid download credential");
        let decoded = Zeroizing::new(URL_SAFE_NO_PAD.decode(value.as_bytes()).map_err(|_| anyhow!("invalid download credential"))?);
        ensure!(decoded.len() == 32 && URL_SAFE_NO_PAD.encode(decoded.as_slice()) == value, "noncanonical download credential");
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&decoded[..]);
        Ok(Self(out))
    }

    pub fn fragment(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.0.as_slice()))
    }

    fn ticket_id(&self) -> String {
        hex::encode(Sha256::digest(self.0.as_slice()))
    }

    fn key(&self) -> Result<Zeroizing<[u8; 32]>> {
        let mut k = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, self.0.as_slice()).expand(b"3tched/wg-download/v1", &mut *k)
            .map_err(|_| anyhow!("download encryption failed"))?;
        Ok(k)
    }
}

fn check_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    ensure!(meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
        "download store must be owned by the issuer and private");
    // Download capabilities must not survive a storage snapshot restore.
    // Only the temporary ticket spool is volatile, never the root store.
    use std::os::fd::AsRawFd;
    let handle = File::open(dir)?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    ensure!(unsafe { libc::fstatfs(handle.as_raw_fd(), stat.as_mut_ptr()) } == 0, "download store filesystem unavailable");
    let stat = unsafe { stat.assume_init() };
    ensure!(stat.f_type as u64 == 0x01021994, "download store must be volatile tmpfs");
    Ok(())
}

fn decode<const N: usize>(slice: &[u8]) -> Result<[u8; N]> {
    slice.try_into().map_err(|_| anyhow!("malformed download"))
}

/// Create only after the existing issuer verifies the active registered peer,
/// canonical root and current eligibility. This is a delivery capability, not
/// an identity or access grant. The ticket is encrypted under the random token.
pub fn issue(
    dir: &Path, binding: DownloadBinding, now: i64, ttl: i64, config: &str,
) -> Result<DownloadToken> {
    check_dir(dir)?;
    ensure!(ttl > 0 && ttl <= MAX_TTL, "invalid download expiration");
    ensure!(!config.is_empty() && config.len() <= MAX_CONFIG, "invalid configuration length");
    let expires = now.checked_add(ttl).ok_or_else(|| anyhow!("download expiration overflow"))?;
    let mut token = DownloadToken(Zeroizing::new([0u8; 32]));
    OsRng.try_fill_bytes(&mut *token.0).map_err(|_| anyhow!("OS RNG unavailable"))?;
    let mut nonce = [0u8; 12];
    OsRng.try_fill_bytes(&mut nonce).map_err(|_| anyhow!("OS RNG unavailable"))?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend(binding.root_public);
    header.extend(binding.login_public);
    header.extend(binding.login_generation.to_be_bytes());
    header.extend(expires.to_be_bytes());
    header.extend(nonce);
    let key = token.key()?;
    let aead = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| anyhow!("invalid download encryption key"))?;
    let ciphertext = aead.encrypt(Nonce::from_slice(&nonce), Payload { msg: config.as_bytes(), aad: &header })
        .map_err(|_| anyhow!("configuration encryption failed"))?;
    let path = dir.join(format!("{}.ticket", token.ticket_id()));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    file.write_all(&header)?;
    file.write_all(&ciphertext)?;
    file.sync_all()?;
    File::open(dir)?.sync_all()?;
    Ok(token)
}

/// Redeem only once on a volatile, non-snapshotted filesystem. `authorize`
/// must check the current authoritative binding and eligibility. The consume
/// marker is exclusive and issued tickets are lost, not restored, on reboot.
/// Never return the decrypted file until the durable consume marker is synced.
pub fn redeem(
    dir: &Path, token: DownloadToken, now: i64,
    authorize: impl FnOnce(&str, &DownloadBinding) -> Result<()>,
) -> Result<Zeroizing<String>> {
    check_dir(dir)?;
    let id = token.ticket_id();
    let path = dir.join(format!("{id}.ticket"));
    let marker = dir.join(format!("{id}.consumed"));
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file() && metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0
        && metadata.len() <= (HEADER_LEN + MAX_CONFIG + 16) as u64, "invalid download ticket");
    let mut bytes = Vec::new();
    file.take((HEADER_LEN + MAX_CONFIG + 17) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() > HEADER_LEN + 16 && bytes.len() <= HEADER_LEN + MAX_CONFIG + 16 && &bytes[..4] == MAGIC,
        "malformed download ticket");
    let binding = DownloadBinding {
        root_public: decode(&bytes[4..36])?,
        login_public: decode(&bytes[36..68])?,
        login_generation: u64::from_be_bytes(decode(&bytes[68..76])?),
    };
    let expires = i64::from_be_bytes(decode(&bytes[76..84])?);
    ensure!(now < expires && expires.checked_sub(now).is_some_and(|n| n <= MAX_TTL), "download expired");
    let key = token.key()?;
    let aead = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| anyhow!("invalid download key"))?;
    let clear = Zeroizing::new(aead.decrypt(Nonce::from_slice(&bytes[84..96]), Payload { msg: &bytes[HEADER_LEN..], aad: &bytes[..HEADER_LEN] })
        .map_err(|_| anyhow!("download credential invalid"))?);
    let config = std::str::from_utf8(&clear).map_err(|_| anyhow!("malformed WireGuard configuration"))?;
    // Independent current authority and local exclusive durable consume.
    // A failed or racing redemption never receives the config.
    authorize(&id, &binding)?;
    let mark = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&marker)?;
    mark.sync_all()?;
    File::open(dir)?.sync_all()?;
    fs::remove_file(path)?;
    File::open(dir)?.sync_all()?;
    Ok(Zeroizing::new(config.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn expires_and_consumes() {
        let dir = tempfile::Builder::new().tempdir_in("/dev/shm").unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let binding = DownloadBinding { root_public: [1; 32], login_public: [2; 32], login_generation: 7 };
        let token = issue(dir.path(), binding, 1000, 60, "[Interface]\nPrivateKey = confidential\n").unwrap();
        let fragment = token.fragment();
        let data = redeem(dir.path(), token, 1001, |_, seen| {
            ensure!(*seen == binding, "wrong binding");
            Ok(())
        }).unwrap();
        assert!(data.contains("confidential"));
        assert!(redeem(dir.path(), DownloadToken::from_fragment(&fragment).unwrap(), 1002, |_, _| Ok(())).is_err());
        let expired = issue(dir.path(), binding, 1000, 10, "[Interface]\n").unwrap();
        assert!(redeem(dir.path(), expired, 1010, |_, _| Ok(())).is_err());
    }
}
