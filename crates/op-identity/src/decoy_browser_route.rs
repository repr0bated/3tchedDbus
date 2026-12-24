//! Decoy-only helpers shared by the login issuer and browser carrier.

use std::ffi::CString;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use ed25519_dalek::SigningKey;
use tokio::net::TcpSocket;

/// Load the existing 32-byte Decoy Ed25519 seed. Base64 or hex is accepted.
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspecting signing key {}", path.display()))?;
    anyhow::ensure!(metadata.is_file(), "Decoy signing key is not a regular file");
    anyhow::ensure!(metadata.uid() == 0, "Decoy signing key is not root-owned");
    anyhow::ensure!(
        metadata.mode() & 0o7777 == 0o600,
        "Decoy signing key mode must be 0600"
    );
    anyhow::ensure!(metadata.nlink() == 1, "Decoy signing key has multiple links");
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading signing key {}", path.display()))?;
    let raw = raw.trim();
    let bytes = match base64::engine::general_purpose::STANDARD.decode(raw) {
        Ok(bytes) => bytes,
        Err(_) => hex::decode(raw).context("signing key is neither base64 nor hex")?,
    };
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("signing key must be exactly 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Exact peer lookup used only to join a later socket to its saved lease.
/// Wide routes and ambiguous host routes are rejected.
pub async fn pubkey_for_ip(
    iface: &str,
    peer_ip: IpAddr,
    deadline: Duration,
) -> Result<String> {
    let peer = kernel_pubkey_for_ip(iface, peer_ip, deadline).await?;
    crate::registration::peers::resolve_kernel_peer(&peer, peer_ip, chrono::Utc::now().timestamp())
}

pub async fn kernel_pubkey_for_ip(
    iface: &str,
    peer_ip: IpAddr,
    deadline: Duration,
) -> Result<String> {
    anyhow::ensure!(!deadline.is_zero(), "WireGuard lookup deadline must be positive");
    let mut command = tokio::process::Command::new("wg");
    command
        .args(["show", iface, "allowed-ips"])
        .kill_on_drop(true);
    let out = tokio::time::timeout(deadline, command.output())
        .await
        .map_err(|_| anyhow!("`wg show {iface} allowed-ips` timed out"))?
        .context("running `wg show`")?;
    if !out.status.success() {
        bail!("`wg show {iface} allowed-ips` failed");
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut found: Option<String> = None;
    for line in stdout.lines() {
        let mut parts = line.split('\t');
        let (Some(pubkey), Some(ips)) = (parts.next(), parts.next()) else {
            continue;
        };
        for entry in ips
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty() && *entry != "(none)")
        {
            let Some((addr, prefix)) = entry.rsplit_once('/') else {
                continue;
            };
            let Ok(addr) = addr.parse::<IpAddr>() else {
                continue;
            };
            let host_prefix = match addr {
                IpAddr::V4(_) => "32",
                IpAddr::V6(_) => "128",
            };
            if prefix != host_prefix || addr != peer_ip {
                continue;
            }
            match &found {
                Some(previous) if previous != pubkey => {
                    bail!("ambiguous host route for {peer_ip} on {iface}")
                }
                Some(_) => {}
                None => found = Some(pubkey.to_owned()),
            }
        }
    }
    found.ok_or_else(|| anyhow!("no exact host route for {peer_ip} on {iface}"))
}

pub fn reusable_tcp_socket(listen: SocketAddr) -> Result<TcpSocket> {
    let socket = if listen.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    Ok(socket)
}

pub fn bind_wireguard_socket(iface: &str, listen: SocketAddr) -> Result<TcpSocket> {
    verify_listen_interface(iface, listen.ip())?;
    let wg = Command::new("wg")
        .args(["show", iface, "public-key"])
        .output()
        .context("checking selected WireGuard interface")?;
    if !wg.status.success() || wg.stdout.is_empty() {
        bail!("{iface} is not an available WireGuard interface");
    }
    let name = CString::new(iface).context("interface name contains NUL")?;
    let socket = reusable_tcp_socket(listen)?;
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("binding listener to WireGuard interface {iface}"));
    }
    Ok(socket)
}

fn verify_listen_interface(iface: &str, listen: IpAddr) -> Result<()> {
    let name = CString::new(iface).context("interface name contains NUL")?;
    if unsafe { libc::if_nametoindex(name.as_ptr()) } == 0 {
        bail!("WireGuard interface {iface} does not exist");
    }
    let mut addresses: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addresses) } != 0 {
        return Err(std::io::Error::last_os_error()).context("enumerating interface addresses");
    }
    let mut current = addresses;
    let mut found = false;
    while !current.is_null() {
        let entry = unsafe { &*current };
        if !entry.ifa_addr.is_null() && !entry.ifa_name.is_null() {
            let address = unsafe { &*entry.ifa_addr };
            let assigned = match address.sa_family as i32 {
                libc::AF_INET => {
                    let addr = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
                    Some(IpAddr::V4(std::net::Ipv4Addr::from(
                        addr.sin_addr.s_addr.to_ne_bytes(),
                    )))
                }
                libc::AF_INET6 => {
                    let addr = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in6) };
                    Some(IpAddr::V6(std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr)))
                }
                _ => None,
            };
            let observed_iface = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) };
            if matches_interface_address(
                name.as_bytes(),
                listen,
                observed_iface.to_bytes(),
                assigned,
            ) {
                found = true;
                break;
            }
        }
        current = entry.ifa_next;
    }
    unsafe { libc::freeifaddrs(addresses) };
    if !found {
        bail!("listen address {listen} is not assigned to WireGuard interface {iface}");
    }
    Ok(())
}

pub fn matches_interface_address(
    iface: &[u8],
    listen: IpAddr,
    observed_iface: &[u8],
    assigned: Option<IpAddr>,
) -> bool {
    iface == observed_iface && assigned == Some(listen)
}
