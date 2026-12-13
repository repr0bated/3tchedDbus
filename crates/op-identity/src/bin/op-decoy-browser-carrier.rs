//! Separate Decoy browser carrier.
//!
//! It joins an exact WireGuard /32 or /128 peer binding to a saved login
//! lease, refreshes the host owner with signed BIND, sends signed OPEN, waits
//! for both ACKs, then copies untouched TCP bytes.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::SigningKey;
use op_identity::browser_route_carrier::{
    CarrierFrameKind, MAX_FRAME_LIFETIME_SECS, SignedCarrierFrame, connect_and_wait_ack,
    rolling_frame_expiry,
};
use op_identity::browser_route_lease::{
    BrowserRouteLeaseStore, DEFAULT_LEASE_DIR, DEFAULT_MAX_ACTIVE_LEASES,
};
use op_identity::decoy_browser_route::{
    bind_wireguard_socket, load_signing_key, pubkey_for_ip,
};
use tokio::io::copy_bidirectional;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

const DEFAULT_LISTEN: &str = "10.0.0.1:18443";
const DEFAULT_IFACE: &str = "wg-opdbus";
const DEFAULT_KEY_PATH: &str = "/etc/opdbus/decoy-signing-key";
const DEFAULT_KEY_ID_PATH: &str = "/etc/opdbus/decoy-key-id";
// Host admission may spend up to 5s connecting to the bridge and 10s on the
// control exchange. Keep each carrier exchange bounded with scheduling margin.
const DEFAULT_HOST_TIMEOUT_SECS: u64 = 25;
const MIN_HOST_TIMEOUT_SECS: u64 = 20;
const MAX_HOST_TIMEOUT_SECS: u64 = 60;
const DEFAULT_WG_LOOKUP_TIMEOUT_SECS: u64 = 2;
const DEFAULT_MAX_CONNECTIONS: usize = 128;
// Re-BIND an active connection well inside the rolling frame window so the
// host route outlives the 900s frame cap only while lease and tunnel persist.
const RENEW_INTERVAL: Duration = Duration::from_secs((MAX_FRAME_LIFETIME_SECS / 3) as u64);

struct Config {
    listen: SocketAddr,
    iface: String,
    host_carrier: SocketAddr,
    host_timeout: Duration,
    wg_lookup_timeout: Duration,
}

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|value| value == name)
        .and_then(|index| args.get(index + 1).cloned())
}

fn read_setting(path: &str) -> Result<String> {
    let value = std::fs::read_to_string(path)
        .with_context(|| format!("reading setting {path}"))?
        .trim()
        .to_owned();
    ensure!(!value.is_empty(), "setting {path} is empty");
    Ok(value)
}

async fn carry(
    mut browser: TcpStream,
    peer: SocketAddr,
    cfg: Arc<Config>,
    leases: Arc<BrowserRouteLeaseStore>,
    signing_key: Arc<SigningKey>,
    key_id: Arc<str>,
) -> Result<()> {
    let pubkey = pubkey_for_ip(&cfg.iface, peer.ip(), cfg.wg_lookup_timeout).await?;
    let now = chrono::Utc::now().timestamp();
    let lease = leases.lookup_active_route(&pubkey, peer.ip(), now)?;
    // One rolling expiry per connection: BIND and OPEN carry the same value,
    // bounded by the frame cap and never past the login lease.
    let frame_expiry = rolling_frame_expiry(lease.expires_at, now);
    let bind = SignedCarrierFrame::sign(
        CarrierFrameKind::Bind,
        lease.session_id,
        lease.generation,
        now,
        frame_expiry,
        key_id.as_ref(),
        &signing_key,
    )?;
    let acknowledged_bind =
        connect_and_wait_ack(cfg.host_carrier, &bind, cfg.host_timeout).await?;
    drop(acknowledged_bind);

    // Logout marks the file Revoking before its network REVOKE. Re-open the
    // atomic lease after the BIND await so a concurrent logout, login refresh,
    // or replacement cannot proceed using stale host-control metadata.
    let current = leases.lookup_active_route(
        &pubkey,
        peer.ip(),
        chrono::Utc::now().timestamp(),
    )?;
    ensure!(
        current == lease,
        "browser route lease changed during host bind"
    );
    let open = SignedCarrierFrame::sign(
        CarrierFrameKind::Open,
        current.session_id,
        current.generation,
        chrono::Utc::now().timestamp(),
        frame_expiry,
        key_id.as_ref(),
        &signing_key,
    )?;
    let mut host = connect_and_wait_ack(cfg.host_carrier, &open, cfg.host_timeout).await?;
    ensure!(
        leases.lookup_active_route(
            &pubkey,
            peer.ip(),
            chrono::Utc::now().timestamp(),
        )? == current,
        "browser route lease changed during host open"
    );
    // The host's retained route control is the lifetime owner. While bytes
    // flow, renew it with a fresh signed BIND for the same generation; a lost
    // tunnel binding, logout tombstone, replaced generation or refused BIND
    // ends this socket (fail closed).
    let renewal = async {
        loop {
            tokio::time::sleep(RENEW_INTERVAL).await;
            let current_key = pubkey_for_ip(&cfg.iface, peer.ip(), cfg.wg_lookup_timeout).await?;
            ensure!(current_key == pubkey, "WireGuard peer changed during browser stream");
            let now = chrono::Utc::now().timestamp();
            let renewed = leases.lookup_active_route(&pubkey, peer.ip(), now)?;
            ensure!(
                renewed.session_id == current.session_id
                    && renewed.generation == current.generation,
                "browser route generation changed during stream"
            );
            let bind = SignedCarrierFrame::sign(
                CarrierFrameKind::Bind,
                renewed.session_id,
                renewed.generation,
                now,
                rolling_frame_expiry(renewed.expires_at, now),
                key_id.as_ref(),
                &signing_key,
            )?;
            drop(connect_and_wait_ack(cfg.host_carrier, &bind, cfg.host_timeout).await?);
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {
        copied = copy_bidirectional(&mut browser, &mut host) => {
            copied?;
            Ok(())
        }
        renewed = renewal => renewed,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let host_carrier = match arg("--host-carrier") {
        Some(value) => value,
        None => match arg("--host-carrier-file") {
            Some(path) => read_setting(&path)?,
            None => std::env::var("OP_BROWSER_ROUTE_HOST_CARRIER").context(
                "--host-carrier, --host-carrier-file, or OP_BROWSER_ROUTE_HOST_CARRIER is required",
            )?,
        },
    };
    let cfg = Arc::new(Config {
        listen: arg("--listen")
            .unwrap_or_else(|| DEFAULT_LISTEN.to_owned())
            .parse()
            .context("parsing --listen")?,
        iface: arg("--iface").unwrap_or_else(|| DEFAULT_IFACE.to_owned()),
        host_carrier: host_carrier
            .parse()
            .context("parsing host browser carrier address")?,
        host_timeout: Duration::from_secs(
            arg("--host-timeout")
                .map(|value| value.parse::<u64>())
                .transpose()
                .context("parsing --host-timeout")?
                .unwrap_or(DEFAULT_HOST_TIMEOUT_SECS),
        ),
        wg_lookup_timeout: Duration::from_secs(
            arg("--wg-lookup-timeout")
                .map(|value| value.parse::<u64>())
                .transpose()
                .context("parsing --wg-lookup-timeout")?
                .unwrap_or(DEFAULT_WG_LOOKUP_TIMEOUT_SECS),
        ),
    });
    if cfg.listen.ip().is_unspecified()
        || cfg.host_carrier.ip().is_unspecified()
        || cfg.wg_lookup_timeout.is_zero()
    {
        bail!("carrier listen, host address, and lookup timeout must be explicit and nonzero");
    }
    ensure!(
        (MIN_HOST_TIMEOUT_SECS..=MAX_HOST_TIMEOUT_SECS)
            .contains(&cfg.host_timeout.as_secs()),
        "host acknowledgement timeout must be between {MIN_HOST_TIMEOUT_SECS} and {MAX_HOST_TIMEOUT_SECS} seconds"
    );
    let max_connections = arg("--max-connections")
        .map(|value| value.parse::<usize>())
        .transpose()
        .context("parsing --max-connections")?
        .unwrap_or(DEFAULT_MAX_CONNECTIONS);
    ensure!(max_connections > 0, "--max-connections must be positive");

    let lease_dir = PathBuf::from(
        arg("--lease-dir").unwrap_or_else(|| DEFAULT_LEASE_DIR.to_owned()),
    );
    let leases = Arc::new(BrowserRouteLeaseStore::open_reader(
        &lease_dir,
        DEFAULT_MAX_ACTIVE_LEASES,
    )?);
    let key_path = PathBuf::from(arg("--key").unwrap_or_else(|| DEFAULT_KEY_PATH.to_owned()));
    let signing_key = Arc::new(load_signing_key(&key_path)?);
    let key_id: Arc<str> = match arg("--key-id") {
        Some(value) => value.into(),
        None => read_setting(
            &arg("--key-id-file").unwrap_or_else(|| DEFAULT_KEY_ID_PATH.to_owned()),
        )?
        .into(),
    };

    let socket = bind_wireguard_socket(&cfg.iface, cfg.listen)?;
    socket
        .bind(cfg.listen)
        .with_context(|| format!("binding {}", cfg.listen))?;
    let listener = socket.listen(128).context("listening for browser TLS")?;
    let permits = Arc::new(Semaphore::new(max_connections));
    println!(
        "op-decoy-browser-carrier listening on {} iface={} host_carrier={} lease_dir={} max_connections={}",
        cfg.listen,
        cfg.iface,
        cfg.host_carrier,
        lease_dir.display(),
        max_connections
    );

    loop {
        let (browser, peer) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(browser);
            continue;
        };
        let cfg = Arc::clone(&cfg);
        let leases = Arc::clone(&leases);
        let signing_key = Arc::clone(&signing_key);
        let key_id = Arc::clone(&key_id);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = carry(browser, peer, cfg, leases, signing_key, key_id).await {
                eprintln!("browser carrier denied or ended: {error}");
            }
        });
    }
}
