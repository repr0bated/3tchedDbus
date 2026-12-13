//! Oracle decoy assertion issuer.
//!
//! Runs on the decoy — the sole incoming WireGuard termination point. A human's
//! tunnel is verified by the kernel at handshake; this service turns that
//! kernel-level fact into a short-lived Ed25519-signed `OracleIdentityAssertion`
//! and, for browser login, atomically binds the derived lifetime session to the
//! host route owner before returning success.
//!
//! Arrival-triggered: peer state is read when a request lands, never polled.
//!
//! Two doors for the same kernel-verified fact:
//! - `GET /assertion` — the base64 OIA1 envelope as `text/plain`, consumed by
//!   the bridge's Rust acquisition client.
//! - `GET /identity/self` — the same envelope as JSON in the shape the 3tched
//!   UI parses (`{door, identity:{kind:"oia1", assertion}, expires_at}`), with
//!   CORS for the configured UI origin. The returned shared door is usable only
//!   after the signed BIND has been ACKed and its root-only lease committed.
//!
//! The listener MUST be bound to a WireGuard inner address so that reaching it
//! already implies a completed handshake. Binding it to a public address would
//! let anyone mint an assertion for any inner IP they can name. On the decoy
//! that interface is `wg-opdbus` (`10.0.0.1/24`): the identity WireGuard that
//! human devices terminate on. The host is never a peer of it (the former
//! `mkdrt` link is retired); the decoy's `10.0.0.1` VIP reaches the host over
//! the WARP/Xray leg.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use ed25519_dalek::SigningKey;
use op_identity::browser_route_carrier::{
    CarrierFrameKind, SignedCarrierFrame, connect_and_wait_ack, rolling_frame_expiry,
};
use op_identity::browser_route_lease::{
    BrowserRouteLease, BrowserRouteLeaseStore, DEFAULT_LEASE_DIR, DEFAULT_MAX_ACTIVE_LEASES,
    LOGIN_ROUTE_UNTIL_REVOKED,
};
use op_identity::decoy_browser_route::{
    bind_wireguard_socket, load_signing_key, pubkey_for_ip,
};
#[cfg(test)]
use op_identity::decoy_browser_route::{matches_interface_address, reusable_tcp_socket};
use op_identity::oracle_assertion::DecoyIssuer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};

const DEFAULT_LISTEN: &str = "10.0.0.1:51888";
const DEFAULT_IFACE: &str = "wg-opdbus";
const DEFAULT_KEY_PATH: &str = "/etc/opdbus/decoy-signing-key";
const DEFAULT_KEY_ID_PATH: &str = "/etc/opdbus/decoy-key-id";
const DEFAULT_TTL_SECS: u64 = 300;
// Host admission may spend up to 5s connecting to the bridge and 10s on the
// control exchange. Keep one bounded deadline with enough scheduling margin.
const DEFAULT_CARRIER_TIMEOUT_SECS: u64 = 25;
const MIN_CARRIER_TIMEOUT_SECS: u64 = 20;
const MAX_CARRIER_TIMEOUT_SECS: u64 = 60;
const DEFAULT_WG_LOOKUP_TIMEOUT_SECS: u64 = 2;
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 5;
const DEFAULT_MAX_REQUESTS: usize = 128;
const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;

struct Config {
    listen: SocketAddr,
    iface: String,
    ttl: Duration,
    /// Exact browser origins allowed to fetch `/identity/self` cross-origin
    /// (the 3tched UI pages). Empty means no CORS headers are emitted.
    allowed_origins: Vec<String>,
    /// The shared HTTPS URL the UI should dial after admitted login.
    door: String,
    host_carrier: SocketAddr,
    carrier_timeout: Duration,
    wg_lookup_timeout: Duration,
    request_timeout: Duration,
}

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn arg_or_file(value_arg: &str, file_arg: &str) -> Result<Option<String>> {
    if let Some(value) = arg(value_arg) {
        return Ok(Some(value));
    }
    let Some(path) = arg(file_arg) else {
        return Ok(None);
    };
    let value = std::fs::read_to_string(&path)
        .with_context(|| format!("reading setting {path}"))?
        .trim()
        .to_owned();
    anyhow::ensure!(!value.is_empty(), "setting {path} is empty");
    Ok(Some(value))
}

async fn publish_route_frame(
    kind: CarrierFrameKind,
    lease: &BrowserRouteLease,
    signing_key: &SigningKey,
    key_id: &str,
    cfg: &Config,
) -> Result<()> {
    let now = chrono::Utc::now().timestamp();
    let frame = SignedCarrierFrame::sign(
        kind,
        lease.session_id,
        lease.generation,
        now,
        rolling_frame_expiry(lease.expires_at, now),
        key_id,
        signing_key,
    )?;
    let _acknowledged = connect_and_wait_ack(cfg.host_carrier, &frame, cfg.carrier_timeout).await?;
    Ok(())
}

async fn respond(stream: &mut TcpStream, status: &str, body: &str) -> Result<()> {
    respond_with(stream, status, "text/plain", None, body).await
}

async fn respond_with(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    cors_origin: Option<&str>,
    body: &str,
) -> Result<()> {
    let cors = cors_origin
        .map(|origin| format!("Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let msg = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nCache-Control: no-store, max-age=0\r\nPragma: no-cache\r\nExpires: 0\r\n{cors}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(msg.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// The request's `Origin` header when it is one of the configured UI origins.
/// Exact string match; an unlisted origin gets no CORS header and the browser
/// refuses the response.
fn allowed_origin<'a>(req: &str, cfg: &'a Config) -> Option<&'a str> {
    let origin = req.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("origin").then(|| value.trim())
    })?;
    cfg.allowed_origins
        .iter()
        .find(|allowed| allowed.as_str() == origin)
        .map(String::as_str)
}

/// Reject rebinding to the tunnel address through an attacker-owned hostname.
/// A browser on the tunnel must address the issuer by its configured IP.
fn request_host_matches_listener(req: &str, cfg: &Config) -> bool {
    let expected = cfg.listen.to_string();
    req.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("host").then(|| value.trim())
    }) == Some(expected.as_str())
}

async fn read_request_headers(stream: &mut TcpStream, deadline: Duration) -> Result<String> {
    let bytes = tokio::time::timeout(deadline, async {
        let mut bytes = Vec::with_capacity(1024);
        loop {
            anyhow::ensure!(
                bytes.len() < MAX_REQUEST_HEADER_BYTES,
                "request headers exceed byte limit"
            );
            let remaining = MAX_REQUEST_HEADER_BYTES - bytes.len();
            let mut chunk = [0u8; 1024];
            let chunk_limit = remaining.min(chunk.len());
            let read = stream
                .read(&mut chunk[..chunk_limit])
                .await
                .context("read request headers")?;
            anyhow::ensure!(read != 0, "request closed before headers completed");
            bytes.extend_from_slice(&chunk[..read]);
            if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(bytes).context("request headers are not UTF-8")
    })
    .await
    .context("request header timeout")??;
    Ok(bytes)
}

async fn handle(
    mut stream: TcpStream,
    peer: SocketAddr,
    issuer: &DecoyIssuer,
    signing_key: &SigningKey,
    leases: &BrowserRouteLeaseStore,
    cfg: &Config,
    route_transition: &Mutex<()>,
) {
    let req = match read_request_headers(&mut stream, cfg.request_timeout).await {
        Ok(req) => req,
        Err(error) => {
            eprintln!("invalid request headers from {peer}: {error:#}");
            let _ = respond(&mut stream, "400 Bad Request", "invalid request headers\n").await;
            return;
        }
    };
    let mut request_line = req.lines().next().unwrap_or_default().split_whitespace();
    let method = request_line.next().unwrap_or_default();
    let path = request_line
        .next()
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/");

    if method == "GET" && path == "/healthz" {
        let _ = respond(&mut stream, "200 OK", "ok\n").await;
        return;
    }
    let json_pickup = method == "GET" && path == "/identity/self";
    let assertion_pickup = method == "GET" && path == "/assertion";
    let logout = method == "POST" && path == "/identity/logout";
    if !assertion_pickup && !json_pickup && !logout {
        let _ = respond(&mut stream, "404 Not Found", "not found\n").await;
        return;
    }
    if !request_host_matches_listener(&req, cfg) {
        let _ = respond(&mut stream, "403 Forbidden", "invalid issuer host\n").await;
        return;
    }
    let has_origin = req.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.eq_ignore_ascii_case("origin"))
    });
    if logout && has_origin && allowed_origin(&req, cfg).is_none() {
        let _ = respond(&mut stream, "403 Forbidden", "invalid logout origin\n").await;
        return;
    }
    let cors_origin = json_pickup.then(|| allowed_origin(&req, cfg)).flatten();

    // The source address of a connection that arrived on the WG inner address
    // is the kernel's own verdict about which peer this is.
    let inner_ip = peer.ip();
    let pubkey = match pubkey_for_ip(&cfg.iface, inner_ip, cfg.wg_lookup_timeout).await {
        Ok(pk) => pk,
        Err(e) => {
            eprintln!("deny {inner_ip}: {e}");
            let _ = respond(
                &mut stream,
                "403 Forbidden",
                "no verified peer for source\n",
            )
            .await;
            return;
        }
    };

    // The listener handles sockets concurrently so a bounded host ACK wait
    // cannot block the accept loop. Serialize the login/logout
    // transaction itself: prepare/BIND/commit and mark/REVOKE/delete must not
    // interleave generations in the single-writer BRL2 store.
    let Ok(_route_transition) = route_transition.try_lock() else {
        let _ = respond(
            &mut stream,
            "503 Service Unavailable",
            "route transition busy\n",
        )
        .await;
        return;
    };
    let now = chrono::Utc::now().timestamp();
    if logout {
        // Publish the tombstone before any network await. New browser sockets
        // now fail closed, and a failed/lost REVOKE can be retried with a fresh
        // signed nonce without reactivating this generation.
        let lease = match leases.mark_route_revoking(&pubkey, inner_ip, now) {
            Ok(lease) => lease,
            Err(error) => {
                eprintln!("logout denied: {error}");
                let _ = respond(&mut stream, "403 Forbidden", "no admitted route\n").await;
                return;
            }
        };
        if let Err(error) = publish_route_frame(
            CarrierFrameKind::Revoke,
            &lease,
            signing_key,
            issuer.key_id(),
            cfg,
        )
        .await
        {
            eprintln!("host route revoke failed: {error}");
            let _ = respond(&mut stream, "503 Service Unavailable", "logout unavailable\n").await;
            return;
        }
        match leases.delete_revoking_if_generation(lease.session_id, lease.generation) {
            Ok(true) => {
                let _ = respond(&mut stream, "200 OK", "logged out\n").await;
            }
            Ok(false) => {
                let _ = respond(&mut stream, "409 Conflict", "route generation changed\n").await;
            }
            Err(error) => {
                eprintln!("local route revoke failed: {error}");
                let _ = respond(&mut stream, "500 Internal Server Error", "logout failed\n").await;
            }
        }
        return;
    }

    let signed = match issuer.issue(&pubkey, inner_ip, cfg.ttl) {
        Ok(signed) => signed,
        Err(error) => {
            eprintln!("assertion issue failed: {error}");
            let _ = respond(&mut stream, "500 Internal Server Error", "issue failed\n").await;
            return;
        }
    };
    let lease = match leases.prepare_login(
        &pubkey,
        inner_ip,
        LOGIN_ROUTE_UNTIL_REVOKED,
        signed.assertion.issued_at,
    ) {
        Ok(lease) => lease,
        Err(error) => {
            eprintln!("route lease preparation failed: {error}");
            let _ = respond(&mut stream, "503 Service Unavailable", "route unavailable\n").await;
            return;
        }
    };
    if let Err(error) = publish_route_frame(
        CarrierFrameKind::Bind,
        &lease,
        signing_key,
        issuer.key_id(),
        cfg,
    )
    .await
    {
        eprintln!("host route bind failed: {error}");
        let _ = respond(&mut stream, "503 Service Unavailable", "route unavailable\n").await;
        return;
    }
    if let Err(error) = leases.commit(&lease) {
        eprintln!("route lease commit failed after host acknowledgement: {error}");
        let _ = respond(&mut stream, "500 Internal Server Error", "route commit failed\n").await;
        return;
    }

    let wire = base64::engine::general_purpose::STANDARD.encode(signed.to_wire());
    if json_pickup {
        let body = pickup_json(&cfg.door, &wire, signed.assertion.expires_at);
        let _ = respond_with(
            &mut stream,
            "200 OK",
            "application/json",
            cors_origin,
            &body,
        )
        .await;
    } else {
        let _ = respond(&mut stream, "200 OK", &wire).await;
    }
}

/// The `/identity/self` body: the shape `3tched.com` `door-config.ts` parses
/// from op-web's same-origin endpoint, so one client path serves both the
/// local SID1 and the remote OIA1 pickup.
fn pickup_json(door: &str, assertion_b64: &str, expires_at: i64) -> String {
    serde_json::json!({
        "door": door,
        "identity": { "kind": "oia1", "assertion": assertion_b64 },
        "expires_at": expires_at,
    })
    .to_string()
}

/// Keys WireGuard terminates on `iface`: the interface's own key and every
/// configured peer. Issuance is refused for any other key.
fn wireguard_keys(iface: &str) -> Result<Vec<String>> {
    let out = Command::new("wg")
        .args(["show", iface, "dump"])
        .output()
        .context("running `wg show dump`")?;
    if !out.status.success() {
        bail!("`wg show {iface} dump` failed");
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut keys = Vec::new();
    for (index, line) in stdout.lines().enumerate() {
        let fields: Vec<&str> = line.split('\t').collect();
        // Line 0: private-key public-key port fwmark. Peers: public-key first.
        let key = if index == 0 {
            fields.get(1)
        } else {
            fields.first()
        };
        if let Some(key) = key.filter(|key| !key.is_empty() && **key != "(none)") {
            keys.push((*key).to_string());
        }
    }
    Ok(keys)
}

/// `op-decoy-issuer issue-identity --pubkey K --catalog-hash H
///  [--nextdns-profile P] [--nextdns-device D] [--iface I] [--key F] [--key-id ID]`
/// (profile falls back to NEXTDNS_PROFILE and is required; device
/// defaults to the session id)
///
/// One-shot: mint and sign the genesis and SID1 for K (IID1) and print it as
/// standard base64. Opens no listener. K must be a key WireGuard terminates
/// on the interface.
fn issue_identity() -> Result<()> {
    use op_identity::issued_identity::{IssueRequest, IssuedIdentity};
    let pubkey = arg("--pubkey").context("--pubkey is required")?;
    let catalog_hash = arg("--catalog-hash").context("--catalog-hash is required")?;
    let iface = arg("--iface").unwrap_or_else(|| DEFAULT_IFACE.to_string());
    anyhow::ensure!(
        wireguard_keys(&iface)?.contains(&pubkey),
        "{pubkey} is not a WireGuard key on {iface}"
    );
    // NextDNS is always sealed: the container's DNS is configured from it.
    // Profile: --nextdns-profile, else NEXTDNS_PROFILE. Device:
    // --nextdns-device, else the session id (the container's lifetime id).
    let profile_id = arg("--nextdns-profile")
        .or_else(|| std::env::var("NEXTDNS_PROFILE").ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .context("NextDNS profile is required: --nextdns-profile or NEXTDNS_PROFILE")?;
    let device_name =
        arg("--nextdns-device").unwrap_or_else(|| op_identity::session::derive_session_id(&pubkey));
    let nextdns = op_identity::sealed_id::NextDnsContext {
        profile_id,
        device_name,
    };
    let key_path = PathBuf::from(arg("--key").unwrap_or_else(|| DEFAULT_KEY_PATH.to_string()));
    let signing_key = load_signing_key(&key_path)?;
    let key_id = match arg("--key-id") {
        Some(id) => id,
        None => std::fs::read_to_string(DEFAULT_KEY_ID_PATH)
            .context("reading key id")?
            .trim()
            .to_string(),
    };
    let issued = IssuedIdentity::issue(
        &signing_key,
        &key_id,
        IssueRequest {
            wireguard_pubkey: &pubkey,
            catalog_hash_hex: &catalog_hash,
            nextdns,
            schema_version: op_identity::issued_identity::SCHEMA_VERSION,
            now: chrono::Utc::now().timestamp(),
        },
    )?;
    println!(
        "{}",
        base64::engine::general_purpose::STANDARD.encode(issued.to_wire()?)
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("issue-identity") {
        return issue_identity();
    }
    if std::env::args().nth(1).as_deref() == Some("verifying-key") {
        // Public half only, for the receivers' decoy trust store.
        let key_path = PathBuf::from(arg("--key").unwrap_or_else(|| DEFAULT_KEY_PATH.to_string()));
        let key = load_signing_key(&key_path)?.verifying_key();
        println!(
            "{}",
            base64::engine::general_purpose::STANDARD.encode(key.to_bytes())
        );
        return Ok(());
    }
    let cfg = Config {
        listen: arg("--listen")
            .unwrap_or_else(|| DEFAULT_LISTEN.to_string())
            .parse()
            .context("parsing --listen")?,
        iface: arg("--iface").unwrap_or_else(|| DEFAULT_IFACE.to_string()),
        ttl: Duration::from_secs(
            arg("--ttl")
                .map(|t| t.parse::<u64>())
                .transpose()
                .context("parsing --ttl")?
                .unwrap_or(DEFAULT_TTL_SECS),
        ),
        allowed_origins: arg_or_file("--allow-origin", "--allow-origin-file")?
            .or_else(|| std::env::var("OP_DECOY_ISSUER_ALLOWED_ORIGINS").ok())
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        door: arg_or_file("--door", "--door-file")?
            .or_else(|| std::env::var("OP_DECOY_ISSUER_DOOR").ok())
            .context("--door, --door-file, or OP_DECOY_ISSUER_DOOR is required")?,
        host_carrier: arg_or_file("--host-carrier", "--host-carrier-file")?
            .or_else(|| std::env::var("OP_BROWSER_ROUTE_HOST_CARRIER").ok())
            .context(
                "--host-carrier, --host-carrier-file, or OP_BROWSER_ROUTE_HOST_CARRIER is required",
            )?
            .parse()
            .context("parsing host browser carrier address")?,
        carrier_timeout: Duration::from_secs(
            arg("--carrier-timeout")
                .map(|value| value.parse::<u64>())
                .transpose()
                .context("parsing --carrier-timeout")?
                .unwrap_or(DEFAULT_CARRIER_TIMEOUT_SECS),
        ),
        wg_lookup_timeout: Duration::from_secs(
            arg("--wg-lookup-timeout")
                .map(|value| value.parse::<u64>())
                .transpose()
                .context("parsing --wg-lookup-timeout")?
                .unwrap_or(DEFAULT_WG_LOOKUP_TIMEOUT_SECS),
        ),
        request_timeout: Duration::from_secs(
            arg("--request-timeout")
                .map(|value| value.parse::<u64>())
                .transpose()
                .context("parsing --request-timeout")?
                .unwrap_or(DEFAULT_REQUEST_TIMEOUT_SECS),
        ),
    };

    if cfg.listen.ip().is_unspecified() {
        bail!(
            "refusing to bind {}: the listener must be on a WireGuard inner address, \
               otherwise anyone reachable can mint assertions",
            cfg.listen
        );
    }
    if cfg.host_carrier.ip().is_unspecified()
        || cfg.wg_lookup_timeout.is_zero()
        || cfg.request_timeout.is_zero()
    {
        bail!("host browser carrier and request timeouts must be explicit and nonzero");
    }
    anyhow::ensure!(
        (MIN_CARRIER_TIMEOUT_SECS..=MAX_CARRIER_TIMEOUT_SECS)
            .contains(&cfg.carrier_timeout.as_secs()),
        "carrier acknowledgement timeout must be between {MIN_CARRIER_TIMEOUT_SECS} and {MAX_CARRIER_TIMEOUT_SECS} seconds"
    );

    let key_path = PathBuf::from(arg("--key").unwrap_or_else(|| DEFAULT_KEY_PATH.to_string()));
    let signing_key = load_signing_key(&key_path)?;
    let key_id = match arg("--key-id") {
        Some(id) => id,
        None => std::fs::read_to_string(DEFAULT_KEY_ID_PATH)
            .context("reading key id")?
            .trim()
            .to_string(),
    };

    let lease_dir = PathBuf::from(
        arg("--lease-dir").unwrap_or_else(|| DEFAULT_LEASE_DIR.to_string()),
    );
    let leases = Arc::new(BrowserRouteLeaseStore::open_writer(
        &lease_dir,
        DEFAULT_MAX_ACTIVE_LEASES,
    )?);
    let issuer = Arc::new(DecoyIssuer::new(signing_key.clone(), key_id, cfg.ttl));
    let verifying =
        base64::engine::general_purpose::STANDARD.encode(issuer.verifying_key().to_bytes());

    let socket = bind_wireguard_socket(&cfg.iface, cfg.listen)?;
    socket
        .bind(cfg.listen)
        .with_context(|| format!("binding {}", cfg.listen))?;
    let listener = socket
        .listen(128)
        .context("listening on WireGuard socket")?;
    println!(
        "op-decoy-issuer listening on {} iface={} key_id={} ttl={}s door={} host_carrier={} lease_dir={} pickup_origins={:?}",
        cfg.listen,
        cfg.iface,
        issuer.key_id(),
        cfg.ttl.as_secs(),
        cfg.door,
        cfg.host_carrier,
        lease_dir.display(),
        cfg.allowed_origins
    );
    println!("verifying key (for the bridge trust store): {verifying}");

    let cfg = Arc::new(cfg);
    let signing_key = Arc::new(signing_key);
    let route_transition = Arc::new(Mutex::new(()));
    let permits = Arc::new(Semaphore::new(DEFAULT_MAX_REQUESTS));
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let issuer = Arc::clone(&issuer);
                let signing_key = Arc::clone(&signing_key);
                let leases = Arc::clone(&leases);
                let cfg = Arc::clone(&cfg);
                let route_transition = Arc::clone(&route_transition);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle(
                        stream,
                        peer,
                        issuer.as_ref(),
                        signing_key.as_ref(),
                        leases.as_ref(),
                        cfg.as_ref(),
                        route_transition.as_ref(),
                    )
                    .await;
                });
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(origins: &[&str]) -> Config {
        Config {
            listen: "10.0.0.1:51888".parse().unwrap(),
            iface: "wg-opdbus".into(),
            ttl: Duration::from_secs(300),
            allowed_origins: origins.iter().map(|s| s.to_string()).collect(),
            door: "https://10.0.0.3:8090".into(),
            host_carrier: "100.96.0.9:18443".parse().unwrap(),
            carrier_timeout: Duration::from_secs(DEFAULT_CARRIER_TIMEOUT_SECS),
            wg_lookup_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn pickup_json_matches_the_ui_identity_shape() {
        let body = pickup_json("https://10.0.0.3:8090", "QUJDRA==", 1_700_000_000);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["door"], "https://10.0.0.3:8090");
        assert_eq!(parsed["identity"]["kind"], "oia1");
        assert_eq!(parsed["identity"]["assertion"], "QUJDRA==");
        assert_eq!(parsed["expires_at"], 1_700_000_000);
    }

    #[test]
    fn cors_origin_is_exact_match_only() {
        let config = cfg(&["https://3tched.com", "http://localhost:5173"]);
        let req = "GET /identity/self HTTP/1.1\r\nHost: x\r\nOrigin: https://3tched.com\r\n\r\n";
        assert_eq!(allowed_origin(req, &config), Some("https://3tched.com"));
        let evil = "GET /identity/self HTTP/1.1\r\nOrigin: https://3tched.com.evil\r\n\r\n";
        assert_eq!(allowed_origin(evil, &config), None);
        let none = "GET /identity/self HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(allowed_origin(none, &config), None);
        assert_eq!(allowed_origin(req, &cfg(&[])), None);
    }

    #[test]
    fn issuer_requires_literal_listen_host() {
        let config = cfg(&[]);
        assert!(request_host_matches_listener(
            "GET /identity/self HTTP/1.1\r\nHost: 10.0.0.1:51888\r\n\r\n",
            &config,
        ));
        assert!(!request_host_matches_listener(
            "GET /identity/self HTTP/1.1\r\nHost: attacker.example:51888\r\n\r\n",
            &config,
        ));
    }

    #[test]
    fn listener_address_must_be_assigned_to_selected_interface() {
        let ip = "10.0.0.1".parse().unwrap();
        assert!(matches_interface_address(
            b"wg-opdbus",
            ip,
            b"wg-opdbus",
            Some(ip),
        ));
        assert!(!matches_interface_address(
            b"wg-opdbus",
            ip,
            b"eth0",
            Some(ip),
        ));
        assert!(!matches_interface_address(
            b"wg-opdbus",
            ip,
            b"wg-opdbus",
            Some("10.0.0.2".parse().unwrap()),
        ));
    }

    #[tokio::test]
    async fn issuer_listener_rebinds_with_prior_connection_in_time_wait() {
        let first = reusable_tcp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        first.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = first.listen(8).unwrap();
        let address = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(address).await.unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        accepted.shutdown().await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(client.read(&mut eof).await.unwrap(), 0);
        drop(accepted);
        drop(client);
        drop(listener);

        let replacement = reusable_tcp_socket(address).unwrap();
        replacement.bind(address).unwrap();
        let _replacement_listener = replacement.listen(8).unwrap();
    }
}
