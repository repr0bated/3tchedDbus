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

#[path = "op-decoy-issuer/private_registration_cli.rs"]
mod private_registration_cli;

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
    /// The wg-quick file for `iface`. A peer's comment lines there are the
    /// name the self page shows for that key. Display only: issuance and the
    /// route bind never read it.
    wg_config: PathBuf,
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
    // The self page carries no script and loads nothing; only its own inline
    // style is allowed, and no other site may frame it.
    let page_policy = if content_type.starts_with("text/html") {
        "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
    } else {
        ""
    };
    let msg = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nCache-Control: no-store, max-age=0\r\nPragma: no-cache\r\nExpires: 0\r\n{cors}{page_policy}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
    // A person opening the self page in the browser gets a readable page; the
    // UI's fetch (no text/html in Accept, or any Origin) keeps the JSON.
    let self_page = json_pickup && wants_self_page(&req);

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
    if self_page {
        let name = match tokio::fs::read_to_string(&cfg.wg_config).await {
            Ok(config) => peer_label(&config, &pubkey),
            Err(error) => {
                eprintln!("reading {} for the self page name: {error}", cfg.wg_config.display());
                None
            }
        };
        let body = self_page_html(&SelfPage {
            name: name.as_deref(),
            session_id: &lease.session_id.to_string(),
            tunnel_ip: &inner_ip.to_string(),
            pubkey: &pubkey,
            door: &cfg.door,
            assertion: &wire,
            expires_at: signed.assertion.expires_at,
        });
        let _ = respond_with(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            None,
            &body,
        )
        .await;
    } else if json_pickup {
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

/// A person opening `/identity/self` in the browser: Accept lists
/// `text/html` and there is no Origin header. A cross-origin fetch always
/// carries Origin and a plain `fetch()` asks for `*/*`, so the UI keeps JSON.
fn wants_self_page(req: &str) -> bool {
    let mut accepts_html = false;
    for line in req.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("origin") {
            return false;
        }
        if name.eq_ignore_ascii_case("accept") {
            accepts_html |= value
                .split(',')
                .any(|item| item.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("text/html"));
        }
    }
    accepts_html
}

/// A commented-out setting (`# PublicKey = …`, `#OFF… [Peer]`) is config,
/// not a name.
fn is_commented_setting(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    body.contains('=') || lower.contains("[peer]") || lower.contains("[interface]")
}

/// The name written for `pubkey` in a wg-quick file: the comment lines inside
/// its `[Peer]` block before the block's first blank line, plus a comment run
/// that sits directly on top of its `[Peer]` header. None when the key has no
/// such comment or is not in the file.
fn peer_label(config: &str, pubkey: &str) -> Option<String> {
    struct Block {
        labels: Vec<String>,
        key: Option<String>,
        blank_seen: bool,
    }
    fn matches(block: &Option<Block>, pubkey: &str) -> Option<String> {
        let block = block.as_ref()?;
        (block.key.as_deref() == Some(pubkey) && !block.labels.is_empty())
            .then(|| block.labels.join("; "))
    }
    fn flush(run: &mut Vec<String>, block: &mut Option<Block>) {
        if let Some(block) = block.as_mut().filter(|block| !block.blank_seen) {
            block.labels.append(run);
        }
        run.clear();
    }

    let mut block: Option<Block> = None;
    let mut run: Vec<String> = Vec::new();
    for line in config.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            if let Some(label) = matches(&block, pubkey) {
                return Some(label);
            }
            block = line.eq_ignore_ascii_case("[peer]").then(|| Block {
                labels: std::mem::take(&mut run),
                key: None,
                blank_seen: false,
            });
            run.clear();
        } else if let Some(comment) = line.strip_prefix('#') {
            let body = comment.trim_start_matches('#').trim();
            if body.is_empty() || is_commented_setting(body) {
                run.clear();
            } else {
                run.push(body.to_owned());
            }
        } else if line.is_empty() {
            flush(&mut run, &mut block);
            if let Some(block) = block.as_mut() {
                block.blank_seen = true;
            }
        } else {
            flush(&mut run, &mut block);
            if let Some((name, value)) = line.split_once('=') {
                if name.trim().eq_ignore_ascii_case("publickey") {
                    if let Some(block) = block.as_mut() {
                        block.key = Some(value.trim().to_owned());
                    }
                }
            }
        }
    }
    flush(&mut run, &mut block);
    matches(&block, pubkey)
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

struct SelfPage<'a> {
    name: Option<&'a str>,
    session_id: &'a str,
    tunnel_ip: &'a str,
    pubkey: &'a str,
    door: &'a str,
    assertion: &'a str,
    expires_at: i64,
}

/// The readable `/identity/self`: who this key signed in as, what it is, the
/// way on to the door, and the signed assertion beneath.
fn self_page_html(page: &SelfPage<'_>) -> String {
    let name = page
        .name
        .map(html_escape)
        .unwrap_or_else(|| "No name on file for this key".to_owned());
    let expires = chrono::DateTime::from_timestamp(page.expires_at, 0)
        .map(|at| at.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| page.expires_at.to_string());
    let door = html_escape(page.door);
    let door_line = if page.door.starts_with("https://") {
        format!("<a href=\"{door}\">Continue to {door}</a>")
    } else {
        format!("Door: {door}")
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>{name} | signed in</title>\
<style>body{{font-family:system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem;color:#111;background:#fafaf8}}\
h1{{font-size:1.6rem;margin:0 0 .25rem}}p{{color:#6b7280;margin:0 0 1.5rem}}\
dl{{display:grid;grid-template-columns:max-content 1fr;gap:.4rem 1rem}}dt{{color:#6b7280}}dd{{margin:0;word-break:break-all}}\
a{{color:#111}}code{{display:block;word-break:break-all;font-size:.75rem;color:#6b7280;margin-top:.5rem}}</style>\
</head><body><main>\
<h1>{name}</h1>\
<p>Signed in by its WireGuard key, verified by the Decoy.</p>\
<dl><dt>Session</dt><dd>{session}</dd>\
<dt>Tunnel address</dt><dd>{ip}</dd>\
<dt>WireGuard key</dt><dd>{key}</dd>\
<dt>Sign-in expires</dt><dd>{expires}</dd></dl>\
<p style=\"margin-top:1.5rem\">{door_line}</p>\
<details><summary>Identity assertion</summary><code>{assertion}</code></details>\
</main></body></html>\n",
        session = html_escape(page.session_id),
        ip = html_escape(page.tunnel_ip),
        key = html_escape(page.pubkey),
        assertion = html_escape(page.assertion),
    )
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
    if let Some(login_peer) = arg("--login-peer") {
        let inner_ip = arg("--inner-ip").context("--inner-ip required for derived login peer")?.parse()?;
        let store = std::env::var_os(op_identity::registration::peers::STORE_ENV)
            .context("private registration store unavailable")?;
        anyhow::ensure!(wireguard_keys(&iface)?.contains(&login_peer), "derived login peer is not configured");
        let mapped = op_identity::registration::peers::resolve_at(
            &PathBuf::from(store), &login_peer, inner_ip, chrono::Utc::now().timestamp(),
        )?;
        anyhow::ensure!(mapped == pubkey && mapped != login_peer, "login peer is not bound to requested stable identity");
    } else {
        if let Some(store) = std::env::var_os(op_identity::registration::peers::STORE_ENV) {
            anyhow::ensure!(op_identity::registration::peers::LoginPeerBinding::read(
                &PathBuf::from(store), &pubkey,
            )?.is_none(), "derived login peer cannot be minted as an identity");
        }
        anyhow::ensure!(wireguard_keys(&iface)?.contains(&pubkey), "public identity is not a WireGuard key on the interface");
    }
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

/// `op-decoy-issuer issue-perspective --out DIR [--iface I] [--key F] [--key-id ID]`
///
/// One-shot, run once per identity: derive the perspective key from the
/// interface's own WireGuard private key (the control-plane chatbot's
/// identity), sign its PKB1 binding with the Decoy key, and write
/// `DIR/perspective.key` and `DIR/perspective.binding` (0600, never replaced)
/// for the host to install into that identity's volume. Prints only the
/// WireGuard and perspective public keys. Peers' private keys are not here:
/// a user identity's perspective key is derived on the user's device.
fn issue_perspective() -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    use op_identity::perspective::{self, PerspectiveBinding};
    let out = PathBuf::from(arg("--out").context("--out is required")?);
    let iface = arg("--iface").unwrap_or_else(|| DEFAULT_IFACE.to_string());
    let output = Command::new("wg")
        .args(["show", &iface, "private-key"])
        .output()
        .context("running `wg show private-key`")?;
    if !output.status.success() {
        bail!("`wg show {iface} private-key` failed");
    }
    let mut text = String::from_utf8(output.stdout).context("WireGuard private key is not text")?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .context("WireGuard private key is not base64");
    text.clear();
    let mut secret: [u8; 32] = raw?
        .try_into()
        .map_err(|_| anyhow::anyhow!("WireGuard private key is not 32 bytes"))?;
    let wireguard_pubkey = perspective::wireguard_public(&secret);
    anyhow::ensure!(
        wireguard_keys(&iface)?.first() == Some(&wireguard_pubkey),
        "the private key of {iface} does not match its public key"
    );
    let key = perspective::derive(&secret);
    secret.fill(0);
    let decoy_key =
        load_signing_key(&PathBuf::from(arg("--key").unwrap_or_else(|| DEFAULT_KEY_PATH.to_string())))?;
    let key_id = match arg("--key-id") {
        Some(id) => id,
        None => std::fs::read_to_string(DEFAULT_KEY_ID_PATH)
            .context("reading key id")?
            .trim()
            .to_string(),
    };
    let binding = PerspectiveBinding::issue(
        &decoy_key,
        &key_id,
        &wireguard_pubkey,
        key.verifying_key(),
        chrono::Utc::now().timestamp(),
    )?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&out)
        .with_context(|| format!("creating {}", out.display()))?;
    for (name, contents) in [
        (
            perspective::KEY_FILE,
            base64::engine::general_purpose::STANDARD.encode(key.to_bytes()),
        ),
        (perspective::BINDING_FILE, binding.to_base64()?),
    ] {
        let path = out.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("creating {} (an existing one is never replaced)", path.display()))?;
        file.write_all(contents.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }
    println!("{wireguard_pubkey} {}", binding.perspective_pubkey_base64());
    Ok(())
}

fn parse_perspective_pubkey(encoded: &str) -> Result<ed25519_dalek::VerifyingKey> {
    let trimmed = encoded.trim();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .context("perspective public key is not standard base64")?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("perspective public key is not 32 bytes"))?;
    anyhow::ensure!(
        base64::engine::general_purpose::STANDARD.encode(bytes) == trimmed,
        "perspective public key is not canonical base64"
    );
    ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .context("perspective public key is not a valid Ed25519 key")
}

fn sign_perspective_binding_to_dir(
    decoy_key: &ed25519_dalek::SigningKey,
    key_id: &str,
    wireguard_pubkey: &str,
    perspective_pubkey_b64: &str,
    issued_at: i64,
    out: &std::path::Path,
) -> Result<op_identity::perspective::PerspectiveBinding> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    use op_identity::perspective::{self, PerspectiveBinding};
    let perspective_pubkey = parse_perspective_pubkey(perspective_pubkey_b64)?;
    let binding = PerspectiveBinding::issue(
        decoy_key,
        key_id,
        wireguard_pubkey,
        perspective_pubkey,
        issued_at,
    )?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(out)
        .with_context(|| format!("creating {}", out.display()))?;
    let path = out.join(perspective::BINDING_FILE);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("creating {} (an existing one is never replaced)", path.display()))?;
    file.write_all(binding.to_base64()?.as_bytes())?;
    file.write_all(b"
")?;
    file.sync_all()?;
    Ok(binding)
}

/// `op-decoy-issuer issue-perspective-binding --pubkey K --perspective-pubkey P --out DIR [--iface I] [--key F] [--key-id ID]`
///
/// One-shot for a user identity whose WireGuard secret stays on the user's own
/// device: verify K is a configured WireGuard key on the interface (and not a
/// derived login peer), sign its PKB1 binding for P with the Decoy key, and
/// write `DIR/perspective.binding` (0600, never replaced). Never handles the
/// user's private key. Prints `K P`.
fn issue_perspective_binding() -> Result<()> {
    let pubkey = arg("--pubkey").context("--pubkey is required")?;
    let perspective_pubkey =
        arg("--perspective-pubkey").context("--perspective-pubkey is required")?;
    let out = PathBuf::from(arg("--out").context("--out is required")?);
    let iface = arg("--iface").unwrap_or_else(|| DEFAULT_IFACE.to_string());
    if let Some(store) = std::env::var_os(op_identity::registration::peers::STORE_ENV) {
        anyhow::ensure!(
            op_identity::registration::peers::LoginPeerBinding::read(
                &PathBuf::from(store),
                &pubkey,
            )?
            .is_none(),
            "derived login peer cannot be bound as a stable perspective identity"
        );
    }
    anyhow::ensure!(
        wireguard_keys(&iface)?.contains(&pubkey),
        "public identity is not a WireGuard key on the interface"
    );
    let decoy_key = load_signing_key(&PathBuf::from(
        arg("--key").unwrap_or_else(|| DEFAULT_KEY_PATH.to_string()),
    ))?;
    let key_id = match arg("--key-id") {
        Some(id) => id,
        None => std::fs::read_to_string(DEFAULT_KEY_ID_PATH)
            .context("reading key id")?
            .trim()
            .to_string(),
    };
    let binding = sign_perspective_binding_to_dir(
        &decoy_key,
        &key_id,
        &pubkey,
        &perspective_pubkey,
        chrono::Utc::now().timestamp(),
        &out,
    )?;
    println!("{pubkey} {}", binding.perspective_pubkey_base64());
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("complete-private-registration") {
        let request = arg("--request-id").context("--request-id required")?.parse::<uuid::Uuid>()?;
        let store = PathBuf::from(arg("--store").context("--store required")?);
        let kek = PathBuf::from(arg("--kek-file").context("--kek-file required")?);
        let mount = PathBuf::from(arg("--control-mount").context("--control-mount required")?);
        let iface = arg("--iface").unwrap_or_else(|| DEFAULT_IFACE.to_string());
        let address = arg("--address").context("--address required")?.parse::<std::net::IpAddr>()?;
        let endpoint = arg("--endpoint").context("--endpoint required")?;
        let allowed_ips = arg("--allowed-ips").context("--allowed-ips required")?;
        let downloads = PathBuf::from(arg("--download-dir").context("--download-dir required")?);
        let origin = arg("--download-origin").context("--download-origin required")?;
        return tokio::task::spawn_blocking(move || private_registration_cli::complete(
            request, &store, &kek, &mount, &iface, address, &endpoint, &allowed_ips, &downloads, &origin,
        )).await.context("registration completion worker failed")?;
    }
    if std::env::args().nth(1).as_deref() == Some("prepare-private-registration") {
        let request = arg("--request-id").context("--request-id required")?.parse::<uuid::Uuid>()?;
        let store = PathBuf::from(arg("--store").context("--store required")?);
        let kek = PathBuf::from(arg("--kek-file").context("--kek-file required")?);
        return private_registration_cli::prepare(request, &store, &kek);
    }
    if std::env::args().nth(1).as_deref() == Some("issue-identity") {
        return issue_identity();
    }
    if std::env::args().nth(1).as_deref() == Some("issue-perspective") {
        return issue_perspective();
    }
    if std::env::args().nth(1).as_deref() == Some("issue-perspective-binding") {
        return issue_perspective_binding();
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
        wg_config: arg("--wg-config").map(PathBuf::from).unwrap_or_else(|| {
            let iface = arg("--iface").unwrap_or_else(|| DEFAULT_IFACE.to_string());
            PathBuf::from(format!("/etc/wireguard/{iface}.conf"))
        }),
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
            wg_config: PathBuf::from("/etc/wireguard/wg-opdbus.conf"),
        }
    }

    const WG_CONF: &str = "[Interface]\nListenPort = 51821\n\n\
#OFF-20261217T234848Z [Peer]\n#OFF-20261217T234848Z # peer-05 / current .5\n\
#OFF-20261217T234848Z PublicKey = OLD=\n#OFF-20261217T234848Z AllowedIPs = 10.0.0.5/32\n\n\
[Peer]\n# chatbot\nPublicKey = CHAT=\nAllowedIPs = 10.0.0.8/32\n\n\
# kiroween subsidiary (no routed address)\n[Peer]\nPublicKey = KIRO=\n\n\
[Peer]\n# gnoppix-demo identity, Gnoppix evaluation instance (2026-12-14)\n\
PublicKey = GNOP=\nAllowedIPs = 10.0.0.20/32\n\n[Peer]\nPublicKey = BARE=\n";

    #[test]
    fn peer_label_reads_the_comment_for_that_key_only() {
        assert_eq!(
            peer_label(WG_CONF, "GNOP=").as_deref(),
            Some("gnoppix-demo identity, Gnoppix evaluation instance (2026-12-14)")
        );
        assert_eq!(peer_label(WG_CONF, "CHAT=").as_deref(), Some("chatbot"));
        assert_eq!(
            peer_label(WG_CONF, "KIRO=").as_deref(),
            Some("kiroween subsidiary (no routed address)")
        );
        assert_eq!(peer_label(WG_CONF, "BARE="), None);
        assert_eq!(peer_label(WG_CONF, "OLD="), None);
        assert_eq!(peer_label(WG_CONF, "UNKNOWN="), None);
    }

    #[test]
    fn self_page_only_for_a_person_opening_it() {
        let nav = "GET /identity/self HTTP/1.1\r\nHost: 10.0.0.1:51888\r\nAccept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8\r\n\r\n";
        assert!(wants_self_page(nav));
        let fetch = "GET /identity/self HTTP/1.1\r\nHost: 10.0.0.1:51888\r\nAccept: */*\r\n\r\n";
        assert!(!wants_self_page(fetch));
        let cross = "GET /identity/self HTTP/1.1\r\nHost: 10.0.0.1:51888\r\nOrigin: https://my.perspective.3tched.com\r\nAccept: text/html\r\n\r\n";
        assert!(!wants_self_page(cross));
    }

    #[test]
    fn self_page_names_the_identity_and_escapes_everything() {
        let body = self_page_html(&SelfPage {
            name: Some("Gnoppix <b>"),
            session_id: "c56fdfc5-8e90-9f48-cdf0-427472a1b3b3",
            tunnel_ip: "10.0.0.20",
            pubkey: "GNOP=",
            door: "https://my.perspective.3tched.com",
            assertion: "T0lBMQ==",
            expires_at: 1_700_000_000,
        });
        assert!(body.contains("<h1>Gnoppix &lt;b&gt;</h1>"));
        assert!(body.contains("c56fdfc5-8e90-9f48-cdf0-427472a1b3b3"));
        assert!(body.contains("href=\"https://my.perspective.3tched.com\""));
        assert!(body.contains("T0lBMQ=="));
        let unnamed = self_page_html(&SelfPage {
            name: None,
            session_id: "s",
            tunnel_ip: "10.0.0.9",
            pubkey: "K=",
            door: "javascript:alert(1)",
            assertion: "A",
            expires_at: 0,
        });
        assert!(unnamed.contains("No name on file for this key"));
        assert!(!unnamed.contains("href="));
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

    #[test]
    fn perspective_binding_issuer_signs_verifies_and_refuses_overwrite() {
        use std::collections::HashMap;
        use std::os::unix::fs::PermissionsExt as _;
        use op_identity::perspective::{self, PerspectiveBinding};

        let decoy = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let trusted = HashMap::from([("decoy-test".to_string(), decoy.verifying_key())]);
        let wg_secret = [11u8; 32];
        let wg_pub = perspective::wireguard_public(&wg_secret);
        let user_key = perspective::derive(&wg_secret);
        let user_pub = base64::engine::general_purpose::STANDARD
            .encode(user_key.verifying_key().to_bytes());

        let dir = std::env::temp_dir().join(format!("op-decoy-pkb-{}", uuid::Uuid::new_v4()));
        let binding = sign_perspective_binding_to_dir(
            &decoy,
            "decoy-test",
            &wg_pub,
            &user_pub,
            1_700_000_000,
            &dir,
        )
        .unwrap();
        assert_eq!(binding.wireguard_pubkey, wg_pub);
        assert_eq!(binding.perspective_pubkey_base64(), user_pub);

        // Only perspective.binding is written, mode 0600, never perspective.key.
        assert!(!dir.join(perspective::KEY_FILE).exists());
        let path = dir.join(perspective::BINDING_FILE);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        let verified = PerspectiveBinding::verify_base64(&text, &trusted, &wg_pub).unwrap();
        assert_eq!(verified, binding);

        // Existing binding is never replaced.
        assert!(sign_perspective_binding_to_dir(
            &decoy,
            "decoy-test",
            &wg_pub,
            &user_pub,
            1_700_000_001,
            &dir,
        )
        .is_err());

        // Invalid or non-canonical perspective public keys are refused.
        assert!(parse_perspective_pubkey("not-base64!").is_err());
        assert!(parse_perspective_pubkey(&base64::engine::general_purpose::STANDARD.encode([1u8; 16])).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
