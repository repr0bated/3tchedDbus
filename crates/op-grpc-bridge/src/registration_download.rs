//! Token-scoped WireGuard configuration download on the existing TLS door.
//! No email, no new listener, no general anonymous identity admission.
use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use op_identity::registration::{download, peers::{self, LoginPeerBinding, PeerState}};
use std::path::PathBuf;

const PAGE: &str = r#"<!doctype html>
<meta charset="utf-8"><meta name="referrer" content="no-referrer">
<title>Download WireGuard configuration</title>
<p id="status">Preparing your WireGuard configuration…</p>
<script>
(async()=>{const s=document.getElementById('status'); const token=location.hash.slice(1);
history.replaceState(null,'',location.pathname);
if(!/^[A-Za-z0-9_-]{43}$/.test(token)){s.textContent='Invalid or expired registration link.';return;}
try {const r=await fetch(location.pathname,{method:'POST',headers:{'Content-Type':'text/plain'},body:token,cache:'no-store',credentials:'omit'});
if(!r.ok){s.textContent='Registration link unavailable or expired.';return;}
const url=URL.createObjectURL(await r.blob()); const a=document.createElement('a');a.href=url;a.download='3tched.conf';a.click();
setTimeout(()=>URL.revokeObjectURL(url),1000);s.textContent='Import 3tched.conf into your WireGuard client.';}
catch{ s.textContent='Download unavailable. Contact the issuer for another link.';}})();
</script>"#;

fn config() -> Option<(PathBuf, PathBuf, String)> {
    let dir = PathBuf::from(std::env::var_os("OP_WG_DOWNLOAD_DIR")?);
    let store = PathBuf::from(std::env::var_os(peers::STORE_ENV)?);
    let origin = std::env::var("OP_WG_DOWNLOAD_ORIGIN").ok()?;
    let rest = origin.strip_prefix("https://")?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) { return None; }
    Some((dir, store, origin))
}

fn headers(response: &mut Response) {
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, private, max-age=0"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
}

fn unavailable() -> Response {
    let mut r = (StatusCode::NOT_FOUND, "Registration download unavailable").into_response();
    headers(&mut r); r
}

pub async fn page() -> Response {
    if config().is_none() { return unavailable(); }
    let mut r = axum::response::Html(PAGE).into_response();
    headers(&mut r);
    // Only the exact local fragment-to-POST script is permitted.
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; script-src 'sha256-FOhVX75vWc5i8FkeUdca8iEfWy4vd7YJref9S6pHQ0E='; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"));
    r
}

pub async fn redeem(headers_in: HeaderMap, body: String) -> Response {
    let Some((dir, store, origin)) = config() else { return unavailable(); };
    if headers_in.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(origin.as_str()) { return unavailable(); }
    let Ok(token) = download::DownloadToken::from_fragment(&body) else { return unavailable(); };
    let result = tokio::task::spawn_blocking(move || {
        download::redeem(&dir, token, chrono::Utc::now().timestamp(), |_, binding| {
            let root = STANDARD.encode(binding.root_public);
            let login_key = STANDARD.encode(binding.login_public);
            let current = LoginPeerBinding::read(&store, &login_key)?
                .ok_or_else(|| anyhow::anyhow!("missing current login binding"))?;
            anyhow::ensure!(current.root_public == root && current.generation == binding.login_generation
                && current.state == PeerState::Active && current.address.is_some()
                && current.expires_at.is_none_or(|expires| chrono::Utc::now().timestamp() < expires),
                "registration is no longer eligible");
            let cozo = crate::human_principal_registry::store().ok_or_else(|| anyhow::anyhow!("principal authority unavailable"))?;
            let record = cozo.get_human_principal_by_pubkey(&root)?
                .ok_or_else(|| anyhow::anyhow!("root principal unavailable"))?;
            anyhow::ensure!(record.revoked_at == 0 && record.human_pubkey == root
                && record.principal_id == op_identity::session::derive_principal_id(&root),
                "root principal is not eligible");
            Ok(())
        })
    }).await;
    let Ok(Ok(config)) = result else { return unavailable(); };
    let mut r = Response::new(Body::from(config.to_string()));
    headers(&mut r);
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"3tched.conf\""));
    r
}
