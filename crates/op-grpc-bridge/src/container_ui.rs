//! Private browser assets and the container's own FUSE namespace. Only the
//! dedicated guest loopback UI door serves these assets.
use _3tched_fs::mounted::MountedNamespace;
use anyhow::{Context, Result, ensure};
use axum::body::Bytes;
use axum::http::{HeaderValue, header};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tower_http::services::ServeDir;

pub(crate) fn setting(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => {
            match std::fs::read_to_string(format!("/etc/op-dbus/env/{name}")) {
                Ok(value) => Ok(Some(value.trim().to_owned())),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error).context("container UI setting unavailable"),
            }
        }
        Err(error) => Err(error).context("container UI setting invalid"),
    }
}

pub(crate) use _3tched_fs::mounted::GUEST_UI_MOUNT as UI_MOUNT;

/// This container's session, from its own identity volume.
const OWN_SESSION: &str = "/agent/user/session_id";

pub(crate) fn open_publications(mount: &Path) -> Result<(MountedNamespace, _3tched_fs::publication::Reader)> {
    let session = own_session()?;
    let mounted = MountedNamespace::open_guest_ui(mount, &session)?;
    let mut reader = mounted.publications()?;
    let actual = reader.query(_3tched_fs::publication::Request::Binding)?;
    ensure!(actual.as_slice() == _3tched_fs::publication::binding_tag(&session).as_slice(),
        "publication belongs to another native container");
    mounted.verify_binding()?;
    Ok((mounted, reader))
}

/// Open this container's own view. The container is the identity, so the view
/// is used as given, in any form a container receives: an Incus guest mounts
/// it in-kernel (`guest_kernel`); the host projects an LXD subsidiary's view
/// bound to that container's own session (`host_session`); the host bridge
/// hosts the container's socketless view, pinned to that container when it
/// built the mount, and binds it in (`container_bound`). Only that last form
/// streams a running chat turn, with no bus socket on the path. A view bound
/// to any other session, a credential or nothing is not this container's.
pub(crate) fn open_own_mount(mount: &Path) -> Result<MountedNamespace> {
    MountedNamespace::open_guest_ui(mount, &own_session()?)
}

fn own_session() -> Result<String> {
    let session = std::fs::read_to_string(OWN_SESSION)
        .context("this container's session is unavailable")?;
    let session = session.trim();
    ensure!(
        uuid::Uuid::parse_str(session).is_ok_and(|id| id.to_string() == session),
        "invalid container session"
    );
    Ok(session.to_owned())
}

pub(crate) fn assets(app: axum::Router, origin: Option<&WorkspaceOrigin>) -> Result<axum::Router> {
    let root = PathBuf::from(setting("CHAT_UI_DIR")?.context("OP_UI_LISTEN requires CHAT_UI_DIR")?);
    ensure!(
        root == Path::new("/usr/local/share/op-browser-ui")
            && root.canonicalize()? == root
            && root.join("index.html").symlink_metadata()?.file_type().is_file()
            && root.join("assets").symlink_metadata()?.file_type().is_dir(),
        "configured container browser payload is absent"
    );
    workspace_routes(app, &root, origin)
}

/// One canonical HTTPS origin for both the SPA policy and the upgrade.
/// No Host header, proxy hint or wildcard certificate can create this pin.
#[derive(Clone)]
pub(crate) struct WorkspaceOrigin(Arc<str>);

impl WorkspaceOrigin {
    pub(crate) fn configured() -> Option<Self> {
        match setting("OP_UI_ORIGIN") {
            Ok(Some(value)) => Self::parse(&value),
            Ok(None) => None,
            Err(_) => {
                tracing::warn!("guest UI origin unavailable; desktop disabled");
                None
            }
        }
    }

    pub(crate) fn parse(origin: &str) -> Option<Self> {
        let authority = origin.strip_prefix("https://")?;
        if authority.len() > 259 || !authority.bytes().all(|c|
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':' | b'[' | b']'))
        {
            return None;
        }
        let url = reqwest::Url::parse(origin).ok()?;
        if url.port() == Some(0) || url.origin().ascii_serialization() != origin {
            return None;
        }
        Some(Self(Arc::from(origin)))
    }

    fn authority(&self) -> &str {
        &self.0["https://".len()..]
    }

    pub(crate) fn matches(&self, host: &HeaderValue, origin: &HeaderValue) -> bool {
        host.as_bytes() == self.authority().as_bytes() && origin.as_bytes() == self.0.as_bytes()
    }

    /// An HTTP/2 request names no Host header; its Origin alone must be ours.
    pub(crate) fn matches_origin(&self, origin: &[u8]) -> bool {
        origin == self.0.as_bytes()
    }
}

// Staged external modules require only 'self'. The pinned Kit fallback also
// emits one bare bootstrap. Never authorize a second/ambiguous inline script.
fn inline_bootstrap(mut html: &str) -> Result<Option<&str>> {
    let mut bootstrap = None;
    while let Some((before, tag)) = html.split_once("<script") {
        let (attributes, body) = tag.split_once('>').context("guest UI script tag truncated")?;
        let (source, tail) = body.split_once("</script>").context("guest UI script truncated")?;
        ensure!(!before.contains("</script>") && !attributes.contains('<') && !source.contains("<script"),
            "malformed guest UI script");
        if attributes.trim().is_empty() {
            ensure!(bootstrap.is_none() && !source.trim().is_empty(), "ambiguous guest UI bootstrap");
            bootstrap = Some(source);
        } else {
            ensure!(source.trim().is_empty(), "unexpected inline guest UI script");
        }
        html = tail;
    }
    ensure!(!html.contains("</script>"), "unpaired guest UI script tag");
    Ok(bootstrap)
}

fn workspace_routes(app: axum::Router, root: &Path, origin: Option<&WorkspaceOrigin>) -> Result<axum::Router> {
    const MAX_ENTRY: u64 = 256 * 1024;
    let file = std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join("index.html"))?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file() && metadata.len() <= MAX_ENTRY, "invalid guest UI entry");
    let mut html = String::with_capacity(metadata.len() as usize + 1);
    file.take(MAX_ENTRY + 1).read_to_string(&mut html)?;
    ensure!(html.len() as u64 == metadata.len() && !html.trim().is_empty(), "invalid guest UI entry");

    let mut csp = String::from("frame-ancestors 'none'; base-uri 'none'; object-src 'none'; script-src 'self'");
    if let Some(mut script) = inline_bootstrap(&html)? {
        // Hash the script text, not the tags; HTML parsing normalizes CRLF and CR.
        let mut digest = Sha256::new();
        while let Some((line, next)) = script.split_once('\r') {
            digest.update(line.as_bytes());
            digest.update(b"\n");
            script = next.strip_prefix('\n').unwrap_or(next);
        }
        digest.update(script.as_bytes());
        csp.push_str(" 'sha256-");
        STANDARD.encode_string(digest.finalize(), &mut csp);
        csp.push('\'');
    }
    csp.push_str("; connect-src 'self'");
    if let Some(origin) = origin {
        csp.push_str(" wss://");
        csp.push_str(origin.authority());
    }
    csp.push(';');
    let headers = [
        (header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8")),
        (header::CONTENT_SECURITY_POLICY, HeaderValue::from_str(&csp)?),
        (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
        (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
    ];

    // Keep the hashed bytes and headers together across all SPA entries.
    // Reopening index.html per request could serve another release's bootstrap.
    let index = Bytes::from(html);
    let entry = axum::routing::get(move || {
        let response = (headers.clone(), index.clone());
        async move { response }
    });
    let app = [
        "/",
        "/chat",
        "/models",
        "/grpc",
        "/demo",
        "/gallery",
        "/preview",
        "/compliance",
        "/compliance/",
    ]
    .into_iter()
    .fold(app, |app, page| app.route(page, entry.clone()));
    Ok(app.nest_service("/assets", ServeDir::new(root.join("assets"))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    const ENTRY: &str = "<div id=\"root\"><script>\r\nimport(\"/assets/boot.js\");\r\n</script></div>";
    // HTML parsing normalizes CRLF; CSP covers the two surrounding newlines.
    const HASH: &str = "'sha256-zunZGToeEEHdl5IGvvZ4XioQZ5JfWuic0MndJIIzGjM='";

    #[tokio::test]
    async fn every_workspace_route_serves_the_exact_hashed_entry_and_allows_its_module() {
        let root = tempfile::tempdir().unwrap();
        let entry = root.path().join("index.html");
        std::fs::create_dir(root.path().join("assets")).unwrap();
        std::fs::write(root.path().join("assets/boot.js"), "export const version = 1;").unwrap();
        std::fs::write(&entry, ENTRY).unwrap();
        let origin = WorkspaceOrigin::parse("https://guest.example:8443").unwrap();
        let app = workspace_routes(axum::Router::new(), root.path(), Some(&origin)).unwrap();
        std::fs::write(entry, "<script>notTheBootScript()</script>").unwrap();
        for path in ["/", "/chat", "/models", "/grpc", "/demo", "/gallery", "/preview", "/compliance", "/compliance/"] {
            let response = app.clone().oneshot(Request::get(path)
                .header("host", "foreign.example").body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let headers = response.headers();
            let csp = headers["content-security-policy"].to_str().unwrap();
            assert!(csp.contains("frame-ancestors 'none'"));
            assert!(csp.contains(&format!("script-src 'self' {HASH};")));
            assert!(csp.contains("connect-src 'self' wss://guest.example:8443;"));
            assert!(!csp.contains("unsafe-inline") && !csp.contains("foreign.example"));
            assert_eq!(headers["x-frame-options"], "DENY");
            assert_eq!(headers["cache-control"], "no-store");
            assert_eq!(headers["content-type"], "text/html; charset=utf-8");
            assert_eq!(to_bytes(response.into_body(), 1024).await.unwrap().as_ref(), ENTRY.as_bytes());
        }
        let module = app.oneshot(Request::get("/assets/boot.js").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(module.status(), StatusCode::OK);
        assert_eq!(to_bytes(module.into_body(), 1024).await.unwrap().as_ref(), b"export const version = 1;");
    }

    #[tokio::test]
    async fn absent_or_unsafe_origin_keeps_chat_without_adding_a_socket_source() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("index.html"), ENTRY).unwrap();
        for origin in [None, Some("http://guest.example"), Some("https://*.example"),
            Some("https://user@guest.example"), Some("https://guest.example/path"),
            Some("https://guest.example;script-src"), Some("https://guest.example:0")] {
            let origin = origin.and_then(WorkspaceOrigin::parse);
            let app = workspace_routes(axum::Router::new(), root.path(), origin.as_ref()).unwrap();
            let response = app.oneshot(Request::get("/chat").body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let policy = response.headers()["content-security-policy"].to_str().unwrap();
            assert!(policy.contains(HASH) && policy.contains("connect-src 'self';"));
            assert!(!policy.contains("wss:"));
        }
    }

    #[tokio::test]
    async fn external_modules_need_no_inline_exception_or_desktop_setting() {
        let root = tempfile::tempdir().unwrap();
        let html = r#"<!doctype html><div id="root"></div><script type="module" crossorigin src="/assets/app.js"></script>"#;
        let module = "document.getElementById('root').textContent = 'Chat';";
        std::fs::create_dir(root.path().join("assets")).unwrap();
        std::fs::write(root.path().join("assets/app.js"), module).unwrap();
        std::fs::write(root.path().join("index.html"), html).unwrap();
        let app = workspace_routes(axum::Router::new(), root.path(), None).unwrap();
        let page = app.clone().oneshot(Request::get("/chat").body(Body::empty()).unwrap()).await.unwrap();
        let policy = page.headers()["content-security-policy"].to_str().unwrap();
        assert!(policy.contains("script-src 'self'; connect-src 'self';"));
        assert!(!policy.contains("sha256-") && !policy.contains("unsafe-inline"));
        assert_eq!(page.headers()["cache-control"], "no-store");
        assert_eq!(to_bytes(page.into_body(), 1024).await.unwrap().as_ref(), html.as_bytes());
        let asset = app.oneshot(Request::get("/assets/app.js").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(asset.status(), StatusCode::OK);
        assert_eq!(to_bytes(asset.into_body(), 1024).await.unwrap().as_ref(), module.as_bytes());
    }

    #[test]
    fn rejects_ambiguous_or_unbounded_bootstrap() {
        let root = tempfile::tempdir().unwrap();
        let entry = root.path().join("index.html");
        for bad in [
            ENTRY.repeat(2), "<script>incomplete".to_owned(), "x".repeat(256 * 1024 + 1),
            "<script src='/assets/app.js'>alsoInline()</script>".to_owned(),
            "<script type='module'>missingEndTag()".to_owned(),
        ] {
            std::fs::write(&entry, bad).unwrap();
            assert!(workspace_routes(axum::Router::new(), root.path(), None).is_err());
        }
    }
}
