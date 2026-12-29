//! Network side of one isolated Lovable share render. The browser has no
//! network route. Each paused request must be fulfilled here or refused.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use axum::body::Body;
use futures::StreamExt;
use hyper::{HeaderMap, Method, Request, Response, header::{self, HeaderValue}};
use tokio::sync::{OnceCell, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::{
    BackendContext, Connection, MAX_REDIRECTS, MAX_TEXT, Page, SharedLinkOutput, Status, Url,
    admitted, connect, destinations, failed, preview, public_url, target, tls_connector,
};

const MAX_ASSET: usize = 8 * 1024 * 1024;
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_REQUESTS: usize = 300;
const MAX_TARGET: usize = 16 * 1024;
const API_HEADERS: &[&str] = &["content-type", "x-client-git-sha", "x-lov-platform", "x-lovable-preview-token"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PreviewResource {
    MainDocument,
    Frame,
    Script,
    Style,
    Fetch,
    Preflight,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Site {
    Shell,
    Api,
    App,
}

// A fresh pool per exact origin per render. No reuse across turns or across
// the shell, API and selected app, even if they resolve to the same IP.
#[derive(Default)]
struct Pool {
    addresses: OnceCell<Vec<SocketAddr>>,
    idle: Mutex<Vec<Connection>>,
}

pub(super) struct PreviewBroker<'a> {
    ctx: &'a BackendContext<'a>,
    shared: &'a Url,
    connector: TlsConnector,
    shell: Pool,
    api: Pool,
    app: Pool,
    slots: Semaphore,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    requests: usize,
    bytes: usize,
    redirects: usize,
    next_main: Option<Url>,
    main_loaded: bool,
    child: Option<String>,
    next_frame: Option<Url>,
    frame_loaded: bool,
    // Only secure root cookies for the single selected child. Never an
    // incoming Cookie header, browser profile, persistent or cross-host jar.
    cookies: BTreeMap<String, (String, i64)>,
    hidden: HashSet<blake3::Hash>,
}

impl<'a> PreviewBroker<'a> {
    pub(super) fn new(ctx: &'a BackendContext<'a>, shared: &'a Url) -> Result<Self, Status> {
        if !preview(shared) || !ctx.caller.shared_link_is_current() {
            return Err(Status::Blocked);
        }
        let mut state = State::default();
        state.remember_url(shared);
        let mut first = shared.clone();
        first.set_fragment(None);
        state.next_main = Some(first);
        Ok(Self {
            ctx, shared, connector: tls_connector()?, shell: Pool::default(), api: Pool::default(),
            app: Pool::default(), slots: Semaphore::new(16), state: Mutex::new(state),
        })
    }

    pub(super) async fn request(
        &self,
        req: Request<()>,
        kind: PreviewResource,
    ) -> Result<Response<Vec<u8>>, Status> {
        timeout(Duration::from_secs(8), self.one_hop(req, kind)).await.map_err(|_| Status::Unavailable)?
    }

    async fn one_hop(&self, req: Request<()>, kind: PreviewResource) -> Result<Response<Vec<u8>>, Status> {
        let _slot = self.slots.acquire().await.map_err(|_| Status::Blocked)?;
        if !self.ctx.caller.shared_link_is_current() || req.uri().scheme_str() != Some("https") {
            return Err(Status::Blocked);
        }
        let url = public_url(&req.uri().to_string(), MAX_TARGET).ok_or(Status::Blocked)?;
        let host = url.domain().ok_or(Status::Blocked)?;
        let (site, request) = self.state.lock().map_err(|_| Status::Blocked)?.prepare(req, kind, &url, host)?;
        let pool = match site { Site::Shell => &self.shell, Site::Api => &self.api, Site::App => &self.app };
        let addresses = pool.addresses.get_or_try_init(|| async {
            admitted(self.ctx).await?;
            destinations(host).await
        }).await?;
        let idle = {
            let mut idle = pool.idle.lock().map_err(|_| Status::Blocked)?;
            idle.retain(|conn| !conn.sender.is_closed());
            idle.pop()
        };
        let mut connection = if let Some(mut conn) = idle {
            if conn.sender.ready().await.is_ok() {
                conn
            } else {
                connect(self.ctx, &self.connector, host, addresses).await?
            }
        } else {
            connect(self.ctx, &self.connector, host, addresses).await?
        };
        admitted(self.ctx).await?;
        let response = connection.sender.send_request(request).await.map_err(|_| Status::Unavailable)?;
        let status = response.status();
        if matches!(status.as_u16(), 401..=403 | 407 | 451) {
            return Err(Status::AccessRequired);
        }
        let headers = response.headers();
        if headers.get_all(header::CONTENT_ENCODING).iter().any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity")) {
            return Err(Status::Unsupported);
        }
        let mut out = Response::new(Vec::new());
        *out.status_mut() = status;
        // Forward browser security, representation and CORS policy, never
        // connection framing, proxy challenges or ambient identity metadata.
        for (name, value) in headers {
            if matches!(name.as_str(), "content-type" | "content-language" | "content-security-policy"
                | "cross-origin-embedder-policy" | "cross-origin-opener-policy" | "cross-origin-resource-policy"
                | "permissions-policy" | "referrer-policy" | "x-frame-options" | "x-content-type-options"
                | "cache-control" | "vary" | "location") || name.as_str().starts_with("access-control-")
            {
                out.headers_mut().append(name, value.clone());
            }
        }
        if site == Site::App {
            let mut state = self.state.lock().map_err(|_| Status::Blocked)?;
            for value in headers.get_all(header::SET_COOKIE) {
                if state.set_child_cookie(&url, value) {
                    let mut cookie = value.clone();
                    cookie.set_sensitive(true);
                    out.headers_mut().append(header::SET_COOKIE, cookie);
                }
            }
        }
        let mut stream = Body::new(response.into_body()).into_data_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| Status::Unavailable)?;
            let mut state = self.state.lock().map_err(|_| Status::Blocked)?;
            state.bytes += chunk.len();
            if state.bytes > MAX_BYTES || out.body().len() + chunk.len() > MAX_ASSET {
                return Err(Status::Unsupported);
            }
            out.body_mut().extend_from_slice(&chunk);
        }
        let mut state = self.state.lock().map_err(|_| Status::Blocked)?;
        state.received(&url, site, kind, status.as_u16(), out.headers())?;
        if !connection.sender.is_closed() {
            pool.idle.lock().map_err(|_| Status::Blocked)?.push(connection);
        }
        Ok(out)
    }

    pub(super) fn finish(&self, child_url: &str, text: &str, truncated: bool) -> SharedLinkOutput {
        let Some(url) = public_url(child_url, MAX_TARGET) else { return failed(Status::Blocked) };
        let Ok(state) = self.state.lock() else { return failed(Status::Blocked) };
        if !self.ctx.caller.shared_link_is_current() || !state.frame_loaded || url.domain() != state.child.as_deref() {
            return failed(Status::Blocked);
        }
        let mut page = Page { truncated, ..Page::default() };
        'lines: for line in text.lines() {
            for word in line.split_whitespace() {
                if page.text.len() >= MAX_TEXT {
                    page.truncated = true;
                    break 'lines;
                }
                if word.contains(['=', '#', '?']) || word.contains("://")
                    || word.contains(".lovable.app") || word.starts_with("//")
                    || word.split(|c: char| !c.is_ascii_alphanumeric()).any(|part| {
                        part.len() >= 24 || (part.len() >= 6 && state.hidden.contains(&blake3::hash(part.as_bytes())))
                    })
                {
                    continue;
                }
                page.push(" ");
                page.push(word);
            }
            page.line();
        }
        // Attribute the result to the public wrapper, never its transient frame.
        page.finish(self.shared).unwrap_or_else(failed)
    }
}

impl State {
    fn remember(&mut self, value: &str) {
        for part in value.split(|c: char| !c.is_ascii_alphanumeric()) {
            if (6..24).contains(&part.len()) && self.hidden.len() < 512 {
                self.hidden.insert(blake3::hash(part.as_bytes()));
            }
        }
    }

    fn remember_url(&mut self, url: &Url) {
        if preview(url) {
            self.remember(url.path().rsplit('/').next().unwrap_or_default());
        }
        if let Some(fragment) = url.fragment() {
            self.remember(fragment);
        }
        for (_, value) in url.query_pairs() {
            self.remember(&value);
        }
    }

    fn prepare(
        &mut self,
        req: Request<()>,
        kind: PreviewResource,
        url: &Url,
        host: &str,
    ) -> Result<(Site, Request<Body>), Status> {
        use PreviewResource::*;
        let method = if kind == Preflight { Method::OPTIONS } else { Method::GET };
        if self.requests >= MAX_REQUESTS || req.method() != method || url.fragment().is_some() {
            return Err(Status::Blocked);
        }
        let site = match (host, kind) {
            ("lovable.dev", MainDocument) if self.next_main.as_ref() == Some(url) => {
                self.next_main = None;
                Site::Shell
            }
            ("lovable.dev", Script | Style | Fetch) if self.main_loaded => Site::Shell,
            ("api.lovable.dev", Fetch | Preflight) if self.main_loaded => Site::Api,
            (_, Frame) if self.main_loaded && !self.frame_loaded => {
                if self.child.is_none() && host.strip_suffix(".lovable.app").is_some_and(|id| !id.contains('.')) {
                    self.child = Some(host.to_owned());
                } else if self.next_frame.as_ref() != Some(url) {
                    return Err(Status::Blocked);
                }
                self.next_frame = None;
                self.remember_url(url);
                Site::App
            }
            (_, Script | Style | Fetch) if self.frame_loaded && self.child.as_deref() == Some(host) => Site::App,
            _ => return Err(Status::Blocked),
        };
        self.requests += 1;
        let mut request = Request::builder().method(method).uri(target(url))
            .header(header::HOST, host).header(header::ACCEPT_ENCODING, "identity")
            .body(Body::empty()).map_err(|_| Status::Blocked)?;
        let headers = request.headers_mut();
        for key in [header::ACCEPT, header::USER_AGENT] {
            if let Some(value) = req.headers().get(&key) {
                headers.insert(key, value.clone());
            }
        }
        if let Some(origin) = req.headers().get(header::ORIGIN) {
            if origin != "https://lovable.dev" && !(site == Site::App && origin == url.origin().ascii_serialization().as_str()) {
                return Err(Status::Blocked);
            }
            headers.insert(header::ORIGIN, origin.clone());
        }
        if site == Site::Api {
            if headers.get(header::ORIGIN).is_none() {
                return Err(Status::Blocked);
            }
            if kind == Preflight {
                let requested = req.headers().get(header::ACCESS_CONTROL_REQUEST_HEADERS).ok_or(Status::Blocked)?;
                if !req.headers().get(header::ACCESS_CONTROL_REQUEST_METHOD).is_some_and(|v| v == "GET")
                    || requested.to_str().map_err(|_| Status::Blocked)?.split(',')
                        .any(|key| !API_HEADERS.iter().any(|allowed| allowed.eq_ignore_ascii_case(key.trim())))
                {
                    return Err(Status::Blocked);
                }
                headers.insert(header::ACCESS_CONTROL_REQUEST_METHOD, HeaderValue::from_static("GET"));
                headers.insert(header::ACCESS_CONTROL_REQUEST_HEADERS, requested.clone());
            } else {
                for &name in API_HEADERS {
                    if let Some(value) = req.headers().get(name) {
                        let mut value = value.clone();
                        if name == "x-lovable-preview-token" {
                            self.remember(value.to_str().map_err(|_| Status::Blocked)?);
                            value.set_sensitive(true);
                        }
                        headers.insert(name, value);
                    }
                }
            }
        }
        if site == Site::App && !self.cookies.is_empty() {
            let now = chrono::Utc::now().timestamp();
            self.cookies.retain(|_, (_, expiry)| *expiry > now);
            if !self.cookies.is_empty() {
                let pairs = self.cookies.values().map(|(pair, _)| pair.as_str()).collect::<Vec<_>>().join("; ");
                let mut value = HeaderValue::from_str(&pairs).map_err(|_| Status::Blocked)?;
                value.set_sensitive(true);
                headers.insert(header::COOKIE, value);
            }
        }
        Ok((site, request))
    }

    // Interception happens before Chromium attaches Cookie. Carry only the
    // selected frame's HTTPS root cookies that allow third-party-frame use.
    // No parent-domain cookies, user cookies or persistence beyond this broker.
    fn set_child_cookie(&mut self, url: &Url, value: &HeaderValue) -> bool {
        let Ok(raw) = value.to_str() else { return false };
        if raw.len() > 4096 {
            return false;
        }
        let mut parts = raw.split(';').map(str::trim);
        let Some(pair) = parts.next() else { return false };
        let Some((name, data)) = pair.split_once('=') else { return false };
        if name.is_empty() || name.contains([' ', ',']) || (self.cookies.len() >= 8 && !self.cookies.contains_key(name)) {
            return false;
        }
        let mut secure = false;
        let mut cross_site = false;
        let mut root = url.path().matches('/').count() == 1;
        let mut expires = i64::MAX;
        let mut max_age = None;
        for part in parts {
            let (key, attr) = part.split_once('=').unwrap_or((part, ""));
            match key.to_ascii_lowercase().as_str() {
                "secure" => secure = true,
                "samesite" => cross_site = attr.eq_ignore_ascii_case("none"),
                "domain" if !url.domain().is_some_and(|host| attr.trim_start_matches('.').eq_ignore_ascii_case(host)) => return false,
                "path" => root = attr == "/",
                "max-age" => max_age = attr.parse::<i64>().ok(),
                "expires" => {
                    let Ok(date) = chrono::DateTime::parse_from_rfc2822(attr) else { return false };
                    expires = date.timestamp();
                }
                _ => {}
            }
        }
        if !secure || !root || !cross_site {
            return false;
        }
        let now = chrono::Utc::now().timestamp();
        let expiry = max_age.map_or(expires, |secs| now.saturating_add(secs));
        if data.is_empty() || expiry <= now {
            self.cookies.remove(name);
        } else {
            self.remember(data);
            self.cookies.insert(name.to_owned(), (pair.to_owned(), expiry));
        }
        true
    }

    fn received(&mut self, url: &Url, site: Site, kind: PreviewResource, status: u16, headers: &HeaderMap) -> Result<(), Status> {
        use PreviewResource::*;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if self.redirects >= MAX_REDIRECTS {
                return Err(Status::Blocked);
            }
            let location = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()).ok_or(Status::Blocked)?;
            if location.contains(['@', '\\']) || location.chars().any(char::is_control) {
                return Err(Status::Blocked);
            }
            let next = url.join(location).map_err(|_| Status::Blocked)?;
            let mut next = public_url(next.as_str(), MAX_TARGET).ok_or(Status::Blocked)?;
            self.remember_url(&next);
            next.set_fragment(None);
            self.redirects += 1;
            match kind {
                MainDocument if preview(&next) => self.next_main = Some(next),
                Frame if next.domain() == self.child.as_deref() => self.next_frame = Some(next),
                _ => return Err(Status::Blocked),
            }
        } else if matches!(kind, MainDocument | Frame) {
            if status != 200 {
                return Err(Status::Unavailable);
            }
            if !headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.split(';').next().is_some_and(|m| m.trim().eq_ignore_ascii_case("text/html")))
            {
                return Err(Status::Unsupported);
            }
            if site == Site::Shell { self.main_loaded = true; } else { self.frame_loaded = true; }
        }
        Ok(())
    }
}
