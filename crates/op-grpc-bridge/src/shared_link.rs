//! Anonymous public HTTPS reads for one indexed link of a running chat turn.
//! Nothing here follows links in a page, executes script, or borrows a browser.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use futures::StreamExt;
use hyper::{Request, Response, body::Incoming, header};
use hyper_util::rt::TokioIo;
use op_plugins::state_plugins::chat_sdk::{self, SharedLinkOutput, SharedLinkStatus as Status};
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use quick_xml::{Reader, events::{BytesStart, Event as Xml}};
use reqwest::Url;
use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::runtime::BackendContext;

mod broker;
pub(crate) mod launcher;
mod render;

use broker::{PreviewBroker, PreviewResource};

const MAX_URL: usize = 4096;
const MAX_REDIRECTS: usize = 4;
const MAX_HTML: usize = 512 * 1024;
const MAX_MARKDOWN: usize = 64 * 1024;
const MAX_TEXT: usize = 12 * 1024;

/// Shared by the turn's link picker and the transport. Accept only DNS names:
/// even alternative numeric IPv4 notations normalize to an IP, not a domain.
pub(crate) fn candidate_url(raw: &str) -> Option<Url> {
    let mut url = public_url(raw, MAX_URL)?;
    if url.query_pairs().any(|(key, _)| matches!(key.to_ascii_lowercase().as_str(),
        "password" | "token" | "access_token" | "auth" | "api_key" | "apikey"
        | "signature" | "x-amz-signature" | "x-goog-signature"))
    {
        return None;
    }
    // A public share fragment belongs to the isolated browser only. It
    // must not enter an HTTP request target, a receipt or a model response.
    if !preview(&url) {
        url.set_fragment(None);
    }
    Some(url)
}

fn preview(url: &Url) -> bool {
    url.domain() == Some("lovable.dev")
        && url.path().strip_prefix("/preview/").or_else(|| url.path().strip_prefix("/share-preview/"))
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')))
}

fn public_url(raw: &str, limit: usize) -> Option<Url> {
    if raw.len() > limit || !raw.get(..8)?.eq_ignore_ascii_case("https://")
        || raw.contains(|c: char| c == '\\' || c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let authority = raw[8..].split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    let host = url.domain()?;
    let (_, tld) = host.rsplit_once('.')?;
    if url.port().is_some() || !url.username().is_empty() || url.password().is_some()
        || host.len() > 253 || tld.len() < 2 || !tld.starts_with(|c: char| c.is_ascii_alphabetic())
        || host.split('.').any(|label| {
            label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
                || !label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                || matches!(label, "localhost" | "metadata" | "instance-data")
        })
        || matches!(tld, "local" | "localdomain" | "internal" | "home" | "lan" | "corp"
            | "intranet" | "private" | "arpa" | "onion" | "test" | "invalid" | "example" | "alt")
    {
        return None;
    }
    Some(url)
}

/// Reject the IANA special-purpose, non-unicast and transition ranges, not
/// just RFC1918. The Azure platform virtual address is not a public endpoint.
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !matches!(v4.octets(),
            [0 | 10 | 127 | 224..=255, ..] | [100, 64..=127, ..] | [169, 254, ..]
            | [172, 16..=31, ..] | [192, 168, ..] | [192, 0, 0 | 2, _]
            | [192, 31, 196, _] | [192, 52, 193, _] | [192, 88, 99, _] | [192, 175, 48, _]
            | [198, 18..=19, ..] | [198, 51, 100, _] | [203, 0, 113, _] | [168, 63, 129, 16]),
        IpAddr::V6(v6) => {
            // Only 2000::/3 unicast. Excludes mapped, compatible and NAT64
            // prefixes; explicitly exclude Teredo, 6to4 and ISATAP as well.
            let segments = v6.segments();
            (0x2000..=0x3fff).contains(&segments[0]) && !matches!(segments,
                [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                | [0x2620, 0x4f, 0x8000, ..] | [_, _, _, _, 0 | 0x200, 0x5efe, _, _])
        }
    }
}

async fn destinations(host: &str) -> Result<Vec<SocketAddr>, Status> {
    // Absolute DNS query: never qualify a pasted name with a local search suffix.
    let name = format!("{host}.");
    let mut addresses = Vec::new();
    for addr in lookup_host((name.as_str(), 443)).await.map_err(|_| Status::Unavailable)? {
        if !public(addr.ip()) || addresses.len() >= 64 {
            return Err(Status::Blocked);
        }
        addresses.push(addr);
    }
    if addresses.is_empty() {
        return Err(Status::Unavailable);
    }
    Ok(addresses)
}

// The DNS answer is pinned per operation. Check local assignments anew before
// every dial, including public addresses and directed broadcasts on this host.
fn reject_local(addresses: &[SocketAddr]) -> Result<(), Status> {
    for interface in nix::ifaddrs::getifaddrs().map_err(|_| Status::Blocked)? {
        for local in [interface.address, interface.broadcast].into_iter().flatten() {
            let ip = local.as_sockaddr_in().map(|a| IpAddr::V4(a.ip()))
                .or_else(|| local.as_sockaddr_in6().map(|a| IpAddr::V6(a.ip())));
            if ip.is_some_and(|ip| addresses.iter().any(|addr| addr.ip() == ip)) {
                return Err(Status::Blocked);
            }
        }
    }
    Ok(())
}

async fn admitted(ctx: &BackendContext<'_>) -> Result<(), Status> {
    ctx.runtime.authorize_nested(ctx.caller, chat_sdk::PLUGIN_NAME, chat_sdk::READ_SHARED_LINK_METHOD)
        .await.map_err(|_| Status::Blocked)?;
    ctx.caller.shared_link_is_current().then_some(()).ok_or(Status::Blocked)
}

fn failed(status: Status) -> SharedLinkOutput {
    SharedLinkOutput { status, origin: None, text: None, truncated: false }
}

pub(crate) async fn read(ctx: &BackendContext<'_>, raw: &str) -> SharedLinkOutput {
    let Some(url) = candidate_url(raw) else { return failed(Status::Blocked) };
    if preview(&url) {
        return timeout(Duration::from_secs(20), async {
            if let Err(status) = admitted(ctx).await {
                return failed(status);
            }
            render::read(ctx, &url).await
        }).await.unwrap_or_else(|_| failed(Status::Unavailable));
    }
    timeout(Duration::from_secs(10), fetch(ctx, url)).await
        .unwrap_or(Err(Status::Unavailable)).unwrap_or_else(failed)
}

fn tls_connector() -> Result<TlsConnector, Status> {
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions().map_err(|_| Status::Unavailable)?
        .with_root_certificates(rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(tls)))
}

// The owner holds the driver only for this read, even for pooled connections.
// A canceled render or timed-out transfer never leaves a detached HTTP read.
struct Connection {
    sender: hyper::client::conn::http1::SendRequest<Body>,
    driver: tokio::task::JoinHandle<Result<(), hyper::Error>>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

async fn connect(
    ctx: &BackendContext<'_>,
    connector: &TlsConnector,
    host: &str,
    addresses: &[SocketAddr],
) -> Result<Connection, Status> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| Status::Blocked)?;
    admitted(ctx).await?;
    reject_local(addresses)?;
    // DNS names serve only TLS and Host; dial only checked socket addresses.
    let tcp = timeout(Duration::from_secs(4), TcpStream::connect(addresses))
        .await.map_err(|_| Status::Unavailable)?.map_err(|_| Status::Unavailable)?;
    let tls = connector.connect(name, tcp).await.map_err(|_| Status::Unavailable)?;
    let (sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(64 * 1024).handshake(TokioIo::new(tls))
        .await.map_err(|_| Status::Unavailable)?;
    Ok(Connection { sender, driver: tokio::spawn(connection) })
}

// Normalized https://<domain>/<path>[?<query>] with optional browser fragment.
fn target(url: &Url) -> &str {
    let path = &url.as_str()[8 + url.domain().expect("checked DNS name").len()..];
    path.split_once('#').map_or(path, |(target, _)| target)
}

async fn fetch(ctx: &BackendContext<'_>, mut url: Url) -> Result<SharedLinkOutput, Status> {
    let connector = tls_connector()?;
    let mut redirects = 0;
    let mut markdown = true;
    loop {
        let host = url.domain().ok_or(Status::Blocked)?;
        admitted(ctx).await?;
        let addresses = destinations(host).await?;
        let mut connection = connect(ctx, &connector, host, &addresses).await?;
        let request = Request::get(target(&url))
            .header(header::HOST, host)
            .header(header::ACCEPT, if markdown { "text/markdown" } else { "text/html, text/plain" })
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::CONNECTION, "close")
            .body(Body::empty()).map_err(|_| Status::Blocked)?;
        admitted(ctx).await?;
        let response = connection.sender.send_request(request).await.map_err(|_| Status::Unavailable)?;
        match handle(response, &url).await? {
            Reply::Page(page) => return Ok(page),
            Reply::NotAcceptable if markdown => markdown = false,
            Reply::NotAcceptable => return Err(Status::Unsupported),
            Reply::Redirect(next) if redirects < MAX_REDIRECTS => {
                redirects += 1;
                url = next;
            }
            Reply::Redirect(_) => return Err(Status::Blocked),
        }
    }
}

enum Reply {
    Page(SharedLinkOutput),
    Redirect(Url),
    NotAcceptable,
}

async fn handle(response: Response<Incoming>, url: &Url) -> Result<Reply, Status> {
    let headers = response.headers();
    match response.status().as_u16() {
        200 => {}
        204 => return Err(Status::Empty),
        301 | 302 | 303 | 307 | 308 => {
            let location = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()).ok_or(Status::Blocked)?;
            if location.len() > MAX_URL || location.contains(['@', '\\']) || location.chars().any(char::is_control) {
                return Err(Status::Blocked);
            }
            let target = url.join(location).map_err(|_| Status::Blocked)?;
            let next = candidate_url(target.as_str()).ok_or(Status::Blocked)?;
            if next.path().split('/').any(|s| matches!(s.to_ascii_lowercase().as_str(),
                "login" | "signin" | "sign-in" | "auth" | "oauth" | "sso")) {
                return Err(Status::AccessRequired);
            }
            return Ok(Reply::Redirect(next));
        }
        401..=403 | 407 | 451 => return Err(Status::AccessRequired),
        406 => return Ok(Reply::NotAcceptable),
        _ => return Err(Status::Unavailable),
    }
    if headers.get_all(header::CONTENT_ENCODING).iter().any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity")) {
        return Err(Status::Unsupported);
    }
    let mime = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next()).ok_or(Status::Unsupported)?.trim().to_ascii_lowercase();
    let limit = match mime.as_str() {
        "text/html" | "application/xhtml+xml" => MAX_HTML,
        "text/markdown" | "text/x-markdown" | "text/plain" => MAX_MARKDOWN,
        _ => return Err(Status::Unsupported),
    };
    let mut stream = Body::new(response.into_body()).into_data_stream();
    let mut bytes = Vec::new();
    let mut page = Page::default();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| Status::Unavailable)?;
        let take = chunk.len().min(limit - bytes.len());
        bytes.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            page.truncated = true;
            break;
        }
    }
    let source = match std::str::from_utf8(&bytes) {
        Ok(s) => s,
        Err(e) if page.truncated && e.error_len().is_none() => {
            std::str::from_utf8(&bytes[..e.valid_up_to()]).map_err(|_| Status::Unsupported)?
        }
        Err(_) => return Err(Status::Unsupported),
    };
    match mime.as_str() {
        "text/html" | "application/xhtml+xml" => page.html(source),
        "text/plain" if !source.contains("</") && !source.contains("<!--") => {
            for line in source.lines() {
                page.push(line);
                page.line();
            }
        }
        "text/plain" => page.html(source),
        _ => page.markdown(source),
    }
    page.finish(url).map(Reply::Page)
}

#[derive(Default)]
struct Page {
    text: String,
    truncated: bool,
    password: bool,
    loading_title: bool,
}

impl Page {
    fn push(&mut self, text: &str) {
        for ch in text.chars() {
            let ch = if ch.is_whitespace() {
                if self.text.is_empty() || self.text.ends_with([' ', '\n']) {
                    continue;
                }
                ' '
            } else if ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                continue;
            } else {
                ch
            };
            if self.text.len() + ch.len_utf8() > MAX_TEXT {
                self.truncated = true;
                break;
            }
            self.text.push(ch);
        }
    }

    fn line(&mut self) {
        if self.text.ends_with(' ') {
            self.text.pop();
        }
        if !self.text.is_empty() && !self.text.ends_with('\n') && self.text.len() < MAX_TEXT {
            self.text.push('\n');
        }
    }

    fn finish(mut self, url: &Url) -> Result<SharedLinkOutput, Status> {
        self.text.truncate(self.text.trim_end().len());
        if self.password {
            return Err(Status::AccessRequired);
        }
        // A client-only shell can still contain substantial static text:
        // navigation, skip links and the entire cookie consent dialog.
        if self.loading_title || !self.text.chars().any(char::is_alphanumeric) {
            return Err(Status::Empty);
        }
        if self.text.len() < 1024 {
            let text = self.text.to_ascii_lowercase();
            if ["sign in to continue", "log in to continue", "sign in to view", "log in to view",
                "authentication required", "access denied", "request access", "this project is private",
                "verify you are human", "sign in with google", "continue with google"]
                .iter().any(|s| text.contains(s))
                || matches!(text.as_str(), "log in" | "sign in" | "login" | "unauthorized" | "forbidden")
            {
                return Err(Status::AccessRequired);
            }
            if text.contains("enable javascript") || text.contains("javascript is required")
                || matches!(text.trim_end_matches(['.', '…']), "loading" | "loading app" | "please wait"
                    | "just a moment" | "edit with lovable" | "edit on lovable")
            {
                return Err(Status::Empty);
            }
        }
        Ok(SharedLinkOutput {
            status: Status::Read,
            origin: Some(url.origin().ascii_serialization()),
            text: Some(self.text),
            truncated: self.truncated,
        })
    }

    fn markdown(&mut self, source: &str) {
        let mut skip_to = 0;
        let parser = Parser::new_ext(source, Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH);
        for (event, span) in parser.into_offset_iter() {
            if span.start < skip_to {
                continue;
            }
            match event {
                Event::Start(Tag::HtmlBlock) => self.html(&source[span]),
                Event::InlineHtml(tag) => match Reader::from_str(&tag).read_event() {
                    Ok(Xml::Start(open)) => {
                        if let Some(end) = hidden_end(&source[span.end..], open.name().as_ref()) {
                            skip_to = span.end + end;
                        } else {
                            self.open(&open);
                        }
                    }
                    Ok(Xml::Empty(open)) => self.open(&open),
                    Ok(Xml::End(close)) => self.boundary(close.name().as_ref()),
                    _ => {}
                },
                Event::Start(Tag::CodeBlock(_)) => skip_to = span.end,
                Event::Text(text) | Event::Code(text) => self.push(&text),
                Event::SoftBreak | Event::HardBreak | Event::Rule
                | Event::End(TagEnd::Heading(_) | TagEnd::Paragraph | TagEnd::Item | TagEnd::TableRow) => self.line(),
                Event::End(TagEnd::Link | TagEnd::TableCell) => self.push(" "),
                _ => {}
            }
        }
    }

    fn html(&mut self, mut source: &str) {
        // Use the streaming tokenizer, not XML tree validation: ordinary HTML
        // omits end tags and has void elements, unquoted attributes and raw
        // script/style bodies. No recursive traversal or external entities.
        'document: loop {
            let mut reader = Reader::from_str(source);
            reader.config_mut().check_end_names = false;
            reader.config_mut().allow_unmatched_ends = true;
            loop {
                match reader.read_event() {
                    Ok(Xml::Start(tag)) => {
                        let rest = &source[reader.buffer_position() as usize..];
                        if let Some(end) = hidden_end(rest, tag.name().as_ref()) {
                            if tag.name().as_ref().eq_ignore_ascii_case(b"title") {
                                let title = rest[..end].split('<').next().unwrap_or_default();
                                self.loading_title |= title.trim().trim_end_matches(['.', '…'])
                                    .eq_ignore_ascii_case("loading");
                            }
                            source = &rest[end..];
                            continue 'document;
                        }
                        self.open(&tag);
                    }
                    Ok(Xml::Empty(tag)) => self.open(&tag),
                    Ok(Xml::End(tag)) => self.boundary(tag.name().as_ref()),
                    Ok(Xml::Text(text)) => {
                        if let Ok(decoded) = text.unescape() {
                            self.push(&decoded);
                        } else if let Ok(raw) = std::str::from_utf8(&text) {
                            self.push(raw);
                        }
                    }
                    Ok(Xml::Eof) => return,
                    Err(_) => { self.truncated = true; return; }
                    _ => {}
                }
            }
        }
    }

    fn open(&mut self, tag: &BytesStart<'_>) {
        if tag.name().as_ref().eq_ignore_ascii_case(b"input") {
            self.password |= tag.html_attributes().with_checks(false).flatten().any(|a| {
                a.key.as_ref().eq_ignore_ascii_case(b"type") && a.value.eq_ignore_ascii_case(b"password")
            });
        }
        self.boundary(tag.name().as_ref());
    }

    fn boundary(&mut self, name: &[u8]) {
        if name.eq_ignore_ascii_case(b"a") || name.eq_ignore_ascii_case(b"button") {
            self.push(" ");
        } else if ["br", "hr", "p", "div", "nav", "li", "main", "section", "header", "footer", "article",
            "h1", "h2", "h3", "h4", "h5", "h6", "tr", "td", "th"].iter().any(|s| name.eq_ignore_ascii_case(s.as_bytes())) {
            self.line();
        }
    }
}

/// Raw text can contain '<', '>' and arbitrary non-markup. Skip through the
/// matching HTML close delimiter before resuming tokenization, or to EOF.
fn hidden_end(rest: &str, name: &[u8]) -> Option<usize> {
    if !["script", "style", "title", "noscript", "template", "iframe", "svg", "canvas", "textarea"]
        .iter().any(|s| name.eq_ignore_ascii_case(s.as_bytes())) {
        return None;
    }
    for (offset, _) in rest.match_indices("</") {
        let tail = &rest.as_bytes()[offset + 2..];
        if tail.len() > name.len() && tail[..name.len()].eq_ignore_ascii_case(name)
            && (tail[name.len()] == b'>' || tail[name.len()].is_ascii_whitespace())
        {
            return Some(rest[offset..].find('>').map_or(rest.len(), |i| offset + i + 1));
        }
    }
    Some(rest.len())
}
