//! Private browser assets and the container's own FUSE namespace. Only the
//! dedicated guest loopback UI door serves these assets.
use _3tched_fs::mounted::MountedNamespace;
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};
use tower_http::services::{ServeDir, ServeFile};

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

pub(crate) const UI_MOUNT: &str = "/run/mounts/3tchedFS";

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
/// streams a running chat turn, with no lungs socket on the path. A view bound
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

pub(crate) fn assets(app: axum::Router) -> Result<axum::Router> {
    let root = PathBuf::from(setting("CHAT_UI_DIR")?.context("OP_UI_LISTEN requires CHAT_UI_DIR")?);
    ensure!(
        root == Path::new("/usr/local/share/op-browser-ui")
            && root.canonicalize()? == root
            && root.join("index.html").symlink_metadata()?.file_type().is_file()
            && root.join("assets").symlink_metadata()?.file_type().is_dir(),
        "configured container browser payload is absent"
    );
    // Static SvelteKit SPA (`fallback: 'index.html'`): every client route
    // boots from index.html; the client router renders the page.
    let index = root.join("index.html");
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
    .fold(app, |app, page| {
        app.route_service(page, ServeFile::new(&index))
    });
    Ok(app.nest_service("/assets", ServeDir::new(root.join("assets"))))
}
