//! Observe only the bus belonging to the caller's verified runtime disk.
use std::{
    fs::{File, OpenOptions},
    io,
    os::fd::AsRawFd,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    time::Duration,
};
use anyhow::{Context, Result, ensure};
use op_plugins::state_plugins::session_bus::{
    GetBusStateInput, GetNameOwnerInput, IntrospectObjectInput, IntrospectObjectOutput,
    ListNamesInput, ListNamesOutput, NameOwnerOutput, SessionBusState,
};
use serde_json::{Value, from_value, to_value};
use tokio::net::UnixStream;
use zbus::{fdo::DBusProxy, proxy::MethodFlags};
use crate::{core::BackendStateUpdate, runtime::{BackendContext, BackendOutcome, RuntimeError}};

pub(super) async fn dispatch(
    ctx: &BackendContext<'_>, method: &str, args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let value = tokio::time::timeout(Duration::from_secs(8), observe(ctx, method, args))
        .await.context("session bus operation timed out")
        .and_then(|result| result).map_err(RuntimeError::backend)?;
    super::revalidate(ctx).await?;
    let state = match method {
        "get_state" => BackendStateUpdate::Replace(value.clone()),
        _ => BackendStateUpdate::Unchanged,
    };
    Ok(super::private_result(ctx, value, state))
}

async fn connect_private_bus(label: &str) -> io::Result<UnixStream> {
    let mut parent = File::open("/run")?;
    for component in ["opdbus", "ct", label] {
        parent = OpenOptions::new().read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(format!("/proc/self/fd/{}/{component}", parent.as_raw_fd()))?;
        let metadata = parent.metadata()?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unsafe session bus directory"));
        }
    }
    let socket = OpenOptions::new().read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(format!("/proc/self/fd/{}/session-bus.sock", parent.as_raw_fd()))?;
    let metadata = socket.metadata()?;
    if !metadata.file_type().is_socket() || metadata.uid() != 0 || metadata.nlink() != 1 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unsafe session bus socket"));
    }
    // Linux resolves this magic link to the held socket inode even if the
    // container replaces the directory entry during connect.
    UnixStream::connect(format!("/proc/self/fd/{}", socket.as_raw_fd())).await
}

async fn observe(ctx: &BackendContext<'_>, method: &str, args: &Value) -> Result<Value> {
    let address = op_plugins::state_plugins::session_bus::default_address();
    ensure!(args.get("address").is_none_or(|a| a.as_str() == Some(address.as_str())), "foreign bus address");
    let (container, label) =
        crate::runtime_fuse::runtime_directory(ctx.runtime, &ctx.caller.session_id).await?;
    ensure!(!label.is_empty() && label.bytes().all(|c| c.is_ascii_alphanumeric()
        || matches!(c, b'_' | b'-')), "invalid runtime component");
    let stream = match connect_private_bus(&label).await {
        Ok(stream) => stream,
        Err(e) if method == "get_state" && matches!(e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused) => {
            return Ok(to_value(SessionBusState {
                address, container, bus_id: String::new(), phase: "absent".into(),
                owned_names: Vec::new(),
            })?);
        }
        Err(e) => return Err(e.into()),
    };
    ensure!(stream.peer_cred()?.uid() == 0, "unexpected bus owner");
    let connection = zbus::connection::Builder::unix_stream(stream)
        .auth_mechanism(zbus::connection::AuthMechanism::External).build().await?;
    let daemon = DBusProxy::new(&connection).await?;
    match method {
        "get_state" | "list_names" => {
            let mut names: Vec<_> = daemon.list_names().await?.into_iter()
                .map(|name| name.to_string()).collect();
            names.sort();
            if method == "get_state" {
                let _: GetBusStateInput = from_value(args.clone())?;
                Ok(to_value(SessionBusState {
                    address, container, bus_id: daemon.get_id().await?.as_str().to_owned(),
                    phase: "listening".into(), owned_names: names,
                })?)
            } else {
                let _: ListNamesInput = from_value(args.clone())?;
                Ok(to_value(ListNamesOutput { address, names })?)
            }
        }
        "get_name_owner" => {
            let GetNameOwnerInput { name, .. } = from_value(args.clone())?;
            let owner = match daemon.get_name_owner(name.as_str().try_into()?).await {
                Ok(owner) => owner.to_string(),
                Err(zbus::fdo::Error::NameHasNoOwner(_)) => String::new(),
                Err(error) => return Err(error.into()),
            };
            Ok(to_value(NameOwnerOutput { name, owned: !owner.is_empty(), owner })?)
        }
        "introspect_object" => {
            let IntrospectObjectInput { destination, object_path, .. } = from_value(args.clone())?;
            let owner = daemon.get_name_owner(destination.as_str().try_into()?).await?;
            let proxy = zbus::Proxy::new(&connection, owner.as_str(), object_path.as_str(),
                "org.freedesktop.DBus.Introspectable").await?;
            let xml: String = proxy.call_with_flags("Introspect", MethodFlags::NoAutoStart.into(), &())
                .await?.context("missing introspection reply")?;
            ensure!(daemon.get_name_owner(destination.as_str().try_into()?).await? == owner,
                "bus owner changed during introspection");
            Ok(to_value(IntrospectObjectOutput { destination, object_path, xml })?)
        }
        _ => anyhow::bail!("unknown session bus observation"),
    }
}
