//! A local viewer may request only its own desktop. The connector owns the
//! TLS client, signer and pinned view. Never pass a credential or a gRPC
//! channel to the process which loads the user's display libraries.

use super::{Remote, outcome_result, proto::{CallRequest, MethodRef, WireRecord}, surface_code};
use crate::connector::{MountSettings, mount_account_uid};
use _3tched_fs::{dispatch::receipt_for_local_result, namespace::Surface, store::ObjectStore};
use anyhow::{Context, Result, ensure};
use futures::{SinkExt, channel::mpsc};
use std::{os::linux::net::SocketAddrExt, os::unix::net as unix, path::Path, sync::Arc, time::Duration};
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWriteExt}, net::{UnixListener, UnixStream}, time::timeout};
use uuid::Uuid;

const HELLO: &[u8] = b"3tched.desktop.v1";
const OPEN: u8 = 1;
const IO_LIMIT: Duration = Duration::from_secs(2);
/// Admission opens a fresh door connection, proves the mount role and
/// replicates the identity's whole `Our` view (tens of megabytes) before the
/// self read. On a loaded door that takes longer than 30 seconds, so the
/// budget covers replication rather than one round trip. The viewer waits
/// the same time.
pub const ADMISSION: Duration = Duration::from_secs(180);
pub const MAX_DISPLAY: usize = 65536;
const MAX_INPUT: usize = 4096;

// Linux abstract Unix sockets need no access to the private service runtime
// directory. The name is public; kernel peer credentials authenticate both ends.
fn endpoint(owner: u32) -> String {
    format!("3tched.gnoppix-desktop.v1.{owner}")
}

fn listen(owner: u32) -> Result<UnixListener> {
    let connector = mount_account_uid()?;
    // SAFETY: the UID getters take no arguments and cannot fail.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    ensure!(connector != 0 && uid == connector && euid == connector && owner != 0 && owner != uid);
    let address = unix::SocketAddr::from_abstract_name(endpoint(owner))?;
    let listener = unix::UnixListener::bind_addr(&address)?;
    listener.set_nonblocking(true)?;
    Ok(UnixListener::from_std(listener)?)
}

/// The viewer never runs as root, as the signer or under a setuid wrapper.
pub fn viewer_uid() -> Result<u32> {
    // SAFETY: the UID getters take no arguments and cannot fail.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    ensure!(uid != 0 && uid == euid && uid != mount_account_uid()?);
    Ok(uid)
}

/// The Decoy's value is a comparison only. No local request names a session.
pub async fn connect(expected: Uuid) -> Result<UnixStream> {
    let owner = viewer_uid()?;
    let address = format!("\0{}", endpoint(owner));
    let mut socket = UnixStream::connect(address).await?;
    ensure!(socket.peer_cred()?.uid() == mount_account_uid()?);
    socket.write_all(HELLO).await?;
    let mut session = [0; 16];
    socket.read_exact(&mut session).await?;
    ensure!(!expected.is_nil() && expected.as_bytes() == &session, "sign-in does not match the mounted identity");
    socket.write_u8(OPEN).await?;
    Ok(socket)
}

/// Service for the existing mount process. A busy viewer has no waiting
/// list: in particular an Open never runs later after another user leaves.
pub async fn serve(settings: &MountSettings, config: Arc<rustls::ClientConfig>, runtime: &Path) {
    if let Ok(listener) = listen(settings.owner_uid) {
        'accept: while let Ok((socket, _)) = listener.accept().await {
            if !socket.peer_cred().is_ok_and(|peer| peer.uid() == settings.owner_uid) {
                continue;
            }
            let viewer = serve_one(socket, settings, config.clone(), runtime);
            tokio::pin!(viewer);
            loop {
                tokio::select! {
                    _ = &mut viewer => break,
                    other = listener.accept() => if other.is_err() { break 'accept; },
                }
            }
        }
    }
    // An unavailable local viewer endpoint must not take down either FUSE mount.
    tracing::warn!("native desktop endpoint unavailable");
    std::future::pending().await
}

async fn serve_one(mut socket: UnixStream, settings: &MountSettings, config: Arc<rustls::ClientConfig>, runtime: &Path) -> Result<()> {
    let mut hello = [0; HELLO.len()];
    timeout(IO_LIMIT, socket.read_exact(&mut hello)).await??;
    ensure!(hello.as_slice() == HELLO);
    let remote = timeout(ADMISSION, async {
        let door = tokio::net::lookup_host(settings.door.as_str()).await?.next().context("door unavailable")?;
        let remote = Remote::connect(door, config, settings.keys()).await?;
        let link = remote.current_link()?;
        let session = own_session(&remote, runtime).await?;
        socket.write_all(session.as_bytes()).await?;
        ensure!(timeout(IO_LIMIT, socket.read_u8()).await?? == OPEN);
        ensure!(remote.current_link()? == link, "connection changed during admission");
        Ok::<_, anyhow::Error>(remote)
    }).await??;
    relay(socket, &remote).await
}

async fn own_session(remote: &Remote, runtime: &Path) -> Result<Uuid> {
    const PLUGIN: &str = "identity_sled";
    const METHOD: &str = "get_own_identity";
    let scratch = tempfile::tempdir_in(runtime)?;
    let store = ObjectStore::open(scratch.path())?;
    let view = remote.replicate(Surface::Our, &store).await?;
    let object = store.object_for_view(&view, PLUGIN)?;
    let declaration = object.schema.methods.get(METHOD).context("self read unavailable")?;
    ensure!(declaration.required_capability.as_deref() == Some("cap.identity.sled.self.read@v1"));
    let operation = Uuid::new_v4().to_string();
    let request = CallRequest {
        method: Some(MethodRef {
            surface: surface_code(Surface::Our) as i32,
            view_id: view.view_id,
            plugin_id: PLUGIN.into(),
            method: METHOD.into(),
        }),
        arguments: b"{}".to_vec(),
        operation_id: operation.clone(),
    };
    // Directly on the already attached dedicated channel. Neither the self
    // pin nor the eventual desktop may be replayed via mount retry logic.
    let reply = remote.client.clone().call(request).await?.into_inner();
    let receipt = receipt_for_local_result(PLUGIN, METHOD, declaration, outcome_result(reply)?, &operation)?;
    verified_session(&receipt.result["result"])
}

fn verified_session(result: &serde_json::Value) -> Result<Uuid> {
    let identity = &result["identity"];
    ensure!(result["principal_id"].as_str().is_some_and(|id| !id.is_empty())
        && identity["active"] == true && identity["instance"]["name"] == "Gnoppix",
        "the current identity is not Gnoppix");
    let id = Uuid::parse_str(identity["session_id"].as_str().context("missing session")?)?;
    ensure!(!id.is_nil());
    Ok(id)
}

/// A Unix byte stream carries whole 3tched.desktop.v1 records, never JSON
/// or a second media protocol. Read one header before allocating the body.
pub async fn read_record(reader: &mut (impl AsyncRead + Unpin), limit: usize, record: &mut Vec<u8>) -> Result<()> {
    record.resize(12, 0);
    reader.read_exact(record).await?;
    let size = 12 + usize::from(u16::from_be_bytes([record[10], record[11]]));
    ensure!(size <= limit);
    record.resize(size, 0);
    reader.read_exact(&mut record[12..]).await?;
    Ok(())
}

async fn relay(mut socket: UnixStream, remote: &Remote) -> Result<()> {
    let (mut viewer, mut display) = socket.split();
    let (mut tx, rx) = mpsc::channel(8);
    // No synthetic opener: the door speaks first. A local close also cancels
    // a pending gRPC open, even when the network is stalled.
    let upstream = async {
        while !tx.is_closed() {
            let mut record = Vec::new();
            read_record(&mut viewer, MAX_INPUT, &mut record).await?;
            timeout(IO_LIMIT, tx.send(WireRecord { record })).await??;
        }
        Ok(())
    };
    let downstream = async {
        let mut client = remote.client.clone()
            .max_decoding_message_size(MAX_DISPLAY + 8)
            .max_encoding_message_size(MAX_INPUT + 8);
        let mut stream = client.desktop(rx).await?.into_inner();
        while let Some(WireRecord { record }) = stream.message().await? {
            ensure!((12..=MAX_DISPLAY).contains(&record.len())
                && usize::from(u16::from_be_bytes([record[10], record[11]])) == record.len() - 12);
            timeout(IO_LIMIT, display.write_all(&record)).await??;
        }
        Ok(())
    };
    tokio::select! { result = upstream => result, result = downstream => result }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_budget_covers_replicating_the_identity_view() {
        // Measured on 1424: attachment took about 5 s, the view transfer began
        // about 26 s after the hello and was still arriving at 30 s.
        assert!(ADMISSION >= Duration::from_secs(120));
    }

    #[test]
    fn matching_device_name_cannot_substitute_for_the_bound_instance() {
        let mut value = serde_json::json!({"principal_id":"owner", "identity":{
            "session_id":"12345678-1234-4234-8234-123456789abc", "active":true,
            "instance":{"name":"elsewhere"}, "device":{"name":"Gnoppix"}
        }});
        assert!(verified_session(&value).is_err());
        value["identity"]["instance"]["name"] = "Gnoppix".into();
        assert!(verified_session(&value).is_ok());
        value["identity"]["active"] = false.into();
        assert!(verified_session(&value).is_err());
    }
}
