//! Direct operation access through the mounted identity namespace. No backend fallback.
#[cfg(test)]
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use crate::dispatch;
use crate::model::{MethodDecl, PluginSchema, TypedObjectBlob};
use crate::namespace::{MountIdentity, Surface, encode_component};

pub(crate) mod desktop;
pub(crate) mod proposal;
pub(crate) mod provider;
pub mod stop;
pub(crate) mod tls;
pub use tls::NegotiatedTls;
pub use stop::{StopResult, StopTarget};
pub use desktop::{
    DesktopCommand, DesktopDecision, DesktopGuard, DesktopPhase, DesktopRefusal, DesktopReport,
    DesktopRight, DesktopStatus,
};

const MAX_DOCUMENT: u64 = 16 * 1024 * 1024;
const MAX_RECEIPT: u64 = 16 * 1024 * 1024;

/// Linux _IOW('3', 0x41, [u8;16]): a descriptor-local opaque host binding,
/// never operation arguments, identity or a reusable authorization token.
pub const BIND_CALL_IOCTL: u32 = (1 << 30) | (16 << 16) | ((b'3' as u32) << 8) | 0x41;
/// Linux _IO('3', 0x42): ask the operation running on this descriptor to stop.
pub const CANCEL_CALL_IOCTL: u32 = ((b'3' as u32) << 8) | 0x42;

// Linux _IOR and _IOWR with a single 16-byte challenge. These never enter
// method arguments, progress, diagnostic text or the receipt.
const ID_IOCTL: u32 = (16 << 16) | ((b'3' as u32) << 8);
pub(super) const BIND_DESKTOP: u32 = (3 << 30) | ID_IOCTL | 0x52;

fn exchange_id(file: &File, command: u32, input: uuid::Uuid) -> std::io::Result<uuid::Uuid> {
    let mut bytes = input.into_bytes();
    // SAFETY: every command sent here transfers exactly this initialized
    // 16-byte array, which outlives ioctl together with the borrowed file.
    if unsafe { libc::ioctl(file.as_raw_fd(), command as libc::c_ulong, bytes.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(uuid::Uuid::from_bytes(bytes))
}

type MountProbe = Arc<dyn Fn(&Path, &File) -> Result<String> + Send + Sync>;

/// The guest UI and its unprivileged agent must pin the same local mount.
pub const GUEST_UI_MOUNT: &str = "/run/mounts/3tchedFS";

fn guest_surface(metadata: &Value) -> Result<()> {
    let surface = Surface::Our;
    ensure!(
        metadata["surface"].as_str() == Some(surface.as_str())
            && metadata["mount_name"].as_str() == Some(surface.mount_name()),
        "guest UI requires the OP-DBUS mount surface"
    );
    Ok(())
}

/// An expectation about an existing mount, never a source of identity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum IdentityMode {
    #[default]
    HostSession,
    GuestKernel,
    ContainerBound,
}

impl IdentityMode {
    fn check(
        self,
        identity: &MountIdentity,
        expected_session: Option<&str>,
        metadata: &Value,
    ) -> Result<()> {
        match (self, identity) {
            (Self::HostSession, MountIdentity::HostSession { session }) => {
                ensure!(
                    !session.is_empty() && metadata["session_id"].as_str() == Some(session),
                    "mounted host session declaration is inconsistent"
                );
                ensure!(
                    expected_session.is_none_or(|expected| expected == session),
                    "mounted identity session differs from --expected-session"
                );
            }
            (Self::GuestKernel, MountIdentity::GuestKernel)
            | (Self::ContainerBound, MountIdentity::ContainerBound) => {
                ensure!(
                    expected_session.is_none(),
                    "--expected-session is only a host_session consistency check"
                );
                ensure!(
                    metadata["session_id"].is_null(),
                    "non-session mount has inconsistent session metadata"
                );
            }
            (_, MountIdentity::Unbound) => bail!("unbound mount has no operation identity"),
            _ => bail!("mounted identity mode differs from the explicitly expected mode"),
        }
        Ok(())
    }
}

/// Preserve the original mounted denial without retrying or rewriting it.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct MountedDiagnostic(pub Value);

/// Produced only by accepting the declared browser TLS stream. Unlike a
/// general `Duplex`, this can supply provenance for the guest HTTP service.
pub struct BrowserTls {
    stream: crate::duplex::Duplex,
    carrier: BrowserCarrier,
}

impl BrowserTls {
    pub fn into_parts(self) -> (crate::duplex::Duplex, BrowserCarrier) {
        (self.stream, self.carrier)
    }
}

/// Private link to the original open file description, never an fd number,
/// browser-visible credential, or a way to read or write TLS bytes.
#[derive(Clone)]
pub struct BrowserCarrier {
    file: std::sync::Weak<tokio::io::unix::AsyncFd<File>>,
    instance: uuid::Uuid,
    max_chunk_bytes: u64,
    buffer_bytes: u64,
}

impl BrowserCarrier {
    pub fn limits(&self) -> (u64, u64) {
        (self.max_chunk_bytes, self.buffer_bytes)
    }

    pub fn mount_instance(&self) -> uuid::Uuid {
        self.instance
    }

    /// Validate a desktop return POST against its already-open viewer. A
    /// mounted container serves one bound session, and replacement revokes
    /// its previous login before a new route can accept a connection.
    pub fn check_desktop_return(&self, returning: &Self) -> Result<()> {
        ensure!(self.instance == returning.instance, "desktop attachment mount changed");
        let response = returning.file.upgrade().context("return carrier ended")?;
        // CARRIER fails for an inactive route, EOF, shutdown or a notices FD.
        // The descriptor IDs are connection-local; their equality is not required.
        exchange_id(response.get_ref(), tls::CARRIER, uuid::Uuid::nil())?;
        if !self.file.ptr_eq(&returning.file) {
            let viewer = self.file.upgrade().context("viewer carrier ended")?;
            ensure!(fd_mount_id(viewer.get_ref())? == fd_mount_id(response.get_ref())?,
                "desktop attachment mount replaced");
            exchange_id(viewer.get_ref(), tls::CARRIER, uuid::Uuid::nil())?;
        }
        Ok(())
    }
}

/// Single-use, already paired `browser_desktop.open` description.
pub struct DesktopCall {
    namespace: MountedNamespace,
    file: File,
    operation: uuid::Uuid,
    declaration: MethodDecl,
}

impl DesktopCall {
    pub fn operation_id(&self) -> uuid::Uuid {
        self.operation
    }

    /// Run on a blocking worker, independently of the guard event loop.
    pub fn submit(self) -> Result<DesktopReceipt> {
        self.namespace.verify()?;
        let response = execute_descriptor(
            &self.file, b"{}", dispatch::DESKTOP_PLUGIN, dispatch::DESKTOP_OPEN, &self.declaration,
        );
        self.accepted(response)
    }

    /// `submit`, and ask the mount to stop once `cancel` is set. The ask is
    /// not a result: the same terminal receipt, operation and method are required.
    pub fn submit_until(self, cancel: &std::sync::atomic::AtomicBool) -> Result<DesktopReceipt> {
        self.namespace.verify()?;
        let file = self.file.try_clone().context("duplicate desktop call")?;
        let response = execute_descriptor_streaming(
            file, b"{}", dispatch::DESKTOP_PLUGIN, dispatch::DESKTOP_OPEN, &self.declaration,
            |_| {}, cancel,
        );
        self.accepted(response)
    }

    fn accepted(self, response: Result<Value>) -> Result<DesktopReceipt> {
        self.namespace.verify().context("mount changed during desktop open")?;
        let mut envelope = response?;
        let receipt: op_state_store::method_receipt::MethodExecutionReceipt =
            serde_json::from_value(envelope["result"].take())?;
        ensure!(
            receipt.operation_id == self.operation.to_string(),
            "desktop terminal receipt is for another operation"
        );
        Ok(DesktopReceipt { call: self, receipt })
    }
}

/// Only the submitting door retains the call FD and its terminal proof.
pub struct DesktopReceipt {
    call: DesktopCall,
    receipt: op_state_store::method_receipt::MethodExecutionReceipt,
}

impl DesktopReceipt {
    pub fn operation_id(&self) -> uuid::Uuid {
        self.call.operation
    }

    pub fn result(&self) -> &Value {
        &self.receipt.result
    }
}

pub struct MountedNamespace {
    path: PathBuf,
    root: File,
    mount_id: String,
    metadata: Value,
    view: Value,
    probe: MountProbe,
}

impl MountedNamespace {
    pub fn open(path: &Path, expected_session: Option<&str>) -> Result<Self> {
        Self::open_with_probe(path, expected_session, Arc::new(probe_mount))
    }

    pub fn open_for_identity_mode(
        path: &Path,
        mode: IdentityMode,
        expected_session: Option<&str>,
    ) -> Result<Self> {
        let namespace = Self::open_with_mode_and_probe(
            path,
            expected_session,
            None,
            Arc::new(probe_mount),
            Some(mode),
        )?;
        Ok(namespace)
    }

    pub fn open_for_mode(path: &Path, expected: &MountIdentity) -> Result<Self> {
        ensure!(
            !matches!(expected, MountIdentity::Unbound),
            "unbound mount has no operation identity"
        );
        Self::open_with_mode_and_probe(path, None, Some(expected), Arc::new(probe_mount), None)
    }

    /// Open the guest UI's own OP-DBUS surface; the session comes from its sled.
    pub fn open_guest_ui(path: &Path, session: &str) -> Result<Self> {
        Self::open_pinned(path.to_owned(), Arc::new(probe_mount), |mode, metadata| {
            guest_surface(metadata)?;
            match mode {
                MountIdentity::HostSession { .. } => IdentityMode::HostSession.check(mode, Some(session), metadata),
                MountIdentity::GuestKernel => IdentityMode::GuestKernel.check(mode, None, metadata),
                MountIdentity::ContainerBound => IdentityMode::ContainerBound.check(mode, None, metadata),
                MountIdentity::Unbound => bail!("not the guest's own mount"),
            }
        })
    }

    fn open_with_probe(
        path: &Path,
        expected_session: Option<&str>,
        probe: MountProbe,
    ) -> Result<Self> {
        Self::open_with_mode_and_probe(path, expected_session, None, probe, None)
    }

    fn open_with_mode_and_probe(
        path: &Path,
        expected_session: Option<&str>,
        expected_mode: Option<&MountIdentity>,
        probe: MountProbe,
        identity_mode: Option<IdentityMode>,
    ) -> Result<Self> {
        let path = std::fs::canonicalize(path).context("resolve mounted namespace")?;
        Self::open_pinned(path, probe, |mode, metadata| {
            if let Some(expected) = expected_mode {
                ensure!(mode == expected, "mounted identity mode differs from expected mode");
            }
            let expectation = identity_mode.unwrap_or_else(|| match expected_mode {
                Some(MountIdentity::GuestKernel) => IdentityMode::GuestKernel,
                Some(MountIdentity::ContainerBound) => IdentityMode::ContainerBound,
                _ => IdentityMode::HostSession,
            });
            expectation.check(mode, expected_session, metadata)
        })
    }

    fn open_pinned(
        path: PathBuf,
        probe: MountProbe,
        admit: impl FnOnce(&MountIdentity, &Value) -> Result<()>,
    ) -> Result<Self> {
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .context("open mounted namespace")?;
        let mount_id = probe(&path, &root)?;
        let metadata = read_json(open_relative(&root, ".3tchedfs.json", false)?)?;
        ensure!(
            metadata["format"] == "3tchedfs/1",
            "unsupported mount declaration"
        );
        ensure!(
            metadata["workspace_id"].is_null(),
            "mount must be an identity view"
        );
        let instance = metadata["instance_uuid"]
            .as_str()
            .context("mount instance UUID absent")?;
        ensure!(
            uuid::Uuid::parse_str(instance)?.to_string() == instance,
            "mount instance UUID is noncanonical"
        );
        let mode: MountIdentity = serde_json::from_value(metadata["mount_identity"].clone())
            .context("mounted namespace has no typed identity mode")?;
        admit(&mode, &metadata)?;
        let view = read_json(open_relative(&root, "view.json", false)?)?;
        for key in [
            "format",
            "view_id",
            "source_catalog_hash",
            "source_catalog_generation",
        ] {
            ensure!(
                metadata.get(key).is_some() && metadata[key] == view[key],
                "mount/view {key} mismatch"
            );
        }
        ensure!(
            view["objects"].is_object(),
            "mounted view has no object catalog"
        );
        ensure!(
            metadata["object_count"].as_u64()
                == view["objects"]
                    .as_object()
                    .map(|objects| objects.len() as u64),
            "mounted catalog count mismatch"
        );
        let namespace = Self {
            path,
            root,
            mount_id,
            metadata,
            view,
            probe,
        };
        namespace.verify()?;
        Ok(namespace)
    }

    pub fn runtime_directory(&self) -> Result<Option<&str>> {
        self.metadata.get("runtime_directory")
            .map(|value| value.as_str().context("invalid bound runtime directory"))
            .transpose()
    }

    pub fn instance_uuid(&self) -> Result<uuid::Uuid> {
        let value = self.metadata["instance_uuid"]
            .as_str()
            .context("mount instance is absent")?;
        Ok(uuid::Uuid::parse_str(value)?)
    }

    /// Pin the mount instance as well as its declared identity/catalog. Replacing
    /// a mount with identical contents still invalidates this operation context.
    pub fn verify(&self) -> Result<()> {
        self.verify_binding()?;
        ensure!(
            read_json(open_relative(&self.root, "view.json", false)?)? == self.view,
            "3tchedFS view changed"
        );
        Ok(())
    }

    /// Revalidate the attached root and its declaration without reading the
    /// entire catalog for each stream delivery. State and operation reads
    /// still use `verify` on this descriptor.
    pub fn verify_binding(&self) -> Result<()> {
        ensure!(
            (self.probe)(&self.path, &self.root)? == self.mount_id,
            "3tchedFS mount instance changed"
        );
        self.verify_attachment()?;
        ensure!(
            read_json(open_relative(&self.root, ".3tchedfs.json", false)?)? == self.metadata,
            "3tchedFS identity or catalog declaration changed"
        );
        Ok(())
    }

    /// Compare the current path with the already verified kernel descriptor.
    /// This does not read a FUSE document or authenticate a new identity.
    pub fn verify_attachment(&self) -> Result<()> {
        let current = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.path)
            .context("reopen mount root")?;
        ensure!(fd_mount_id(&current)? == fd_mount_id(&self.root)?, "3tchedFS root mount replaced");
        let original = self.root.metadata()?;
        let present = current.metadata()?;
        ensure!(
            original.dev() == present.dev() && original.ino() == present.ino(),
            "3tchedFS root changed"
        );
        Ok(())
    }
    pub fn publications(&self) -> Result<crate::publication::Reader> {
        self.verify()?;
        let file = open_relative(&self.root, crate::publication::NODE, false)?;
        self.verify_binding()?;
        Ok(crate::publication::Reader(file))
    }


    /// Read only the sealed declaration nodes. The mount pins their object
    /// locator and catalog; no public state or object payload is required.
    pub fn schema(&self, plugin: &str) -> Result<PluginSchema> {
        self.verify()?;
        let hash = self.view["objects"]
            .get(plugin)
            .and_then(Value::as_str)
            .context("plugin hash absent from mounted catalog")?;
        let prefix = format!("plugins/{}", encode_component(plugin));
        let schema: PluginSchema = serde_json::from_value(read_json(open_relative(
            &self.root,
            &format!("{prefix}/schema.json"),
            false,
        )?)?)?;
        ensure!(schema.name == plugin, "mounted plugin identity mismatch");
        ensure!(
            hash == read_bounded(
                open_relative(&self.root, &format!("{prefix}/object.hash"), false)?,
                1024
            )?
            .trim(),
            "mounted object hash declaration mismatch"
        );
        self.verify()?;
        Ok(schema)
    }

    /// Read the caller's live projected state, not the sealed object's example.
    /// Schema/catalog and mount pins are checked on both sides of the read.
    pub fn state(&self, plugin: &str) -> Result<Value> {
        self.schema(plugin)?;
        let value = read_json(open_relative(
            &self.root,
            &format!("plugins/{}/value.json", encode_component(plugin)),
            false,
        )?)?;
        self.verify()?;
        Ok(value)
    }

    /// Catalog provenance only; no live state or credentials are returned.
    pub fn catalog_view(&self) -> Result<&Value> {
        self.verify()?;
        Ok(&self.view)
    }

    pub fn object(&self, plugin: &str) -> Result<TypedObjectBlob> {
        self.verify()?;
        let hash = self.view["objects"]
            .get(plugin)
            .context("plugin absent from mounted catalog")?;
        let prefix = format!("plugins/{}", encode_component(plugin));
        let object: TypedObjectBlob = serde_json::from_value(read_json(open_relative(
            &self.root,
            &format!("{prefix}/object.blob.json"),
            false,
        )?)?)?;
        ensure!(
            object.plugin_id == plugin && object.schema.name == plugin,
            "mounted plugin identity mismatch"
        );
        ensure!(
            hash.as_str()
                == Some(
                    read_bounded(
                        open_relative(&self.root, &format!("{prefix}/object.hash"), false)?,
                        1024
                    )?
                    .trim()
                ),
            "mounted object hash declaration mismatch"
        );
        ensure!(
            read_json(open_relative(
                &self.root,
                &format!("{prefix}/schema.json"),
                false
            )?)? == serde_json::to_value(&object.schema)?,
            "mounted schema differs from pinned object"
        );
        self.verify()?;
        Ok(object)
    }

    pub fn plugins(&self) -> Result<Vec<String>> {
        self.verify()?;
        let plugins = self.view["objects"]
            .as_object()
            .context("missing catalog")?
            .keys()
            .cloned()
            .collect();
        self.verify()?;
        Ok(plugins)
    }

    pub fn view_id(&self) -> Result<&str> {
        self.metadata["view_id"]
            .as_str()
            .context("mounted view id absent")
    }

    /// One method's declaration from the mount's per-operation index
    /// (`operations/<method>/metadata.json`, the same small declaration the
    /// call file itself is checked against). Resolving one method never
    /// loads or parses the plugin's whole sealed schema.
    pub fn method_decl(&self, plugin: &str, method: &str) -> Result<MethodDecl> {
        let decl = self.method_decl_indexed(plugin, &encode_component(method))?;
        ensure!(
            decl.name == method,
            "mounted operation declaration mismatch"
        );
        Ok(decl)
    }

    fn method_decl_indexed(&self, plugin: &str, encoded_method: &str) -> Result<MethodDecl> {
        self.verify()?;
        ensure!(
            self.view["objects"].get(plugin).is_some(),
            "plugin absent from mounted catalog"
        );
        let decl: MethodDecl = serde_json::from_value(
            read_json(open_relative(
                &self.root,
                &format!(
                    "plugins/{}/operations/{}/metadata.json",
                    encode_component(plugin),
                    encoded_method
                ),
                false,
            )?)
            .context("operation is not declared in the mounted catalog")?,
        )
        .context("operation is not declared in the mounted catalog")?;
        ensure!(
            encode_component(&decl.name) == encoded_method,
            "mounted operation declaration mismatch"
        );
        self.verify()?;
        Ok(decl)
    }

    /// Claim one already-pushed connection on a sealed duplex stream.
    ///
    /// `open(2)` returns immediately. The host pushes a notice on the carrier
    /// opened by [`Self::open_browser_carrier`]; this claim then takes that
    /// connection. No identity, route, or conversation selector is supplied
    /// through this API.
    pub fn accept_duplex(&self, plugin: &str, stream: &str) -> Result<crate::duplex::Duplex> {
        self.accept_stream(plugin, stream, libc::O_RDWR).map(|(stream, _)| stream)
    }

    /// Open this container's browser carrier once. The host completes the
    /// open immediately and later pushes admitted connections onto it.
    pub fn open_browser_carrier(&self) -> Result<crate::duplex::Duplex> {
        self.accept_stream("browser_carrier", "browser_tls", libc::O_RDONLY)
            .map(|(stream, _)| stream)
    }

    pub fn accept_browser_tls(&self) -> Result<BrowserTls> {
        let (stream, declaration) = self.accept_stream("browser_carrier", "browser_tls", libc::O_RDWR)?;
        let carrier = BrowserCarrier {
            file: stream.description(),
            instance: self.instance_uuid()?,
            max_chunk_bytes: declaration.max_chunk_bytes,
            buffer_bytes: declaration.buffer_bytes,
        };
        Ok(BrowserTls { stream, carrier })
    }

    fn accept_stream(
        &self,
        plugin: &str,
        stream: &str,
        access: i32,
    ) -> Result<(crate::duplex::Duplex, crate::model::DuplexStreamDecl)> {
        self.verify()?;
        let declaration = self
            .schema(plugin)?
            .duplex_streams
            .get(stream)
            .cloned()
            .ok_or_else(|| crate::duplex::Unsupported {
                plugin: plugin.to_owned(),
                stream: stream.to_owned(),
            })?;
        ensure!(
            declaration.name == stream,
            "mounted duplex stream key differs from its sealed declaration"
        );
        let prefix = format!(
            "plugins/{}/streams/{}",
            encode_component(plugin),
            encode_component(stream)
        );
        let metadata = read_json(open_relative(
            &self.root,
            &format!("{prefix}/metadata.json"),
            false,
        )?)?;
        ensure!(
            metadata == serde_json::to_value(&declaration)?,
            "mounted duplex metadata differs from the sealed declaration"
        );
        self.verify_binding()?;
        let file = open_relative_flags(
            &self.root,
            &format!("{prefix}/stream"),
            access | libc::O_NONBLOCK,
        )?;
        self.verify_binding()?;
        ensure!(
            read_json(open_relative(
                &self.root,
                &format!("{prefix}/metadata.json"),
                false,
            )?)? == metadata,
            "mounted duplex declaration changed while accepting"
        );
        let stream = crate::duplex::Duplex::new(file, declaration.max_chunk_bytes)
            .context("initialize mounted duplex descriptor")?;
        Ok((stream, declaration))
    }

    /// Fresh discovery for native clients. These are the mounted declarations,
    /// not a parallel tool schema or an authority to execute the operations.
    pub fn describe(&self, selected_plugin: Option<&str>) -> Result<Value> {
        self.verify()?;
        let objects = self.view["objects"]
            .as_object()
            .context("missing catalog")?;
        if let Some(plugin) = selected_plugin {
            ensure!(
                objects.contains_key(plugin),
                "plugin absent from mounted catalog"
            );
        }
        let mut methods = Vec::new();
        // Account for the envelope and separators as well as declarations.
        let mut remaining = MAX_DOCUMENT as usize - 32;
        for plugin in objects
            .keys()
            .filter(|plugin| selected_plugin.is_none_or(|selected| selected == plugin.as_str()))
        {
            let schema = self.schema(plugin)?;
            let mut declarations: Vec<_> = schema.methods.into_iter().collect();
            declarations.sort_by(|left, right| left.0.cmp(&right.0));
            for (method, declaration) in declarations {
                let descriptor = serde_json::json!({
                    "plugin_id": plugin,
                    "method": method,
                    "path": format!("plugins/{}/operations/{}/call",
                        encode_component(plugin), encode_component(&method)),
                    "declaration": declaration,
                });
                let size = serde_json::to_vec(&descriptor)?.len();
                remaining = remaining
                    .checked_sub(size + 1)
                    .context("mounted operation discovery exceeds 16 MiB")?;
                methods
                    .try_reserve(1)
                    .context("allocate operation discovery")?;
                methods.push(descriptor);
            }
        }
        self.verify()?;
        Ok(serde_json::json!({"methods": methods}))
    }

    pub fn invoke(
        &self,
        path: &str,
        arguments: Value,
        confirm_side_effects: bool,
    ) -> Result<Value> {
        self.invoke_with(
            path,
            arguments,
            confirm_side_effects,
            |plugin, method, decl, args| self.call(plugin, method, decl, args),
        )
    }

    /// `invoke`, and while the call runs, read the same descriptor for what
    /// the operation has published so far and hand each new document to
    /// `progress` (a bridge-hosted mount serves the operation's live buffer
    /// there; any other mount answers `EAGAIN` and `progress` is never
    /// called). Once `cancel` is set the running operation is asked to stop,
    /// once; a mount that cannot cancel it refuses and the call runs on. The
    /// receipt is read after fsync exactly as `invoke` reads it.
    pub fn invoke_streaming(
        &self,
        path: &str,
        arguments: Value,
        confirm_side_effects: bool,
        progress: impl FnMut(&[u8]) + Send,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Value> {
        self.invoke_with(
            path,
            arguments,
            confirm_side_effects,
            |plugin, method, decl, args| {
                self.call_with(plugin, method, decl, args, |file, bytes| {
                    execute_descriptor_streaming(
                        file, bytes, plugin, method, decl, progress, cancel,
                    )
                })
            },
        )
    }

    /// Bind before ANY write, then execute/read only this actual mounted FD.
    /// An ioctl/write/fsync/receipt failure is never replaced by private success.
    pub fn invoke_bound(
        &self,
        path: &str,
        arguments: Value,
        token: uuid::Uuid,
        operation_id: uuid::Uuid,
        expected_instance: uuid::Uuid,
    ) -> Result<Value> {
        ensure!(
            self.instance_uuid()? == expected_instance,
            "mounted instance differs from native registration"
        );
        self.invoke_with(
            path,
            arguments,
            true,
            |plugin, method, declaration, args| {
                self.call_with(plugin, method, declaration, args, |file, bytes| {
                    let rc = unsafe {
                        libc::ioctl(
                            file.as_raw_fd(),
                            BIND_CALL_IOCTL as libc::c_ulong,
                            token.as_bytes().as_ptr(),
                        )
                    };
                    if rc != 0 {
                        return Err(std::io::Error::last_os_error())
                            .context("bind mounted call descriptor before write");
                    }
                    let receipt = execute_descriptor(&file, bytes, plugin, method, declaration)?;
                    ensure!(
                        receipt["result"]["operation_id"].as_str()
                            == Some(operation_id.to_string().as_str()),
                        "prepared mounted receipt operation mismatch; preserve original operation"
                    );
                    Ok(receipt)
                })
            },
        )
    }

    fn invoke_with(
        &self,
        path: &str,
        arguments: Value,
        confirm_side_effects: bool,
        operation: impl FnOnce(&str, &str, &MethodDecl, Value) -> Result<Value>,
    ) -> Result<Value> {
        // Literal syntax preserves the canonical projected path: Path::components
        // would silently discard repeated separators and `.` components.
        let parts: Vec<_> = path.split('/').collect();
        ensure!(
            parts.len() == 5
                && parts[0] == "plugins"
                && parts[2] == "operations"
                && parts[4] == "call"
                && !parts[1].is_empty()
                && !parts[3].is_empty(),
            "expected mount-relative plugins/<encoded-plugin>/operations/<encoded-method>/call"
        );
        self.verify()?;
        let plugin = self.view["objects"]
            .as_object()
            .context("missing catalog")?
            .keys()
            .find(|name| encode_component(name) == parts[1])
            .context("path plugin is absent from pinned catalog")?;
        let decl = self
            .method_decl_indexed(plugin, parts[3])
            .context("path operation is absent from pinned schema")?;
        let method = decl.name.as_str();
        dispatch::validate_arguments(&decl, &arguments)?;
        crate::store::render_arguments(&arguments)
            .context("mounted operation arguments exceed 1 MiB")?;
        ensure!(
            decl.side_effect == crate::model::SideEffect::Read || confirm_side_effects,
            "operation requires --confirm-side-effects"
        );
        let result = operation(plugin, method, &decl, arguments);
        self.verify()
            .context("mount changed during invocation; do not retry automatically")?;
        result
    }

    pub fn call(
        &self,
        plugin: &str,
        method: &str,
        decl: &MethodDecl,
        arguments: Value,
    ) -> Result<Value> {
        self.call_with(plugin, method, decl, arguments, |file, bytes| {
            execute_descriptor(&file, bytes, plugin, method, decl)
        })
    }

    fn call_with(
        &self,
        plugin: &str,
        method: &str,
        decl: &MethodDecl,
        arguments: Value,
        operation: impl FnOnce(File, &[u8]) -> Result<Value>,
    ) -> Result<Value> {
        dispatch::validate_arguments(decl, &arguments)?;
        let bytes = crate::store::render_arguments(&arguments)
            .context("mounted operation arguments exceed 1 MiB")?;
        let file = self.open_call(plugin, method, decl)?;
        let result = operation(file, &bytes);
        // An effect may already have occurred: mismatch is an explicit failure,
        // never justification for automatically submitting the call again.
        self.verify()
            .context("mount changed during operation; do not retry automatically")?;
        result
    }

    fn open_call(&self, plugin: &str, method: &str, decl: &MethodDecl) -> Result<File> {
        self.verify()?;
        ensure!(
            self.view["objects"].get(plugin).is_some(),
            "plugin absent from mount"
        );
        let prefix = format!(
            "plugins/{}/operations/{}",
            encode_component(plugin),
            encode_component(method)
        );
        let mounted_decl: MethodDecl = serde_json::from_value(read_json(open_relative(
            &self.root,
            &format!("{prefix}/metadata.json"),
            false,
        )?)?)?;
        ensure!(
            mounted_decl == *decl,
            "mounted operation declaration changed"
        );
        ensure!(
            read_json(open_relative(
                &self.root,
                &format!("{prefix}/input.schema.json"),
                false
            )?)? == decl.args,
            "mounted operation argument schema changed"
        );
        let file = open_relative(&self.root, &format!("{prefix}/call"), true)?;
        self.verify()?;
        Ok(file)
    }

    fn pair_desktop(self, carrier: &BrowserCarrier) -> Result<DesktopCall> {
        ensure!(
            self.instance_uuid()? == carrier.instance
                && self.metadata["mount_identity"] == serde_json::to_value(MountIdentity::ContainerBound)?,
            "desktop requires its own prepared-call mount"
        );
        let declaration = self.method_decl(dispatch::DESKTOP_PLUGIN, dispatch::DESKTOP_OPEN)?;
        dispatch::validate_arguments(&declaration, &serde_json::json!({}))?;
        let file = self.open_call(dispatch::DESKTOP_PLUGIN, dispatch::DESKTOP_OPEN, &declaration)?;
        let stream = carrier.file.upgrade().context("browser carrier already closed")?;
        let stream = stream.get_ref();
        ensure!(fd_mount_id(stream)? == self.mount_id, "desktop carrier mount changed");
        let inode = file.metadata()?.ino();
        // SAFETY: the command reads the call inode from the first eight
        // bytes of the mutable 16-byte buffer and writes the operation ID
        // back into it.
        let mut buffer = inode.to_le_bytes().to_vec();
        buffer.resize(16, 0);
        if unsafe { libc::ioctl(stream.as_raw_fd(), BIND_DESKTOP as libc::c_ulong, buffer.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let operation = uuid::Uuid::from_bytes(buffer.try_into().map_err(|_| anyhow::anyhow!("desktop bind ioctl returned short operation id"))?);
        self.verify_binding()?;
        Ok(DesktopCall { namespace: self, file, operation, declaration })
    }
}

fn execute_descriptor(
    mut file: &File,
    bytes: &[u8],
    plugin: &str,
    method: &str,
    decl: &MethodDecl,
) -> Result<Value> {
    file.write_all(bytes)
        .context("write mounted operation arguments")?;
    read_descriptor(file, plugin, method, decl)
}

fn read_descriptor(mut file: &File, plugin: &str, method: &str, decl: &MethodDecl) -> Result<Value> {
    let synced = file.sync_all();
    file.seek(SeekFrom::Start(0))
        .context("seek operation receipt")?;
    let body = read_bounded(file, MAX_RECEIPT).context("read operation receipt")?;
    terminal_receipt(&body, synced, plugin, method, decl)
}

/// Interval between reads of a running call's published progress.
const PROGRESS_POLL: std::time::Duration = std::time::Duration::from_millis(60);
/// Bound on one progress document, matching the receipt bound.
const MAX_PROGRESS: usize = 1024 * 1024;

fn execute_descriptor_streaming(
    mut file: File,
    bytes: &[u8],
    plugin: &str,
    method: &str,
    decl: &MethodDecl,
    mut progress: impl FnMut(&[u8]) + Send,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<Value> {
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    file.write_all(bytes)
        .context("write mounted operation arguments")?;
    // Same open file description, so the same FUSE handle: reads made while
    // fsync is outstanding see the running operation, not a new call.
    let reader = file
        .try_clone()
        .context("duplicate mounted call descriptor")?;
    let done = AtomicBool::new(false);
    let synced = std::thread::scope(|scope| {
        let poller = scope.spawn(|| {
            let mut last: Vec<u8> = Vec::new();
            let mut buffer = vec![0u8; 64 * 1024];
            let mut cancel_sent = false;
            while !done.load(Ordering::Acquire) {
                std::thread::sleep(PROGRESS_POLL);
                if done.load(Ordering::Acquire) {
                    break;
                }
                if !cancel_sent && cancel.load(Ordering::Acquire) {
                    // Asked once. A mount that cannot cancel this operation
                    // refuses (ENOTTY, EINVAL, EOPNOTSUPP) and the call runs on.
                    cancel_sent = true;
                    let _ = unsafe {
                        libc::ioctl(reader.as_raw_fd(), CANCEL_CALL_IOCTL as libc::c_ulong)
                    };
                }
                let mut document = Vec::new();
                let mut offset = 0u64;
                let complete = loop {
                    match reader.read_at(&mut buffer, offset) {
                        Ok(0) => break true,
                        Ok(read) => {
                            if document.len() + read > MAX_PROGRESS {
                                break false;
                            }
                            document.extend_from_slice(&buffer[..read]);
                            offset += read as u64;
                        }
                        // EAGAIN: this mount publishes nothing while running.
                        Err(_) => break false,
                    }
                };
                // A read racing completion returns the receipt; only report
                // while fsync is still outstanding.
                if complete
                    && !document.is_empty()
                    && document != last
                    && !done.load(Ordering::Acquire)
                {
                    progress(&document);
                    last = document;
                }
            }
        });
        let synced = file.sync_all();
        done.store(true, Ordering::Release);
        let _ = poller.join();
        synced
    });
    file.seek(SeekFrom::Start(0))
        .context("seek operation receipt")?;
    let body = read_bounded(file, MAX_RECEIPT).context("read operation receipt")?;
    terminal_receipt(&body, synced, plugin, method, decl)
}

fn terminal_receipt(
    body: &str,
    synced: std::io::Result<()>,
    plugin: &str,
    method: &str,
    decl: &MethodDecl,
) -> Result<Value> {
    let value: Value =
        serde_json::from_str(body).context("missing or malformed terminal operation receipt")?;
    if value.get("error").is_some() {
        ensure!(
            value["plugin"] == plugin && value["method"] == method,
            "operation diagnostic attribution mismatch"
        );
        return Err(MountedDiagnostic(value).into());
    }
    ensure!(
        value["plugin_id"] == plugin && value["method"] == method,
        "operation receipt attribution mismatch"
    );
    synced.context("operation fsync failed without a terminal diagnostic")?;
    ensure!(
        value["subid"] == decl.subid
            && value["required_capability"] == serde_json::to_value(&decl.required_capability)?
            && value["side_effect"] == serde_json::to_value(decl.side_effect)?
            && value["idempotent"] == decl.idempotent,
        "operation receipt contract mismatch"
    );
    ensure!(
        value.get("result").is_some(),
        "terminal operation receipt has no result"
    );
    dispatch::validate_engine_receipt(plugin, method, decl, &value["result"])?;
    Ok(value)
}

fn read_json(file: File) -> Result<Value> {
    serde_json::from_str(&read_bounded(file, MAX_DOCUMENT)?).context("decode mounted JSON")
}

fn read_bounded(reader: impl Read, limit: u64) -> Result<String> {
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "mounted document exceeds {limit} byte limit"
    );
    String::from_utf8(bytes).context("mounted document is not UTF-8")
}

/// Walk only existing projected nodes relative to the pinned root descriptor.
/// Do not follow symlinks or create files on a missing/unmounted namespace.
fn open_relative(root: &File, relative: &str, write: bool) -> Result<File> {
    open_relative_flags(
        root,
        relative,
        if write { libc::O_RDWR } else { libc::O_RDONLY },
    )
}

fn open_relative_flags(root: &File, relative: &str, final_flags: i32) -> Result<File> {
    let components: Vec<_> = Path::new(relative).components().collect();
    ensure!(!components.is_empty(), "empty projected path");
    let mut parent = root.try_clone()?;
    let mount_id = fd_mount_id(root)?;
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            bail!("unsafe projected path");
        };
        use std::os::unix::ffi::OsStrExt;
        let name = CString::new(name.as_bytes())?;
        let last = index + 1 == components.len();
        let flags = libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | if last {
                final_flags
            } else {
                libc::O_RDONLY | libc::O_DIRECTORY
            };
        // SAFETY: parent is a live directory descriptor; name is NUL terminated.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("open mounted {relative}"));
        }
        // SAFETY: openat returned a newly owned descriptor.
        parent = unsafe { File::from_raw_fd(fd) };
        ensure!(
            fd_mount_id(&parent)? == mount_id,
            "projected path crosses the pinned mount boundary"
        );
    }
    Ok(parent)
}

fn fd_mount_id(file: &File) -> Result<String> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:").map(str::trim))
        .map(str::to_owned)
        .context("kernel file mount identity unavailable")
}

fn probe_mount(path: &Path, root: &File) -> Result<String> {
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", root.as_raw_fd()))?;
    let id = fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:").map(str::trim))
        .context("kernel mount identity unavailable")?;
    let info = std::fs::read_to_string("/proc/self/mountinfo")?;
    let line = info
        .lines()
        .find(|line| line.split_whitespace().next() == Some(id))
        .context("pinned mount no longer attached")?;
    let (before, after) = line
        .split_once(" - ")
        .context("invalid kernel mount record")?;
    let fields: Vec<_> = before.split_whitespace().collect();
    let mountpoint = fields.get(4).context("missing kernel mountpoint")?;
    let decoded = mountpoint
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\");
    ensure!(
        Path::new(&decoded) == path && after.split_whitespace().next() == Some("fuse.3tchedFS"),
        "--mount must name an actual fuse.3tchedFS mount root"
    );
    Ok(id.to_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::{PluginSchema, SideEffect};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) fn fixture() -> (tempfile::TempDir, MountedNamespace, MethodDecl) {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let operation = root.join("plugins/demo/operations/get_status");
        std::fs::create_dir_all(&operation).unwrap();
        let decl = MethodDecl {
            name: "get_status".into(),
            args: json!({"type":"object","properties":{"event":{"type":"string"}},"required":["event"],"additionalProperties":false}),
            returns: Some(
                json!({"type":"object","required":["answer"],"properties":{"answer":{"type":"integer"}},"additionalProperties":false}),
            ),
            side_effect: SideEffect::Read,
            idempotent: true,
            required_capability: Some("cap.demo@v1".into()),
            subid: "demo.get_status@v1".into(),
        };
        let object = TypedObjectBlob::new(
            "demo".into(),
            "a".repeat(64),
            PluginSchema {
                name: "demo".into(),
                version: "1".into(),
                methods: BTreeMap::from([("get_status".into(), decl.clone())]),
                ..Default::default()
            },
            json!({"mode":"sealed"}),
        )
        .unwrap();
        for (path, value) in [
            (
                ".3tchedfs.json",
                json!({"format":"3tchedfs/1","view_id":"view","workspace_id":null,"session_id":"human","mount_identity":{"kind":"host_session","session":"human"},"instance_uuid":"00000000-0000-4000-8000-000000000001","source_catalog_hash":"catalog","source_catalog_generation":1,"object_count":1}),
            ),
            (
                "view.json",
                json!({"format":"3tchedfs/1","view_id":"view","source_catalog_hash":"catalog","source_catalog_generation":1,"objects":{"demo":"object-hash"}}),
            ),
            (
                "plugins/demo/object.blob.json",
                serde_json::to_value(&object).unwrap(),
            ),
            (
                "plugins/demo/schema.json",
                serde_json::to_value(&object.schema).unwrap(),
            ),
            (
                "plugins/demo/value.json",
                json!({"mode":"mounted","nested":{"n":7}}),
            ),
            (
                "plugins/demo/operations/get_status/metadata.json",
                serde_json::to_value(&decl).unwrap(),
            ),
            (
                "plugins/demo/operations/get_status/input.schema.json",
                decl.args.clone(),
            ),
        ] {
            std::fs::write(root.join(path), serde_json::to_vec(&value).unwrap()).unwrap();
        }
        std::fs::write(root.join("plugins/demo/object.hash"), "object-hash\n").unwrap();
        std::fs::write(operation.join("call"), "").unwrap();
        let mount = MountedNamespace::open_with_probe(
            root,
            Some("human"),
            Arc::new(|_, _| Ok("mount-1".into())),
        )
        .unwrap();
        (directory, mount, decl)
    }

    fn receipt(decl: &MethodDecl) -> Value {
        json!({"plugin_id":"demo","method":"get_status","subid":decl.subid,"required_capability":decl.required_capability,
            "side_effect":decl.side_effect,"idempotent":decl.idempotent,"result":{
                "success":true,"operation_id":"00000000-0000-4000-8000-000000000001","outcome":"completed",
                "event_id":1,"event_hash":"a".repeat(64),"terminal_event_id":2,"terminal_event_hash":"b".repeat(64),
                "plugin_id":"demo","method":"get_status","result":{"answer":42}}})
    }

    #[test]
    fn mounted_catalog_and_state_never_use_captured_values() {
        let (_directory, mount, _) = fixture();
        assert_eq!(mount.object("demo").unwrap().value["mode"], "sealed");
        assert_eq!(mount.state("demo").unwrap()["mode"], "mounted");
    }

    #[test]
    fn declarations_do_not_require_object_or_state_payloads() {
        let (directory, mount, decl) = fixture();
        let plugin = directory.path().join("plugins/demo");
        std::fs::remove_file(plugin.join("object.blob.json")).unwrap();
        std::fs::remove_file(plugin.join("value.json")).unwrap();
        assert_eq!(mount.schema("demo").unwrap().name, "demo");
        assert_eq!(mount.method_decl("demo", "get_status").unwrap(), decl);
        assert_eq!(
            mount.describe(None).unwrap()["methods"][0]["method"],
            "get_status"
        );
        assert_eq!(
            mount
                .invoke_with(
                    "plugins/demo/operations/get_status/call",
                    json!({"event":"read"}),
                    false,
                    |_, _, declaration, _| {
                        assert_eq!(declaration, &decl);
                        Ok(json!("declared"))
                    },
                )
                .unwrap(),
            json!("declared")
        );
        assert!(mount.object("demo").is_err());
        assert!(mount.state("demo").is_err());
    }

    #[test]
    fn declarations_reject_plugin_hash_and_catalog_drift() {
        let (directory, mount, _) = fixture();
        assert!(mount.schema("missing").is_err());
        let plugin = directory.path().join("plugins/demo");
        std::fs::write(plugin.join("object.hash"), "wrong-hash\n").unwrap();
        assert!(mount.schema("demo").is_err());
        std::fs::write(plugin.join("object.hash"), "object-hash\n").unwrap();
        let schema = mount.schema("demo").unwrap();
        let mut wrong = schema.clone();
        wrong.name = "other".into();
        std::fs::write(
            plugin.join("schema.json"),
            serde_json::to_vec(&wrong).unwrap(),
        )
        .unwrap();
        assert!(mount.schema("demo").is_err());
        std::fs::write(
            plugin.join("schema.json"),
            serde_json::to_vec(&schema).unwrap(),
        )
        .unwrap();
        let mut metadata = mount.metadata.clone();
        metadata["session_id"] = json!("other");
        std::fs::write(
            directory.path().join(".3tchedfs.json"),
            metadata.to_string(),
        )
        .unwrap();
        assert!(mount.schema("demo").is_err());
    }

    #[test]
    fn invocation_rejects_noncanonical_paths_before_submission() {
        let (_directory, mount, _) = fixture();
        let calls = AtomicUsize::new(0);
        for path in [
            "/plugins/demo/operations/get_status/call",
            "operations/demo/get_status/call",
            "plugins/demo/operations/get_status/result",
            "plugins/demo/operations/get_status/call/",
            "plugins/demo/../get_status/call",
            "plugins/./demo/operations/get_status/call",
            "plugins/demo//operations/get_status/call",
            "plugins/%64emo/operations/get_status/call",
            "plugins/demo/operations/missing/call",
        ] {
            assert!(
                mount
                    .invoke_with(path, json!({"event":"read"}), true, |_, _, _, _| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(Value::Null)
                    })
                    .is_err(),
                "accepted {path}"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn one_target_lookup_does_not_open_unrelated_catalog_members() {
        let (directory, mut mount, decl) = fixture();
        mount.view["objects"]["unrelated_missing"] = json!("other-hash");
        mount.metadata["object_count"] = json!(2);
        std::fs::write(directory.path().join("view.json"), mount.view.to_string()).unwrap();
        std::fs::write(
            directory.path().join(".3tchedfs.json"),
            mount.metadata.to_string(),
        )
        .unwrap();
        assert_eq!(mount.method_decl("demo", "get_status").unwrap(), decl);
        assert!(mount.object("unrelated_missing").is_err());
        let calls = AtomicUsize::new(0);
        let expected = receipt(&decl);
        let actual = mount
            .invoke_with(
                "plugins/demo/operations/get_status/call",
                json!({"event":"read"}),
                false,
                |plugin, method, selected, args| {
                    mount.call_with(plugin, method, selected, args, |_, _| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        terminal_receipt(&expected.to_string(), Ok(()), plugin, method, selected)
                    })
                },
            )
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(actual, expected);
    }

    #[test]
    fn invocation_preserves_denial_and_rejects_malformed_arguments_without_retry() {
        let (_directory, mount, _) = fixture();
        let calls = AtomicUsize::new(0);
        let diagnostic = json!({"plugin":"demo","method":"get_status","stage":"call","error":"missing cap.demo@v1 for human"});
        let error = mount
            .invoke_with(
                "plugins/demo/operations/get_status/call",
                json!({"event":"read"}),
                false,
                |plugin, method, decl, args| {
                    mount.call_with(plugin, method, decl, args, |_, _| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        terminal_receipt(
                            &diagnostic.to_string(),
                            Err(std::io::Error::from_raw_os_error(libc::EACCES)),
                            plugin,
                            method,
                            decl,
                        )
                    })
                },
            )
            .unwrap_err();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            error.downcast_ref::<MountedDiagnostic>().unwrap().0,
            diagnostic
        );
        assert!(
            mount
                .invoke_with(
                    "plugins/demo/operations/get_status/call",
                    json!({"event":7}),
                    false,
                    |_, _, _, _| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(Value::Null)
                    }
                )
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn invocation_keeps_mutation_confirmation() {
        let (directory, mount, _) = fixture();
        let mut object = mount.object("demo").unwrap();
        object
            .schema
            .methods
            .get_mut("get_status")
            .unwrap()
            .side_effect = SideEffect::Mutation;
        std::fs::write(
            directory.path().join("plugins/demo/object.blob.json"),
            serde_json::to_vec(&object).unwrap(),
        )
        .unwrap();
        std::fs::write(
            directory.path().join("plugins/demo/schema.json"),
            serde_json::to_vec(&object.schema).unwrap(),
        )
        .unwrap();
        let calls = AtomicUsize::new(0);
        let operation = |_: &str, _: &str, _: &MethodDecl, _: Value| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(json!("confirmed"))
        };
        assert!(
            mount
                .invoke_with(
                    "plugins/demo/operations/get_status/call",
                    json!({"event":"write"}),
                    false,
                    operation
                )
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            mount
                .invoke_with(
                    "plugins/demo/operations/get_status/call",
                    json!({"event":"write"}),
                    true,
                    operation
                )
                .unwrap(),
            json!("confirmed")
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn mounted_identity_modes_require_exact_explicit_expectation() {
        let (directory, mount, _) = fixture();
        for mode in [
            MountIdentity::GuestKernel,
            MountIdentity::ContainerBound,
        ] {
            let mut metadata = mount.metadata.clone();
            metadata["mount_identity"] = serde_json::to_value(&mode).unwrap();
            metadata.as_object_mut().unwrap().remove("session_id");
            std::fs::write(
                directory.path().join(".3tchedfs.json"),
                metadata.to_string(),
            )
            .unwrap();
            assert!(
                MountedNamespace::open_with_mode_and_probe(
                    directory.path(),
                    None,
                    Some(&mode),
                    mount.probe.clone(),
                    None,
                )
                .is_ok()
            );
            assert!(
                MountedNamespace::open_with_probe(directory.path(), None, mount.probe.clone())
                    .is_err()
            );
            let other = match mode {
                MountIdentity::GuestKernel => MountIdentity::ContainerBound,
                MountIdentity::ContainerBound => MountIdentity::GuestKernel,
                MountIdentity::HostSession { .. } | MountIdentity::Unbound => unreachable!(),
            };
            assert!(
                MountedNamespace::open_with_mode_and_probe(
                    directory.path(),
                    None,
                    Some(&other),
                    mount.probe.clone(),
                    None,
                )
                .is_err()
            );
            metadata["session_id"] = json!("human");
            std::fs::write(
                directory.path().join(".3tchedfs.json"),
                metadata.to_string(),
            )
            .unwrap();
            assert!(
                MountedNamespace::open_with_mode_and_probe(
                    directory.path(),
                    None,
                    Some(&mode),
                    mount.probe.clone(),
                    None,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn identity_catalog_and_mount_replacement_fail_closed() {
        let (directory, mut mount, _) = fixture();
        assert!(
            MountedNamespace::open_with_probe(directory.path(), Some("other"), mount.probe.clone())
                .is_err()
        );
        mount.probe = Arc::new(|_, _| Ok("mount-2".into()));
        assert!(
            mount
                .verify()
                .unwrap_err()
                .to_string()
                .contains("instance changed")
        );
        mount.probe = Arc::new(|_, _| Ok("mount-1".into()));
        let mut metadata = mount.metadata.clone();
        metadata["session_id"] = json!("other");
        std::fs::write(
            directory.path().join(".3tchedfs.json"),
            metadata.to_string(),
        )
        .unwrap();
        assert!(
            mount
                .verify()
                .unwrap_err()
                .to_string()
                .contains("declaration changed")
        );
        std::fs::write(
            directory.path().join(".3tchedfs.json"),
            mount.metadata.to_string(),
        )
        .unwrap();
        let mut view = mount.view.clone();
        view["source_catalog_generation"] = json!(2);
        std::fs::write(directory.path().join("view.json"), view.to_string()).unwrap();
        assert!(mount.verify().is_err());
    }

    #[test]
    fn malformed_arguments_do_not_open_or_execute_call() {
        let (directory, mount, decl) = fixture();
        std::fs::write(
            directory
                .path()
                .join("plugins/demo/operations/get_status/call"),
            "untouched",
        )
        .unwrap();
        let calls = AtomicUsize::new(0);
        assert!(
            mount
                .call_with("demo", "get_status", &decl, json!({"event":5}), |_, _| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(Value::Null)
                })
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            std::fs::read_to_string(
                directory
                    .path()
                    .join("plugins/demo/operations/get_status/call")
            )
            .unwrap(),
            "untouched"
        );
    }

    #[test]
    fn receipts_require_exact_contract_and_preserve_denials_without_retry() {
        let (_directory, mount, decl) = fixture();
        let valid = receipt(&decl);
        assert_eq!(
            terminal_receipt(&valid.to_string(), Ok(()), "demo", "get_status", &decl).unwrap(),
            valid
        );
        for body in ["", "{}", "{bad"] {
            assert!(terminal_receipt(body, Ok(()), "demo", "get_status", &decl).is_err());
        }
        let mut wrong = valid.clone();
        wrong["method"] = json!("other");
        assert!(terminal_receipt(&wrong.to_string(), Ok(()), "demo", "get_status", &decl).is_err());
        assert!(
            terminal_receipt(
                &valid.to_string(),
                Err(std::io::Error::from_raw_os_error(libc::EIO)),
                "demo",
                "get_status",
                &decl
            )
            .is_err()
        );
        let diagnostic = json!({"plugin":"demo","method":"get_status","stage":"call","error":"missing cap.demo@v1 for human"});
        let calls = AtomicUsize::new(0);
        let error = mount
            .call_with(
                "demo",
                "get_status",
                &decl,
                json!({"event":"read"}),
                |_, _| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    terminal_receipt(
                        &diagnostic.to_string(),
                        Err(std::io::Error::from_raw_os_error(libc::EACCES)),
                        "demo",
                        "get_status",
                        &decl,
                    )
                },
            )
            .unwrap_err();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(error.to_string().contains("missing cap.demo@v1 for human"));
        assert!(error.to_string().contains("\"stage\":\"call\""));
    }

    #[test]
    fn plain_directory_cannot_masquerade_as_fuse_and_symlinks_fail() {
        let (directory, _mount, _) = fixture();
        assert!(MountedNamespace::open(directory.path(), None).is_err());
        std::os::unix::fs::symlink("value.json", directory.path().join("plugins/demo/alias"))
            .unwrap();
        let root = File::open(directory.path()).unwrap();
        assert!(open_relative(&root, "plugins/demo/alias", false).is_err());
        // /proc is a different kernel mount and cannot stand in for a
        // projected node, even when a descriptor walk remains beneath /.
        let host_root = File::open("/").unwrap();
        assert!(open_relative(&host_root, "proc/self/status", false).is_err());
    }

    #[test]
    fn post_effect_mount_change_is_unknown_outcome_and_never_retried() {
        let (directory, mount, decl) = fixture();
        let calls = AtomicUsize::new(0);
        let error = mount
            .call_with(
                "demo",
                "get_status",
                &decl,
                json!({"event":"read"}),
                |_, _| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::fs::write(directory.path().join("view.json"), "{}").unwrap();
                    Ok(receipt(&decl))
                },
            )
            .unwrap_err();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(error.to_string().contains("do not retry automatically"));
    }
}
