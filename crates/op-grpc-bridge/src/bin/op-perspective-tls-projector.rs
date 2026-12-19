//! Publish the host's Perspective wildcard identity into each identity's
//! already-declared, idmapped runtime directory.
//!
//! The bridge-attested `/run/mounts/by-container/<name>/3tchedFS` mount is the
//! selection authority. Destination components are opened relative to held
//! directory descriptors and the pair is replaced atomically, so a guest
//! cannot redirect a root write with a symlink. This process never enters a
//! container, edits an identity root, or changes an Incus device.

use std::ffi::{CStr, CString, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use _3tched_fs::mounted::{IdentityMode, MountedNamespace};
use anyhow::{Context, Result, ensure};
use rustls::client::danger::ServerCertVerifier as _;
use serde::Serialize;
use sha2::{Digest, Sha256};

const CERTIFICATE: &str =
    "/etc/op-dbus/secrets/perspective/certificates/_.perspective.3tched.com.crt";
const PRIVATE_KEY: &str =
    "/etc/op-dbus/secrets/perspective/certificates/_.perspective.3tched.com.key";
const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
const SERVER_NAME: &str = "my.perspective.3tched.com";
const ATTESTED_VIEWS: &str = "/run/mounts/by-container";
const RUNTIME_ROOT: &str = "/run/opdbus/ct";
const READY_ROOT: &str = "/run/opdbus/runit-ready";
const READY_NAME: &CStr = c"op-perspective-tls-projector";
const PROJECTED_BUNDLE: &CStr = c"perspective.pem";
const MAX_PEM_BYTES: u64 = 1024 * 1024;
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const RETRY_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Serialize)]
struct ProjectedIdentity {
    name: String,
    instance_uuid: String,
}

#[derive(Serialize)]
struct FailedIdentity {
    name: String,
    error: String,
}

#[derive(Serialize)]
struct ProjectionReceipt {
    schema: &'static str,
    pid: u32,
    certificate_sha256: String,
    projected_identities: Vec<ProjectedIdentity>,
    failed_identities: Vec<FailedIdentity>,
    ignored_unattested_entries: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    projected_at: Option<u64>,
}

fn main() -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "TLS projector requires root");
    let arguments: Vec<_> = std::env::args_os().collect();
    let invoked_as_hook = arguments
        .first()
        .and_then(|value| Path::new(value).file_name())
        == Some(OsStr::new("perspective-cert-install"));
    if invoked_as_hook || arguments.get(1).is_some_and(|value| value == "--once") {
        ensure!(
            invoked_as_hook || arguments.len() == 2,
            "usage: op-perspective-tls-projector [--once]"
        );
        let receipt = project_once()?;
        println!("{}", serde_json::to_string(&receipt)?);
        return Ok(());
    }
    ensure!(
        arguments.len() == 1,
        "usage: op-perspective-tls-projector [--once]"
    );
    run_daemon()
}

fn run_daemon() -> Result<()> {
    let ready = open_protected_directory(Path::new(READY_ROOT))?;
    loop {
        match project_once() {
            Ok(mut receipt) => {
                receipt.projected_at = Some(unix_now()?);
                let mut document = serde_json::to_vec(&receipt)?;
                document.push(b'\n');
                replace_if_needed(&ready, READY_NAME, &document, 0o600)?;
                println!("{}", serde_json::to_string(&receipt)?);
                std::thread::sleep(REFRESH_INTERVAL);
            }
            Err(error) => {
                remove_if_present(&ready, READY_NAME)?;
                eprintln!("TLS projection unavailable: {error:#}");
                std::thread::sleep(RETRY_INTERVAL);
            }
        }
    }
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes Unix epoch")?
        .as_secs())
}

fn project_once() -> Result<ProjectionReceipt> {
    let certificate = read_protected(Path::new(CERTIFICATE), false, MAX_PEM_BYTES)?;
    let private_key = read_protected(Path::new(PRIVATE_KEY), true, MAX_PEM_BYTES)?;
    validate_public_identity(&certificate, &private_key)?;
    let mut bundle = Vec::with_capacity(certificate.len() + private_key.len() + 1);
    bundle.extend_from_slice(&certificate);
    if !bundle.ends_with(b"\n") {
        bundle.push(b'\n');
    }
    bundle.extend_from_slice(&private_key);

    let attested = open_protected_directory(Path::new(ATTESTED_VIEWS))?;
    let runtime = open_protected_directory(Path::new(RUNTIME_ROOT))?;
    let descriptor_path = format!("/proc/self/fd/{}", attested.as_raw_fd());
    let mut names = Vec::new();
    for entry in
        std::fs::read_dir(&descriptor_path).context("enumerate attested identity views")?
    {
        names.push(entry?.file_name());
    }
    names.sort();
    ensure!(
        !names.is_empty(),
        "no bridge-attested identity views are available"
    );

    let mut projected = Vec::new();
    let mut failed = Vec::new();
    let mut ignored = Vec::new();
    for name in names {
        let printable = name.to_string_lossy().into_owned();
        if !valid_instance_name(&name) {
            ignored.push(printable);
            continue;
        }
        let mount_path = Path::new(ATTESTED_VIEWS).join(&name).join("3tchedFS");
        let namespace = match MountedNamespace::open_for_identity_mode(
            &mount_path,
            IdentityMode::ContainerBound,
            None,
        ) {
            Ok(namespace) => namespace,
            Err(_) => {
                // A directory is not an attested identity merely because it
                // exists below the bridge mount root. Ignore stale/unmounted
                // placeholders; a valid namespace that fails publication is
                // recorded below and makes service health fail.
                ignored.push(printable);
                continue;
            }
        };
        let result = project_identity(&runtime, &name, &namespace, &bundle);
        match result {
            Ok(instance_uuid) => projected.push(ProjectedIdentity {
                name: printable,
                instance_uuid,
            }),
            Err(error) => failed.push(FailedIdentity {
                name: printable,
                error: format!("{error:#}"),
            }),
        }
    }
    ensure!(
        !projected.is_empty(),
        "TLS projection failed for every attested identity"
    );
    Ok(ProjectionReceipt {
        schema: "opdbus.perspective-tls-projection.v1",
        pid: std::process::id(),
        certificate_sha256: hex::encode(Sha256::digest(&certificate)),
        projected_identities: projected,
        failed_identities: failed,
        ignored_unattested_entries: ignored,
        projected_at: None,
    })
}

fn validate_public_identity(certificate: &[u8], private_key: &[u8]) -> Result<()> {
    let certs = rustls_pemfile::certs(&mut BufReader::new(certificate))
        .collect::<Result<Vec<_>, _>>()
        .context("parse Perspective certificate chain")?;
    ensure!(!certs.is_empty(), "Perspective certificate chain is empty");
    let key = rustls_pemfile::private_key(&mut BufReader::new(private_key))?
        .context("Perspective private key is absent")?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    rustls::sign::CertifiedKey::from_der(certs.clone(), key, &provider)
        .context("Perspective certificate and private key do not match")?;

    let authorities = read_protected(Path::new(CA_BUNDLE), false, 4 * MAX_PEM_BYTES)?;
    let authority_certs = rustls_pemfile::certs(&mut BufReader::new(authorities.as_slice()))
        .collect::<Result<Vec<_>, _>>()
        .context("parse system TLS trust anchors")?;
    let mut roots = rustls::RootCertStore::empty();
    let (accepted, _) = roots.add_parsable_certificates(authority_certs);
    ensure!(accepted > 0, "system TLS trust store has no usable anchors");
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider,
    )
    .build()
    .context("construct Perspective certificate verifier")?;
    let server_name = rustls::pki_types::ServerName::try_from(SERVER_NAME)
        .context("Perspective server name is invalid")?;
    verifier
        .verify_server_cert(
            &certs[0],
            &certs[1..],
            &server_name,
            &[],
            rustls::pki_types::UnixTime::now(),
        )
        .context("Perspective certificate is untrusted, expired, or for the wrong hostname")?;
    Ok(())
}

fn project_identity(
    runtime: &File,
    name: &OsStr,
    namespace: &MountedNamespace,
    bundle: &[u8],
) -> Result<String> {
    let instance_uuid = namespace.instance_uuid()?.to_string();

    // A native rename can retain the original idmapped runtime disk. The
    // bridge attests its component after checking the actual device and UUID.
    let directory = namespace.runtime_directory()?.map(OsStr::new).unwrap_or(name);
    ensure!(valid_instance_name(directory), "invalid runtime component");
    let container = open_directory_at(runtime, directory)
        .with_context(|| format!("open runtime directory for {}", name.to_string_lossy()))?;
    require_protected_directory(&container, "identity runtime directory")?;
    let browser = open_or_create_directory_at(&container, c"browser", 0o700)?;
    require_protected_directory(&browser, "identity browser directory")?;
    replace_if_needed(&browser, PROJECTED_BUNDLE, bundle, 0o600)?;
    ensure!(
        existing_matches(&browser, PROJECTED_BUNDLE, bundle, 0o600)?,
        "projected TLS bundle changed before verification"
    );

    // The guest may rename entries inside its runtime view. Reopen through the
    // held container descriptor and require the published directory to remain
    // the same inode before reporting success.
    let current = open_directory_at(&container, OsStr::new("browser"))?;
    let pinned = browser.metadata()?;
    let attached = current.metadata()?;
    ensure!(
        pinned.dev() == attached.dev() && pinned.ino() == attached.ino(),
        "identity browser directory changed during publication"
    );
    namespace
        .verify()
        .context("revalidate container mount after publication")?;
    Ok(instance_uuid)
}

fn valid_instance_name(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

fn open_protected_directory(path: &Path) -> Result<File> {
    let canonical = path
        .canonicalize()
        .with_context(|| format!("resolve {}", path.display()))?;
    ensure!(
        canonical == path,
        "directory path is not canonical: {}",
        path.display()
    );
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    require_protected_directory(&directory, "projection root")?;
    Ok(directory)
}

fn require_protected_directory(directory: &File, label: &str) -> Result<()> {
    let metadata = directory.metadata()?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == 0
            && metadata.permissions().mode() & 0o022 == 0,
        "{label} must be a protected root-owned directory"
    );
    Ok(())
}

fn cstring(name: &OsStr) -> Result<CString> {
    ensure!(
        !name.as_bytes().is_empty() && !name.as_bytes().contains(&b'/'),
        "relative name must be one component"
    );
    Ok(CString::new(name.as_bytes())?)
}

fn open_directory_at(parent: &File, name: &OsStr) -> Result<File> {
    let name = cstring(name)?;
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

fn open_or_create_directory_at(parent: &File, name: &CStr, mode: u32) -> Result<File> {
    let created = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode) };
    if created != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EEXIST) {
            return Err(error.into());
        }
    }
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let directory = unsafe { File::from_raw_fd(descriptor) };
    if created == 0 {
        let changed = unsafe { libc::fchmod(directory.as_raw_fd(), mode) };
        if changed != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        directory.sync_all()?;
        parent.sync_all()?;
    }
    Ok(directory)
}

fn read_protected(path: &Path, private: bool, maximum: u64) -> Result<Vec<u8>> {
    let parent = path.parent().context("TLS source has no parent")?;
    let canonical = parent
        .canonicalize()
        .with_context(|| format!("resolve TLS source parent {}", parent.display()))?;
    ensure!(canonical == parent, "TLS source parent is not canonical");
    let parent_metadata = parent.metadata()?;
    ensure!(
        parent_metadata.is_dir()
            && parent_metadata.uid() == 0
            && parent_metadata.permissions().mode() & 0o022 == 0,
        "TLS source parent is not protected"
    );
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open TLS source {}", path.display()))?;
    let metadata = file.metadata()?;
    let forbidden = if private { 0o077 } else { 0o022 };
    ensure!(
        metadata.is_file()
            && metadata.uid() == 0
            && metadata.nlink() == 1
            && metadata.permissions().mode() & forbidden == 0
            && metadata.len() <= maximum,
        "TLS source is not a protected bounded regular file"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    Read::by_ref(&mut file)
        .take(maximum + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= maximum,
        "TLS source exceeds its size bound"
    );
    Ok(bytes)
}

fn replace_if_needed(parent: &File, name: &CStr, bytes: &[u8], mode: u32) -> Result<()> {
    if existing_matches(parent, name, bytes, mode)? {
        return Ok(());
    }
    let temporary = CString::new(format!(
        ".perspective-{}-{}",
        unsafe { libc::getpid() },
        uuid::Uuid::new_v4()
    ))?;
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            temporary.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut file = unsafe { File::from_raw_fd(descriptor) };
    let result = (|| -> Result<()> {
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.uid() == 0 && metadata.nlink() == 1,
            "temporary TLS projection is not an owned regular file"
        );
        file.write_all(bytes)?;
        let changed = unsafe { libc::fchmod(file.as_raw_fd(), mode) };
        if changed != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        file.sync_all()?;
        let renamed = unsafe {
            libc::renameat(
                parent.as_raw_fd(),
                temporary.as_ptr(),
                parent.as_raw_fd(),
                name.as_ptr(),
            )
        };
        if renamed != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        parent.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        unsafe {
            libc::unlinkat(parent.as_raw_fd(), temporary.as_ptr(), 0);
        }
    }
    result
}

fn existing_matches(parent: &File, name: &CStr, expected: &[u8], mode: u32) -> Result<bool> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let inspected = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if inspected != 0 {
        let error = std::io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOENT) => Ok(false),
            _ => Err(error.into()),
        };
    }
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Ok(false);
    }
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        let error = std::io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOENT) | Some(libc::ELOOP) => Ok(false),
            _ => Err(error.into()),
        };
    }
    let mut file = unsafe { File::from_raw_fd(descriptor) };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o777 != mode
        || metadata.len() != expected.len() as u64
    {
        return Ok(false);
    }
    let mut actual = Vec::with_capacity(expected.len());
    file.read_to_end(&mut actual)?;
    Ok(actual == expected)
}

fn remove_if_present(parent: &File, name: &CStr) -> Result<()> {
    let removed = unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) };
    if removed == 0 {
        parent.sync_all()?;
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENOENT) {
        Ok(())
    } else {
        Err(error.into())
    }
}
