//! Explicit own-native-root cutover. Credentials, sled and the entire old root survive.
//! Whole-OS upgrades retain their independent authority. A shared-runtime
//! successor must attest one caller role, native UUID and current private root;
//! only the configured service itself may select its control-plane variant.
use super::*;
use crate::runtime::CallerAuthority;
use op_cozo_store::NativeRootUpgradeJournal;
use op_plugins::state_plugins::identity_sled::{
    UpgradeOwnNativeRootInput, UpgradeOwnNativeRootOutput,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path},
};

const LEGACY_PLAN_DIR: &str = "/var/lib/op-dbus/identity-provision-plans";
const RELEASE_RECEIPT_ROOT: &str = "/var/lib/opdbus-release";
/// Written by `deploy/provisioning/18-stage-running-root-seed.sh`.
const RUNNING_ROOT_RECEIPT_KIND: &str = "running-root-successor";
const GUEST_RUNTIME_RECEIPT_KIND: &str = "guest-runtime-successor";
const GUEST_RUNNER_PATH: &str = "/usr/local/libexec/op-dbus/op-guest-backend";
const MAX_RELEASE_RECEIPTS: usize = 128;
const MAX_RELEASE_RECEIPT_BYTES: u64 = 128 * 1024;
const BTRFS_STATFS_MAGIC: libc::c_long = 0x9123_683e;
const BTRFS_IOC_FS_INFO: libc::c_ulong = 0x8400_941f;
const BTRFS_IOC_GET_SUBVOL_INFO: libc::c_ulong = 0x81f8_943c;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpgradePlan {
    version: u8,
    session_id: String,
    caller_principal_id: String,
    caller_session_id: String,
    caller_genesis: String,
    schema_hash: String,
    current: native_attachment::NativePlan,
    native_uuid: String,
    new_seed_name: String,
    new_seed_uuid: String,
    new_seed_id: u64,
    new_seed_metadata_sha256: String,
    isolated_host_uid: u32,
    idmap_current: String,
    idmap_next: String,
    idmap_last_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release_receipt_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release_receipt_sha256: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpgradeAuthority {
    HumanSelf,
    ControlPlaneServiceSelf,
}

fn validate_idmap(text: &str, isolated_host_uid: u32) -> anyhow::Result<()> {
    let mappings: JsonValue = serde_json::from_str(text)?;
    let entries = mappings
        .as_array()
        .context("native idmap is not an array")?;
    ensure!(
        isolated_host_uid >= 65536
            && entries.len() == 2
            && entries.iter().all(|entry| entry["Hostid"].as_u64()
                == Some(u64::from(isolated_host_uid))
                && entry["Nsid"] == 0
                && entry["Maprange"] == 65536)
            && entries
                .iter()
                .filter(|entry| entry["Isuid"] == true && entry["Isgid"] == false)
                .count()
                == 1
            && entries
                .iter()
                .filter(|entry| entry["Isgid"] == true && entry["Isuid"] == false)
                .count()
                == 1,
        "native UID/GID maps do not describe the isolated guest root"
    );
    Ok(())
}

fn valid_release_receipt_path(value: &str) -> bool {
    let path = Path::new(value);
    let Ok(relative) = path.strip_prefix(RELEASE_RECEIPT_ROOT) else {
        return false;
    };
    let components: Vec<_> = relative.components().collect();
    matches!(
        components.as_slice(),
        [Component::Normal(directory), Component::Normal(file)]
            if file.as_encoded_bytes() == b"receipt.json"
                && !directory.as_encoded_bytes().is_empty()
                && directory.as_encoded_bytes().len() <= 128
                && directory.as_encoded_bytes().iter().all(|byte|
                    byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.'))
    )
}

fn trusted_release_receipt_bytes(path: &Path) -> anyhow::Result<Vec<u8>> {
    let text = path
        .to_str()
        .context("Golden receipt path is not UTF-8")?;
    ensure!(
        valid_release_receipt_path(text),
        "Golden receipt path is outside the private release receipt root"
    );
    private_release_member(path)
}

fn private_release_member(path: &Path) -> anyhow::Result<Vec<u8>> {
    ensure!(valid_release_receipt_path(path.with_file_name("receipt.json").to_str()
        .context("invalid member directory")?), "unsafe release member directory");
    for directory in [Path::new(RELEASE_RECEIPT_ROOT), path.parent().context("receipt parent absent")?]
    {
        let metadata = fs::symlink_metadata(directory)?;
        ensure!(
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == 0
                && metadata.permissions().mode() & 0o022 == 0,
            "Golden receipt directory is not root-controlled"
        );
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == 0
            && metadata.nlink() == 1
            && metadata.permissions().mode() & 0o077 == 0
            && metadata.len() <= MAX_RELEASE_RECEIPT_BYTES,
        "Golden receipt is not a private bounded root-owned regular file"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.by_ref()
        .take(MAX_RELEASE_RECEIPT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_RELEASE_RECEIPT_BYTES,
        "Golden receipt is oversized"
    );
    Ok(bytes)
}

#[derive(Clone, Debug)]
struct ReleaseReceiptPins {
    path: String,
    sha256: String,
    seed_name: String,
    seed_uuid: String,
    seed_id: u64,
    seed_metadata_sha256: String,
    pool_fsid: String,
    kind: ReceiptKind,
    binaries: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReceiptKind {
    /// Finalized Golden guest release: the whole Ubuntu Golden layout.
    Golden {
        runtime_manifest_sha256: String,
        catalog_manifest_sha256: String,
        ui_tree_sha256: String,
    },
    /// Snapshot of one running human root with only the guest runner replaced.
    RunningRootSuccessor {
        instance: String,
        source_root_uuid: String,
    },
    GuestRuntimeSuccessor {
        instance: String,
        source_root_uuid: String,
        native_uuid: String,
        authority: UpgradeAuthority,
        pin: op_container::GuestRuntimePin,
    },
}

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|uuid| uuid.to_string() == value)
}

fn safe_seed_name(value: &str) -> bool {
    value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@'))
}

fn parse_running_root_receipt(
    path: &Path,
    expected_digest: &str,
    value: &JsonValue,
) -> anyhow::Result<ReleaseReceiptPins> {
    let seed_name = required_text(value, "/seed_location/seed_name")?;
    let seed_uuid = required_text(value, "/seed_uuid")?;
    let seed_metadata = required_text(value, "/seed_metadata_sha256")?;
    let pool_fsid = required_text(value, "/pool_fsid")?;
    let instance = required_text(value, "/instance")?;
    let source_root_uuid = required_text(value, "/source_root_uuid")?;
    let seed_id = value["seed_id"]
        .as_u64()
        .context("running-root receipt seed ID is absent")?;
    let seed_path = format!("/var/lib/incus/storage-pools/3tched-pool/images/{seed_name}");
    ensure!(
        value["version"].as_u64() == Some(1)
            && value["phase"].as_str() == Some("staged")
            && value["crash_consistent"].as_bool() == Some(true)
            && value["seed"].as_str() == Some(seed_path.as_str())
            && value["seed_location"]["incus_dir"].as_str() == Some("/var/lib/incus")
            && value["seed_location"]["pool"].as_str() == Some("3tched-pool")
            && value["seed_location"]["seed_dir"].as_str() == Some("images")
            && seed_name.starts_with('@')
            && !seed_name.starts_with("@golden-")
            && safe_seed_name(seed_name)
            && native_attachment::native_name(&serde_json::json!({ "name": instance }))
                .is_ok()
            && canonical_uuid(seed_uuid)
            && canonical_uuid(pool_fsid)
            && canonical_uuid(source_root_uuid)
            && seed_uuid != source_root_uuid
            && seed_id >= 256
            && root_repair::valid_digest(seed_metadata),
        "running-root receipt is not one staged same-pool successor"
    );
    let (kind, binaries) = if value["kind"] == GUEST_RUNTIME_RECEIPT_KIND {
        let authority = match required_text(value, "/authority")? {
            "human_self" => UpgradeAuthority::HumanSelf,
            "control_plane_service_self" => UpgradeAuthority::ControlPlaneServiceSelf,
            _ => anyhow::bail!("unsupported guest runtime successor authority"),
        };
        let native_uuid = required_text(value, "/native_uuid")?;
        let pin = op_container::GuestRuntimePin::deserialize(&value["guest_runtime"])?;
        ensure!(
            canonical_uuid(native_uuid)
                && pin.pool_fsid == pool_fsid
                && canonical_uuid(&pin.source_uuid)
                && canonical_uuid(&pin.payload_uuid)
                && pin.received_id.parse::<u64>().is_ok_and(|id| id >= 256)
                && root_repair::valid_digest(&pin.manifest_sha256)
                && root_repair::valid_digest(&pin.inventory_sha256)
                && pin.payload_generation.parse::<u64>().is_ok_and(|n| n > 0),
            "guest runtime successor has invalid native or received payload pins"
        );
        (
            ReceiptKind::GuestRuntimeSuccessor {
                instance: instance.to_owned(),
                source_root_uuid: source_root_uuid.to_owned(),
                native_uuid: native_uuid.to_owned(),
                authority,
                pin,
            },
            Vec::new(),
        )
    } else {
        let changed = value["changed"]
            .as_object()
            .context("running-root receipt change list is absent")?;
        let runner_sha256 = changed
            .get(GUEST_RUNNER_PATH)
            .and_then(|entry| entry["sha256"].as_str())
            .context("running-root receipt runner digest is absent")?;
        ensure!(
            changed.len() == 1 && root_repair::valid_digest(runner_sha256),
            "running-root receipt is not a runner-only successor"
        );
        (
            ReceiptKind::RunningRootSuccessor {
                instance: instance.to_owned(),
                source_root_uuid: source_root_uuid.to_owned(),
            },
            vec![(GUEST_RUNNER_PATH.into(), runner_sha256.to_owned())],
        )
    };
    Ok(ReleaseReceiptPins {
        path: path
            .to_str()
            .context("running-root receipt path is not UTF-8")?
            .to_owned(),
        sha256: expected_digest.to_owned(),
        seed_name: seed_name.to_owned(),
        seed_uuid: seed_uuid.to_owned(),
        seed_id,
        seed_metadata_sha256: seed_metadata.to_owned(),
        pool_fsid: pool_fsid.to_owned(),
        kind,
        binaries,
    })
}

fn required_text<'a>(value: &'a JsonValue, pointer: &str) -> anyhow::Result<&'a str> {
    value
        .pointer(pointer)
        .and_then(JsonValue::as_str)
        .with_context(|| format!("Golden receipt field {pointer} is absent"))
}

fn required_binary(
    value: &JsonValue,
    name: &str,
    expected_path: &str,
) -> anyhow::Result<String> {
    let entry = value
        .get("binaries")
        .and_then(JsonValue::as_object)
        .and_then(|binaries| binaries.get(name))
        .with_context(|| format!("Golden receipt binary {name} is absent"))?;
    let path = entry["path"]
        .as_str()
        .context("Golden receipt binary path is absent")?;
    let digest = entry["sha256"]
        .as_str()
        .context("Golden receipt binary digest is absent")?;
    ensure!(
        path == expected_path && root_repair::valid_digest(digest),
        "Golden receipt binary {name} path or digest differs"
    );
    Ok(digest.to_owned())
}

fn parse_release_receipt(
    path: &Path,
    expected_digest: &str,
    bytes: &[u8],
) -> anyhow::Result<ReleaseReceiptPins> {
    ensure!(
        root_repair::valid_digest(expected_digest)
            && hex::encode(Sha256::digest(bytes)) == expected_digest,
        "Golden receipt digest mismatch"
    );
    let value: JsonValue = serde_json::from_slice(bytes)?;
    match value.get("kind") {
        None => {}
        Some(kind) if matches!(
            kind.as_str(),
            Some(RUNNING_ROOT_RECEIPT_KIND | GUEST_RUNTIME_RECEIPT_KIND)
        ) => {
            return parse_running_root_receipt(path, expected_digest, &value);
        }
        Some(_) => anyhow::bail!("release receipt kind is not supported"),
    }
    let seed_name = required_text(&value, "/seed_location/seed_name")?;
    let seed_uuid = required_text(&value, "/seed_uuid")?;
    let seed_metadata = required_text(&value, "/seed_metadata_sha256")?;
    let pool_fsid = required_text(&value, "/pool_fsid")?;
    let runtime_manifest = required_text(&value, "/runtime_manifest_sha256")?;
    let catalog_manifest = required_text(&value, "/catalog_manifest_sha256")?;
    let ui_tree = required_text(&value, "/ui_tree_sha256")?;
    let seed_id = value["seed_id"]
        .as_u64()
        .context("Golden receipt seed ID is absent")?;
    let seed_path = format!("/var/lib/incus/storage-pools/3tched-pool/images/{seed_name}");
    ensure!(
        value["phase"].as_str() == Some("finalized")
            && value["runtime_staged"].as_bool() == Some(true)
            && value["seed"].as_str() == Some(seed_path.as_str())
            && value["seed_location"]["incus_dir"].as_str() == Some("/var/lib/incus")
            && value["seed_location"]["pool"].as_str() == Some("3tched-pool")
            && value["seed_location"]["seed_dir"].as_str() == Some("images")
            && seed_name.starts_with("@golden-")
            && safe_seed_name(seed_name)
            && canonical_uuid(seed_uuid)
            && canonical_uuid(pool_fsid)
            && seed_id >= 256
            && [seed_metadata, runtime_manifest, catalog_manifest, ui_tree]
                .into_iter()
                .all(root_repair::valid_digest),
        "Golden receipt is not a finalized same-pool guest release"
    );
    let fuse_sha256 = required_binary(
        &value,
        "3tched-fs",
        "/usr/local/libexec/op-dbus/bin/3tched-fs",
    )?;
    let bridge_sha256 = required_binary(
        &value,
        "op-grpc-bridge",
        "/usr/local/libexec/op-dbus/bin/op-grpc-bridge",
    )?;
    let tunnel_sha256 = required_binary(
        &value,
        "op-tunnel-door",
        "/usr/local/libexec/op-dbus/bin/op-tunnel-door",
    )?;
    let accept_sha256 =
        required_binary(&value, "op-identity-accept", "/usr/local/bin/op-identity-accept")?;
    let mut binaries = vec![
        ("/usr/local/libexec/op-dbus/bin/3tched-fs".into(), fuse_sha256),
        ("/usr/local/libexec/op-dbus/bin/op-grpc-bridge".into(), bridge_sha256),
        ("/usr/local/libexec/op-dbus/bin/op-tunnel-door".into(), tunnel_sha256),
        ("/usr/local/bin/op-identity-accept".into(), accept_sha256),
    ];
    // Each release must verify the tools it declared, including older
    // images that predate zcall or still carry chat-route.
    for (name, path) in [
        ("chat-route", "/usr/local/bin/chat-route"),
        ("zcall", "/usr/local/bin/zcall"),
    ] {
        if value["binaries"].get(name).is_some() {
            binaries.push((path.into(), required_binary(&value, name, path)?));
        }
    }
    Ok(ReleaseReceiptPins {
        path: path
            .to_str()
            .context("Golden receipt path is not UTF-8")?
            .to_owned(),
        sha256: expected_digest.to_owned(),
        seed_name: seed_name.to_owned(),
        seed_uuid: seed_uuid.to_owned(),
        seed_id,
        seed_metadata_sha256: seed_metadata.to_owned(),
        pool_fsid: pool_fsid.to_owned(),
        kind: ReceiptKind::Golden {
            runtime_manifest_sha256: runtime_manifest.to_owned(),
            catalog_manifest_sha256: catalog_manifest.to_owned(),
            ui_tree_sha256: ui_tree.to_owned(),
        },
        binaries,
    })
}

fn find_release_receipt(digest: &str) -> anyhow::Result<ReleaseReceiptPins> {
    ensure!(
        root_repair::valid_digest(digest),
        "release_receipt_sha256 must be 64 lowercase hex digits"
    );
    let root = Path::new(RELEASE_RECEIPT_ROOT);
    let root_metadata = fs::symlink_metadata(root)?;
    ensure!(
        root_metadata.is_dir()
            && !root_metadata.file_type().is_symlink()
            && root_metadata.uid() == 0
            && root_metadata.permissions().mode() & 0o022 == 0,
        "Golden receipt root is not root-controlled"
    );
    let mut matches = Vec::new();
    let mut entries = 0usize;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        entries = entries.checked_add(1).context("receipt entry count overflow")?;
        ensure!(
            entries <= MAX_RELEASE_RECEIPTS,
            "too many Golden release receipts to select safely"
        );
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path().join("receipt.json");
        if !path.is_file() || path.symlink_metadata()?.file_type().is_symlink() {
            continue;
        }
        let bytes = trusted_release_receipt_bytes(&path)?;
        if hex::encode(Sha256::digest(&bytes)) == digest {
            matches.push(parse_release_receipt(&path, digest, &bytes)?);
        }
    }
    ensure!(
        matches.len() == 1,
        "release receipt digest is absent or ambiguous"
    );
    Ok(matches.pop().expect("one release receipt"))
}

fn reread_release_receipt(plan: &UpgradePlan) -> anyhow::Result<Option<ReleaseReceiptPins>> {
    let authority = plan.authority()?;
    let Some(receipt_path) = plan.release_receipt_path.as_deref() else {
        ensure!(
            plan.release_receipt_sha256.is_none(),
            "upgrade release receipt digest has no path"
        );
        return Ok(None);
    };
    let path = Path::new(receipt_path);
    let digest = plan
        .release_receipt_sha256
        .as_deref()
        .context("upgrade release receipt digest absent")?;
    let bytes = trusted_release_receipt_bytes(path)?;
    let receipt = parse_release_receipt(path, digest, &bytes)?;
    ensure!(
        receipt.seed_name == plan.new_seed_name
            && receipt.seed_uuid == plan.new_seed_uuid
            && receipt.seed_id == plan.new_seed_id
            && receipt.seed_metadata_sha256 == plan.new_seed_metadata_sha256
            && receipt.pool_fsid == plan.current.pool_fsid,
        "upgrade plan differs from its pinned release receipt"
    );
    match &receipt.kind {
        ReceiptKind::Golden { .. } => {}
        ReceiptKind::RunningRootSuccessor { instance, source_root_uuid } => ensure!(
            authority == UpgradeAuthority::HumanSelf
                && native_attachment::native_name(&plan.current.instance)? == instance
                && plan.current.root.uuid == *source_root_uuid,
            "running-root receipt belongs to another guest, root or authority"
        ),
        ReceiptKind::GuestRuntimeSuccessor {
            instance,
            source_root_uuid,
            native_uuid,
            authority: expected,
            ..
        } => ensure!(
            authority == *expected
                && native_attachment::native_name(&plan.current.instance)? == instance
                && plan.native_uuid == *native_uuid
                && plan.current.root.uuid == *source_root_uuid,
            "guest runtime successor belongs to another authority, instance or root"
        ),
    }
    Ok(Some(receipt))
}

fn open_seed_file(root: &File, path: &str, max_bytes: u64) -> anyhow::Result<File> {
    ensure!(
        path.starts_with('/') && !path.ends_with('/'),
        "Golden guest file path is not absolute"
    );
    let components: Vec<_> = path
        .split('/')
        .filter(|component| !component.is_empty())
        .collect();
    ensure!(
        !components.is_empty()
            && components.iter().all(|component| {
                *component != "."
                    && *component != ".."
                    && component.len() <= 255
                    && !component.contains('\0')
            }),
        "Golden guest file path has an unsafe component"
    );
    let mut directory = root.try_clone()?;
    for component in &components[..components.len() - 1] {
        directory = open_child_directory(&directory, component)?;
    }
    let name = CString::new(*components.last().context("Golden guest file name absent")?)?;
    // SAFETY: held seed directory and a validated final path component.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    ensure!(fd >= 0, "Golden guest file is absent or unsafe");
    // SAFETY: successful openat returned a new owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == 0
            && metadata.nlink() == 1
            && metadata.permissions().mode() & 0o022 == 0
            && metadata.len() <= max_bytes,
        "Golden guest file ownership, links, mode or size differs"
    );
    Ok(file)
}

fn hash_seed_file(root: &File, path: &str, max_bytes: u64) -> anyhow::Result<String> {
    let mut file = open_seed_file(root, path, max_bytes)?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex::encode(digest.finalize()))
}

fn read_seed_file(root: &File, path: &str, max_bytes: u64) -> anyhow::Result<Vec<u8>> {
    let mut file = open_seed_file(root, path, max_bytes)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= max_bytes,
        "Golden guest file grew beyond its bound"
    );
    Ok(bytes)
}

fn verify_receipted_seed_files(
    receipt: &ReleaseReceiptPins,
    location: &op_container::SeedLocation,
    require_current: bool,
) -> anyhow::Result<()> {
    let seed = open_absolute_directory(
        &Path::new("/var/lib/incus/storage-pools/3tched-pool/images").join(&receipt.seed_name),
    )?;
    if let ReceiptKind::GuestRuntimeSuccessor {
        pin,
        source_root_uuid,
        authority,
        ..
    } = &receipt.kind
    {
        let (staged, parent) = btrfs_subvolume_pin(&seed, true)?;
        ensure!(
            staged.id == receipt.seed_id
                && staged.uuid == receipt.seed_uuid
                && parent == *uuid::Uuid::parse_str(source_root_uuid)?.as_bytes(),
            "guest runtime successor is not a direct read-only snapshot of this root"
        );
        return op_container::verify_guest_runtime(
            location,
            pin,
            *authority == UpgradeAuthority::ControlPlaneServiceSelf,
            require_current,
        );
    }
    let root = open_child_directory(&seed, "rootfs")?;
    for (path, expected) in &receipt.binaries {
        ensure!(
            hash_seed_file(&root, path, 512 * 1024 * 1024)? == *expected,
            "Golden guest binary {path} differs from its finalized receipt"
        );
    }
    let ReceiptKind::Golden {
        runtime_manifest_sha256,
        catalog_manifest_sha256,
        ui_tree_sha256,
    } = &receipt.kind
    else {
        return Ok(());
    };
    let runtime_path = "/usr/share/op-dbus/golden-runtime.json";
    let runtime_bytes = read_seed_file(&root, runtime_path, 1024 * 1024)?;
    ensure!(
        hex::encode(Sha256::digest(&runtime_bytes)) == *runtime_manifest_sha256,
        "Golden guest runtime manifest digest differs"
    );
    let runtime: JsonValue = serde_json::from_slice(&runtime_bytes)?;
    ensure!(
        runtime["catalog_manifest_sha256"].as_str()
            == Some(catalog_manifest_sha256.as_str())
            && runtime["ui"]["tree_sha256"].as_str() == Some(ui_tree_sha256.as_str()),
        "Golden guest runtime manifest differs from its release receipt"
    );
    for (path, expected) in &receipt.binaries {
        let name = path.rsplit('/').next().context("Golden binary name absent")?;
        ensure!(
            runtime["binaries"][name]["path"].as_str() == Some(path.as_str())
                && runtime["binaries"][name]["sha256"].as_str() == Some(expected.as_str()),
            "Golden runtime manifest binary {name} differs from its release receipt"
        );
    }
    ensure!(
        hash_seed_file(
            &root,
            "/usr/share/op-dbus/plugin-blobs/.manifest.json",
            16 * 1024 * 1024,
        )? == *catalog_manifest_sha256,
        "Golden guest catalog manifest differs from its finalized receipt"
    );
    Ok(())
}

#[derive(Debug)]
struct NativeStoragePins {
    pool_fsid: String,
    root: native_attachment::SubvolumePin,
    sled: native_attachment::SubvolumePin,
    root_parent_uuid: String,
}

fn open_absolute_directory(path: &Path) -> anyhow::Result<File> {
    ensure!(path.is_absolute(), "native storage path is not absolute");
    let root = CString::new("/")?;
    // SAFETY: static NUL-terminated root path and checked returned descriptor.
    let root_fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    ensure!(root_fd >= 0, "cannot open native storage root");
    // SAFETY: successful open returned a new owned descriptor.
    let mut directory = unsafe { File::from_raw_fd(root_fd) };
    for component in path.components() {
        let Component::Normal(segment) = component else {
            ensure!(
                matches!(component, Component::RootDir),
                "unsafe native storage path component"
            );
            continue;
        };
        let name = CString::new(segment.as_encoded_bytes())?;
        // SAFETY: held directory descriptor and a single validated component.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        ensure!(fd >= 0, "native storage path is absent or unsafe");
        // SAFETY: successful openat returned a new owned descriptor.
        directory = unsafe { File::from_raw_fd(fd) };
    }
    Ok(directory)
}

fn open_child_directory(parent: &File, name: &str) -> anyhow::Result<File> {
    ensure!(
        !name.is_empty()
            && name.len() <= 255
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\0'),
        "unsafe native storage child name"
    );
    let name = CString::new(name)?;
    // SAFETY: held directory descriptor and validated single component.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    ensure!(fd >= 0, "native storage child is absent or unsafe");
    // SAFETY: successful openat returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn btrfs_fsid(file: &File) -> anyhow::Result<[u8; 16]> {
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: stat points to initialized writable storage for this descriptor.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error()).context("read native pool filesystem type");
    }
    ensure!(stat.f_type == BTRFS_STATFS_MAGIC, "native pool is not Btrfs");
    let mut raw = [0u8; 1024];
    // SAFETY: buffer matches the kernel BTRFS_IOC_FS_INFO output prefix.
    if unsafe { libc::ioctl(file.as_raw_fd(), BTRFS_IOC_FS_INFO, raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error()).context("read native pool FSID");
    }
    Ok(raw[16..32].try_into()?)
}

fn btrfs_subvolume_pin(
    file: &File,
    readonly: bool,
) -> anyhow::Result<(native_attachment::SubvolumePin, [u8; 16])> {
    ensure!(
        file.metadata()?.ino() == 256,
        "native storage object is not a Btrfs subvolume root"
    );
    let mut raw = [0u8; 504];
    // The kernel may return a positive result while still filling every field
    // consumed here; only a negative ioctl result is failure.
    // SAFETY: buffer matches the BTRFS_IOC_GET_SUBVOL_INFO output structure.
    if unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            BTRFS_IOC_GET_SUBVOL_INFO,
            raw.as_mut_ptr(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error()).context("read native subvolume identity");
    }
    let id = u64::from_ne_bytes(raw[0..8].try_into()?);
    let flags = u64::from_ne_bytes(raw[288..296].try_into()?);
    let uuid: [u8; 16] = raw[296..312].try_into()?;
    let parent_uuid: [u8; 16] = raw[312..328].try_into()?;
    ensure!(
        id >= 256 && uuid != [0; 16] && (flags & 1 != 0) == readonly,
        "native identity subvolume pin or write policy is invalid"
    );
    Ok((
        native_attachment::SubvolumePin {
            id,
            uuid: uuid::Uuid::from_bytes(uuid).to_string(),
        },
        parent_uuid,
    ))
}

fn inspect_native_storage(name: &str, session_id: &str) -> anyhow::Result<NativeStoragePins> {
    native_attachment::native_name(&serde_json::json!({"name": name}))?;
    ensure!(
        uuid::Uuid::parse_str(session_id).is_ok_and(|uuid| uuid.to_string() == session_id),
        "noncanonical configured service session"
    );
    let pool = open_absolute_directory(Path::new(
        "/var/lib/incus/storage-pools/3tched-pool",
    ))?;
    let containers = open_child_directory(&pool, "containers")?;
    let root = open_child_directory(&containers, name)?;
    let custom = open_child_directory(&pool, "custom")?;
    let sled = open_child_directory(&custom, &format!("default_identity-{session_id}"))?;
    let pool_fsid = btrfs_fsid(&pool)?;
    ensure!(
        btrfs_fsid(&root)? == pool_fsid && btrfs_fsid(&sled)? == pool_fsid,
        "native root and identity sled are not on the same Btrfs pool"
    );
    let (root, root_parent_uuid) = btrfs_subvolume_pin(&root, false)?;
    let (sled, _) = btrfs_subvolume_pin(&sled, false)?;
    ensure!(
        root.uuid != sled.uuid && root.id != sled.id && root_parent_uuid != [0; 16],
        "native root/sled separation or Golden ancestry is absent"
    );
    Ok(NativeStoragePins {
        pool_fsid: uuid::Uuid::from_bytes(pool_fsid).to_string(),
        root,
        sled,
        root_parent_uuid: uuid::Uuid::from_bytes(root_parent_uuid).to_string(),
    })
}

impl UpgradePlan {
    fn authority(&self) -> anyhow::Result<UpgradeAuthority> {
        use op_plugins::state_plugins::identity_sled::ContainerCreationMode as Mode;
        match (self.version, self.current.creation_mode) {
            (1, Mode::AttachExistingHuman) => {
                ensure!(
                    (self.release_receipt_path.is_none()
                        && self.release_receipt_sha256.is_none())
                        || (self
                            .release_receipt_path
                            .as_deref()
                            .is_some_and(valid_release_receipt_path)
                            && self
                                .release_receipt_sha256
                                .as_deref()
                                .is_some_and(root_repair::valid_digest)),
                    "human upgrade has incomplete or invalid Golden receipt pins"
                );
                Ok(UpgradeAuthority::HumanSelf)
            }
            (2, Mode::ReplaceChatbot) => {
                ensure!(
                    self.release_receipt_path
                        .as_deref()
                        .is_some_and(valid_release_receipt_path)
                        && self
                            .release_receipt_sha256
                            .as_deref()
                            .is_some_and(root_repair::valid_digest),
                    "configured service upgrade lacks its release receipt pin"
                );
                Ok(UpgradeAuthority::ControlPlaneServiceSelf)
            }
            _ => anyhow::bail!("unsupported native-root upgrade authority or plan version"),
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        self.current.validate()?;
        self.authority()?;
        ensure!(self.session_id == self.caller_session_id
            && self.session_id == self.current.session_id
            && self.caller_principal_id == self.current.caller_principal_id
            && self.caller_genesis == self.current.caller_genesis
            && self.native_uuid == self.current.instance["config"]["volatile.uuid"].as_str().context("native UUID absent")?
            && root_repair::valid_digest(&self.schema_hash)
            && root_repair::valid_digest(&self.new_seed_metadata_sha256)
            && self.new_seed_id >= 256 && self.isolated_host_uid != 0
            && self.idmap_last_state == "[]" && self.idmap_current == self.idmap_next,
            "invalid own-native-root upgrade authority, source or idmapped-root pins");
        validate_idmap(&self.idmap_current, self.isolated_host_uid)?;
        self.verify_mapping(&self.current.instance)?;
        Ok(())
    }

    fn verify_mapping(&self, raw: &JsonValue) -> anyhow::Result<()> {
        native_attachment::validate_instance(
            raw,
            &self.session_id,
            &self.current.wireguard_pubkey,
            None,
        )?;
        ensure!(
            raw["config"]["volatile.uuid"] == self.native_uuid
                && raw["config"]["volatile.idmap.current"] == self.idmap_current
                && raw["config"]["volatile.idmap.next"] == self.idmap_next
                && raw["config"]["volatile.last_state.idmap"] == self.idmap_last_state
                && raw["config"]["volatile.idmap.base"]
                    .as_str()
                    .context("native idmap base absent")?
                    .parse::<u32>()?
                    == self.isolated_host_uid,
            "native UUID or allocated idmapped-root configuration changed"
        );
        Ok(())
    }

    fn location(&self, require_current_policy: bool) -> anyhow::Result<op_container::SeedLocation> {
        // Legacy human plans are selected by the configured seed policy. A
        // receipt-pinned self plan (Golden or running-root successor) is
        // selected by that private root-owned receipt instead; continuation must retain the exact same bytes even
        // when the host has since staged a newer Golden policy.
        if require_current_policy
            && self.authority()? == UpgradeAuthority::HumanSelf
            && self.release_receipt_sha256.is_none()
        {
            for (key, value) in [
                ("OP_IDENTITY_GOLDEN_SEED_NAME", self.new_seed_name.as_str()),
                (
                    "OP_IDENTITY_GOLDEN_SUBVOLUME_UUID",
                    self.new_seed_uuid.as_str(),
                ),
                ("OP_IDENTITY_POOL_FSID", self.current.pool_fsid.as_str()),
                (
                    "OP_IDENTITY_GOLDEN_METADATA_SHA256",
                    self.new_seed_metadata_sha256.as_str(),
                ),
            ] {
                ensure!(
                    std::env::var(key).ok().as_deref() == Some(value),
                    "upgrade source differs from approved {key}"
                );
            }
            ensure!(
                std::env::var("OP_IDENTITY_GOLDEN_SUBVOLUME_ID")
                    .ok()
                    .and_then(|id| id.parse::<u64>().ok())
                    == Some(self.new_seed_id),
                "upgrade seed ID differs from approved policy"
            );
        }
        Ok(op_container::SeedLocation {
            seed_name: self.new_seed_name.clone(),
            expected_seed_uuid: Some(uuid::Uuid::parse_str(&self.new_seed_uuid)?),
            expected_pool_fsid: Some(uuid::Uuid::parse_str(&self.current.pool_fsid)?),
            expected_container_uid: Some(self.isolated_host_uid),
            expected_seed_treeid: Some(self.new_seed_id),
            expected_metadata_sha256: Some(
                hex::decode(&self.new_seed_metadata_sha256)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid Golden metadata digest"))?,
            ),
            ..Default::default()
        })
    }
}

async fn read_journal(
    store: &IdentitySledStore,
    sid: &str,
) -> anyhow::Result<Option<NativeRootUpgradeJournal>> {
    let cozo = store.cozo.clone();
    let sid = sid.to_owned();
    Ok(tokio::task::spawn_blocking(move || cozo.read_native_root_upgrade(&sid)).await??)
}

async fn advance(
    store: &IdentitySledStore,
    journal: NativeRootUpgradeJournal,
    phase: &str,
    raw: Option<&JsonValue>,
    receipt: Option<&op_container::RootUpgradeReceipt>,
) -> anyhow::Result<NativeRootUpgradeJournal> {
    let cozo = store.cozo.clone();
    let phase = phase.to_owned();
    let native_after = raw
        .map(|raw| {
            IncusPlugin::instance_from_native_metadata(raw.clone())
                .and_then(|instance| serde_json::to_string(&instance).map_err(Into::into))
        })
        .transpose()?
        .unwrap_or_else(|| journal.native_after_json.clone());
    let new_uuid = receipt
        .map(|receipt| receipt.volume_uuid.clone())
        .unwrap_or_else(|| journal.new_root_uuid.clone());
    let new_id = receipt.map_or(journal.new_root_id, |receipt| receipt.volume_treeid);
    let rollback = receipt
        .map(|receipt| receipt.rollback_name.clone())
        .unwrap_or_else(|| journal.rollback_name.clone());
    Ok(tokio::task::spawn_blocking(move || {
        cozo.advance_native_root_upgrade(
            &journal,
            &phase,
            &native_after,
            &new_uuid,
            new_id,
            &rollback,
        )
    })
    .await??)
}

async fn admitted(
    engine: &NativeOwner,
    store: &IdentitySledStore,
    actor: &VerifiedIdentityActor<'_>,
    seal: &seed_provision::ProvisionSealPin,
    plan: &UpgradePlan,
    require_live_binding: bool,
) -> anyhow::Result<()> {
    let authority = plan.authority()?;
    let receipt_pinned_human = authority == UpgradeAuthority::HumanSelf
        && plan.release_receipt_sha256.is_some();
    if require_live_binding || (authority == UpgradeAuthority::HumanSelf && !receipt_pinned_human) {
        seed_provision::admit(
            engine,
            store,
            actor.actor_id,
            actor.session_id,
            actor.genesis,
            seal,
        )
        .await?;
    } else {
        // A root exchange necessarily removes the live container binding
        // between the journaled stop and restart. The already-admitted call
        // retains the lifecycle lock and caller claims; only an exact
        // receipt-pinned self plan may cross this bounded stopped interval.
        ensure!(
            (authority == UpgradeAuthority::ControlPlaneServiceSelf || receipt_pinned_human)
                && engine.caller.principal_id == actor.actor_id
                && engine.caller.session_id == actor.session_id
                && engine.caller.session_genesis == actor.genesis,
            "stopped root upgrade lost its originally admitted caller"
        );
    }
    match authority {
        UpgradeAuthority::HumanSelf => {
            ensure!(
                control_plane_chatbot_session_id().as_deref() != Some(plan.session_id.as_str())
                    && configured_chatbot_key().as_deref()
                        != Some(plan.current.wireguard_pubkey.as_str()),
                "the configured service cannot use human upgrade authority"
            );
            if require_live_binding || !receipt_pinned_human {
                native_attachment::admit_target(
                    engine,
                    store,
                    &plan.current.wireguard_pubkey,
                    op_plugins::state_plugins::identity_sled::ContainerCreationMode::AttachExistingHuman,
                    None,
                )
                .await?;
            } else {
                let revision = load_revision(store, actor.session_id).await?;
                let sled = revision_sled(&revision)?.context("human upgrade identity is absent")?;
                verify_own_binding(&engine.caller, &sled)?;
                ensure!(
                    engine.caller.sealed_identity.as_deref() == sled.sealed_id.as_deref(),
                    "stopped human upgrade caller credential changed"
                );
                seed_provision::target_key_is_registered(&sled.wireguard_pubkey).await?;
                let instance = IncusPlugin::instance_from_native_metadata(
                    plan.current.instance.clone(),
                )?;
                ensure!(
                    revision.revision == plan.current.expected_revision
                        && revision.operation_id == plan.current.expected_revision_operation_id
                        && sled.active
                        && sled.principal_kind.as_deref() == Some("human")
                        && sled.session_id == actor.session_id
                        && sled.genesis.as_deref() == Some(actor.genesis)
                        && sled.wireguard_pubkey == plan.current.wireguard_pubkey
                        && op_identity::session::derive_principal_id(&sled.wireguard_pubkey)
                            == actor.actor_id
                        && sled.instance.as_ref().is_some_and(|bound| {
                            bound.name == instance.name
                                && identity_instance_matches(&sled, &instance)
                        }),
                    "stopped human upgrade identity or native UUID changed"
                );
            }
            let _ = reread_release_receipt(plan)?;
        }
        UpgradeAuthority::ControlPlaneServiceSelf => {
            let revision = load_revision(store, actor.session_id).await?;
            let sled = revision_sled(&revision)?.context("service upgrade identity is absent")?;
            if require_live_binding {
                engine.verify_own(&sled).await?;
            } else {
                verify_own_binding(&engine.caller, &sled)?;
                ensure!(
                    engine.caller.sealed_identity.as_deref() == sled.sealed_id.as_deref(),
                    "stopped service upgrade caller credential changed"
                );
                seed_provision::target_key_is_registered(&sled.wireguard_pubkey).await?;
            }
            let instance = IncusPlugin::instance_from_native_metadata(
                plan.current.instance.clone(),
            )?;
            ensure!(
                sled.active
                    && sled.principal_kind.as_deref() == Some("service")
                    && control_plane_chatbot_session_id().as_deref()
                        == Some(sled.session_id.as_str())
                    && configured_chatbot_key().as_deref()
                        == Some(sled.wireguard_pubkey.as_str())
                    && plan.current.parent_principal_id.is_none()
                    && plan.current.creation_operation_id.is_none()
                    && plan.current.wireguard_pubkey == sled.wireguard_pubkey
                    && plan.current.session_id == sled.session_id
                    && sled.instance.as_ref().is_some_and(|bound| {
                        bound.name == instance.name
                            && instance_uuid(bound) == Some(plan.native_uuid.as_str())
                    })
                    && crate::identity_binding::configured_chatbot_instance_matches(
                        &sled,
                        &instance,
                    )
                    && identity_instance_matches(&sled, &instance),
                "native-root service upgrade is restricted to the active configured chatbot itself"
            );
            let _ = reread_release_receipt(plan)?;
        }
    }
    ensure!(
        plan.caller_principal_id == actor.actor_id
            && plan.caller_session_id == actor.session_id
            && plan.caller_genesis == actor.genesis
            && strict_identity_contract()?.schema_hash == plan.schema_hash,
        "root upgrade caller or sealed schema changed"
    );
    Ok(())
}

async fn build_receipt_plan(
    engine: &NativeOwner,
    store: &IdentitySledStore,
    actor: &VerifiedIdentityActor<'_>,
    release_receipt_sha256: &str,
) -> anyhow::Result<(UpgradePlan, String)> {
    ensure!(
        root_repair::valid_digest(release_receipt_sha256),
        "release_receipt_sha256 must be 64 lowercase hex digits"
    );
    let receipt_digest = release_receipt_sha256.to_owned();
    let receipt = tokio::task::spawn_blocking(move || {
        find_release_receipt(&receipt_digest)
    })
    .await??;
    let expected = load_revision(store, actor.session_id).await?;
    let sled = revision_sled(&expected)?.context("upgrade identity is absent")?;
    engine.verify_own(&sled).await?;
    let service_self = sled.principal_kind.as_deref() == Some("service")
        && control_plane_chatbot_session_id().as_deref() == Some(sled.session_id.as_str())
        && configured_chatbot_key().as_deref() == Some(sled.wireguard_pubkey.as_str());
    let human_self = sled.principal_kind.as_deref() == Some("human")
        && op_identity::session::derive_principal_id(&sled.wireguard_pubkey) == actor.actor_id;
    ensure!(
        sled.active
            && sled.session_id == actor.session_id
            && sled.genesis.as_deref() == Some(actor.genesis)
            && (service_self || human_self),
        "native-root upgrade requires the active same-identity human or configured chatbot caller"
    );
    let bound = sled
        .instance
        .as_ref()
        .context("own native binding is absent")?;
    let native = IncusRootRepairBackend::local();
    let (raw, etag) = native.instance(&bound.name).await?;
    native_attachment::validate_instance(&raw, &sled.session_id, &sled.wireguard_pubkey, None)?;
    let observed = IncusPlugin::instance_from_native_metadata(raw.clone())?;
    ensure!(
        !etag.is_empty()
            && identity_instance_matches(&sled, &observed)
            && clean_provision::binding_matches(
                &serde_json::to_string(bound)?,
                &serde_json::to_string(&observed)?,
            )
            && (!service_self
                || crate::identity_binding::configured_chatbot_instance_matches(&sled, &observed)),
        "own native UUID or isolation authority changed"
    );
    let native_name = bound.name.clone();
    let session_id = sled.session_id.clone();
    let storage = tokio::task::spawn_blocking(move || {
        inspect_native_storage(&native_name, &session_id)
    })
    .await??;
    ensure!(
        storage.pool_fsid == receipt.pool_fsid
            && storage.root_parent_uuid != receipt.seed_uuid,
        "release receipt belongs to another pool or the selected release already lacks its journal"
    );
    let config = raw["config"]
        .as_object()
        .context("own native config is absent")?;
    let config_text = |name: &str| {
        config
            .get(name)
            .and_then(JsonValue::as_str)
            .with_context(|| format!("own native {name} is absent"))
    };
    let idmap_current = config_text("volatile.idmap.current")?.to_owned();
    let idmap_next = config_text("volatile.idmap.next")?.to_owned();
    let idmap_last_state = config_text("volatile.last_state.idmap")?.to_owned();
    let isolated_host_uid = config_text("volatile.idmap.base")?.parse::<u32>()?;
    let native_uuid = config_text("volatile.uuid")?.to_owned();
    let plan = UpgradePlan {
        version: if service_self { 2 } else { 1 },
        session_id: sled.session_id.clone(),
        caller_principal_id: actor.actor_id.to_owned(),
        caller_session_id: actor.session_id.to_owned(),
        caller_genesis: actor.genesis.to_owned(),
        schema_hash: strict_identity_contract()?.schema_hash,
        current: native_attachment::NativePlan {
            version: 5,
            desktop_mode: None,
            creation_mode: if service_self {
                op_plugins::state_plugins::identity_sled::ContainerCreationMode::ReplaceChatbot
            } else {
                op_plugins::state_plugins::identity_sled::ContainerCreationMode::AttachExistingHuman
            },
            parent_principal_id: None,
            caller_principal_id: actor.actor_id.to_owned(),
            caller_session_id: actor.session_id.to_owned(),
            caller_genesis: actor.genesis.to_owned(),
            session_id: sled.session_id,
            wireguard_pubkey: sled.wireguard_pubkey,
            expected_revision: expected.revision,
            expected_revision_operation_id: expected.operation_id,
            creation_operation_id: None,
            instance: raw,
            instance_etag: etag,
            pool_fsid: storage.pool_fsid,
            root: storage.root,
            sled: storage.sled,
            golden_subvolume_uuid: storage.root_parent_uuid,
            // Only the current parent UUID is an authority pin. The label is
            // deliberately not used to select the replacement release.
            golden_seed_name: "@current".into(),
            golden_subvolume_id: None,
            golden_metadata_sha256: None,
        },
        native_uuid,
        new_seed_name: receipt.seed_name,
        new_seed_uuid: receipt.seed_uuid,
        new_seed_id: receipt.seed_id,
        new_seed_metadata_sha256: receipt.seed_metadata_sha256,
        isolated_host_uid,
        idmap_current,
        idmap_next,
        idmap_last_state,
        release_receipt_path: Some(receipt.path),
        release_receipt_sha256: Some(receipt.sha256),
    };
    plan.validate()?;
    let _ = reread_release_receipt(&plan)?;
    let bytes = serde_json::to_vec(&plan)?;
    ensure!(
        bytes.len() <= 32 * 1024,
        "native-root upgrade plan exceeds journal bound"
    );
    let digest = hex::encode(Sha256::digest(&bytes));
    Ok((plan, digest))
}

fn upgrade_stage<T>(stage: &'static str, result: anyhow::Result<T>) -> anyhow::Result<T> {
    result.inspect_err(|error| {
        tracing::warn!(
            stage,
            error = %format!("{error:#}"),
            "native root upgrade check failed"
        )
    })
}

async fn inspected_upgrade(
    plan: &UpgradePlan,
    journal: &NativeRootUpgradeJournal,
) -> anyhow::Result<op_container::RootUpgradeReceipt> {
    let location = plan.location(false)?;
    let name = native_attachment::native_name(&plan.current.instance)?.to_owned();
    let digest = journal.plan_sha256.clone();
    let old_uuid = uuid::Uuid::parse_str(&journal.old_root_uuid)?;
    Ok(tokio::task::spawn_blocking(move || {
        op_container::inspect_upgrade(&location, &name, &digest, old_uuid)
    })
    .await??)
}
fn verify_native(
    plan: &UpgradePlan,
    journal: &NativeRootUpgradeJournal,
    raw: &JsonValue,
) -> anyhow::Result<()> {
    plan.verify_mapping(raw)?;
    let hardened: Option<JsonValue> = if journal.hardened_native_raw_json.is_empty() {
        None
    } else {
        Some(serde_json::from_str(&journal.hardened_native_raw_json)?)
    };
    let pin = hardened.as_ref().unwrap_or(&plan.current.instance);
    ensure!(
        clean_provision::binding_matches(
            &serde_json::to_string(pin)?,
            &serde_json::to_string(raw)?
        ),
        "native authority changed outside the exact upgrade transition"
    );
    Ok(())
}

fn verify_recovery_native(
    plan: &UpgradePlan,
    journal: &NativeRootUpgradeJournal,
    raw: &JsonValue,
) -> anyhow::Result<()> {
    if journal.phase == "harden-intent" {
        plan.verify_mapping(raw)?;
        let current = serde_json::to_string(raw)?;
        ensure!(
            clean_provision::binding_matches(&journal.stopped_native_raw_json, &current)
                || op_cozo_store::native_root_policy_transition_matches(
                    &journal.stopped_native_raw_json,
                    &current,
                ),
            "native hardening outcome differs from the stored intent"
        );
        Ok(())
    } else {
        verify_native(plan, journal, raw)
    }
}

#[derive(Clone)]
struct UpgradeRecoveryBinding {
    authority: UpgradeAuthority,
    session_id: String,
    wireguard_pubkey: String,
    principal_id: String,
    genesis: String,
    sealed_id: String,
    native_name: String,
    native_uuid: String,
    plan_sha256: String,
    plan_json: String,
    receipt_sha256: String,
    expected: IdentityRevision,
}

struct UpgradeRecoveryAuthority {
    catalog_dir: PathBuf,
    state_dir: String,
    identity: crate::identity_receiver::VerifiedSid1,
    cozo: Arc<CozoGraphShuttle>,
    binding: UpgradeRecoveryBinding,
}

fn instance_uuid(instance: &op_plugins::state_plugins::incus::IncusInstance) -> Option<&str> {
    instance
        .config
        .as_ref()
        .and_then(|config| config.get("volatile.uuid"))
        .map(String::as_str)
}

fn sled_matches_recovery(
    sled: &ContainerIdentitySled,
    binding: &UpgradeRecoveryBinding,
) -> bool {
    let common = sled.active
        && sled.is_anchored()
        && sled.session_id == binding.session_id
        && sled.wireguard_pubkey == binding.wireguard_pubkey
        && sled.genesis.as_deref() == Some(binding.genesis.as_str())
        && sled.sealed_id.as_deref() == Some(binding.sealed_id.as_str())
        && op_identity::session::derive_principal_id(&sled.wireguard_pubkey)
            == binding.principal_id
        && sled.instance.as_ref().is_some_and(|instance| {
            instance.name == binding.native_name
                && instance_uuid(instance) == Some(binding.native_uuid.as_str())
                && identity_instance_matches(sled, instance)
        });
    common
        && match binding.authority {
            UpgradeAuthority::HumanSelf => sled.principal_kind.as_deref() == Some("human"),
            UpgradeAuthority::ControlPlaneServiceSelf => {
                sled.principal_kind.as_deref() == Some("service")
                    && sled.instance.as_ref().is_some_and(|instance| {
                        crate::identity_binding::configured_chatbot_instance_matches(sled, instance)
                    })
            }
        }
}

#[async_trait::async_trait]
impl CallerAuthority for UpgradeRecoveryAuthority {
    async fn revalidate(&self) -> anyhow::Result<()> {
        ensure!(
            self.identity.claims().principal_id == self.binding.principal_id
                && self.identity.claims().session_id == self.binding.session_id
                && self.identity.claims().session_genesis == self.binding.genesis
                && self.identity.claims().wireguard_pubkey == self.binding.wireguard_pubkey,
            "native-root recovery identity changed"
        );
        match self.binding.authority {
            UpgradeAuthority::HumanSelf => {
                let configured = crate::browser_login_owner::configured_root_upgrade()?;
                ensure!(
                    configured.as_ref().is_some_and(|(session, receipt)| {
                        session == &self.binding.session_id
                            && receipt == &self.binding.receipt_sha256
                    }),
                    "human native-root recovery is no longer configured"
                );
            }
            UpgradeAuthority::ControlPlaneServiceSelf => ensure!(
                configured_chatbot_key().as_deref()
                    == Some(self.binding.wireguard_pubkey.as_str())
                    && control_plane_chatbot_session_id().as_deref()
                        == Some(self.binding.session_id.as_str()),
                "configured chatbot recovery identity changed"
            ),
        }
        let catalog_dir = self.catalog_dir.clone();
        let state_dir = self.state_dir.clone();
        let cozo = self.cozo.clone();
        let binding = self.binding.clone();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            let current = cozo.read_identity_revision(&binding.session_id)?;
            ensure!(
                current == binding.expected,
                "native-root recovery identity revision changed"
            );
            let journal = cozo
                .read_native_root_upgrade(&binding.session_id)?
                .context("native-root recovery journal disappeared")?;
            ensure!(
                journal.committed_revision == 0
                    && journal.expected == binding.expected
                    && journal.plan_sha256 == binding.plan_sha256
                    && journal.plan_json == binding.plan_json,
                "native-root recovery journal changed"
            );
            let mut matching = crate::identity_receiver::committed_sessions_in(
                &catalog_dir,
                &state_dir,
            )?
            .into_iter()
            .filter(|sled| sled.session_id == binding.session_id);
            let sled = matching
                .next()
                .context("recovery identity is absent from committed identity state")?;
            let expected_sled = revision_sled(&binding.expected)?
                .context("native-root recovery identity is absent")?;
            ensure!(
                matching.next().is_none()
                    && sled_matches_recovery(&sled, &binding)
                    && serde_json::to_value(expected_sled)? == serde_json::to_value(&sled)?,
                "committed identity binding differs from the recovery journal"
            );
            Ok(())
        })
        .await??;
        crate::identity_receiver::authored_transport_wire(&self.identity).await?;
        Ok(())
    }
}

async fn recovery_caller(
    runtime: &Runtime,
    plan: &UpgradePlan,
    journal: &NativeRootUpgradeJournal,
) -> anyhow::Result<VerifiedCaller> {
    let expected = revision_sled(&journal.expected)?
        .context("native-root recovery identity is absent")?;
    let native_name = native_attachment::native_name(&plan.current.instance)?.to_owned();
    let sealed_id = expected
        .sealed_id
        .clone()
        .context("native-root recovery SID1 is absent")?;
    let binding = UpgradeRecoveryBinding {
        authority: plan.authority()?,
        session_id: plan.session_id.clone(),
        wireguard_pubkey: plan.current.wireguard_pubkey.clone(),
        principal_id: plan.caller_principal_id.clone(),
        genesis: plan.caller_genesis.clone(),
        sealed_id: sealed_id.clone(),
        native_name,
        native_uuid: plan.native_uuid.clone(),
        plan_sha256: journal.plan_sha256.clone(),
        plan_json: journal.plan_json.clone(),
        receipt_sha256: plan
            .release_receipt_sha256
            .clone()
            .context("native-root recovery receipt digest is absent")?,
        expected: journal.expected.clone(),
    };
    ensure!(
        sled_matches_recovery(&expected, &binding),
        "open upgrade is not bound to its exact committed identity"
    );
    let catalog_dir = runtime.catalog_dir().to_path_buf();
    let state_dir = projection_shm::shm_state_dir();
    let sid = binding.session_id.clone();
    let bound = tokio::task::spawn_blocking({
        let catalog_dir = catalog_dir.clone();
        let state_dir = state_dir.clone();
        move || {
            crate::identity_receiver::bound_session_for_id_in(
                &catalog_dir,
                &state_dir,
                &sid,
                now(),
            )
        }
    })
    .await??;
    let identity = crate::identity_receiver::verify_bound_registry(bound).await?;
    let authority = Arc::new(UpgradeRecoveryAuthority {
        catalog_dir,
        state_dir,
        identity: identity.clone(),
        cozo: runtime.identity_store().clone(),
        binding,
    });
    authority.revalidate().await?;
    let mut caller = VerifiedCaller::new(&identity, authority);
    caller.sealed_identity = Some(sealed_id);
    Ok(caller)
}

fn same_subvolume_pin(
    left: &native_attachment::SubvolumePin,
    right: &native_attachment::SubvolumePin,
) -> bool {
    left.id == right.id && left.uuid == right.uuid
}

async fn verify_recovery_state(
    plan: &UpgradePlan,
    journal: &NativeRootUpgradeJournal,
) -> anyhow::Result<()> {
    ensure!(
        plan.release_receipt_sha256.is_some()
            && journal.committed_revision == 0
            && journal.expected.session_id == plan.session_id
            && journal.operation_id == format!("native-upgrade-{}", journal.plan_sha256)
            && journal.plan_sha256
                == hex::encode(Sha256::digest(journal.plan_json.as_bytes()))
            && journal.plan_json == serde_json::to_string(plan)?
            && journal.old_root_uuid == plan.current.root.uuid,
        "invalid open receipt-pinned native-root upgrade journal"
    );
    let receipt = reread_release_receipt(plan)?
        .context("native-root recovery release receipt is absent")?;
    let location = plan.location(false)?;
    tokio::task::spawn_blocking(move || verify_receipted_seed_files(&receipt, &location, false))
        .await??;

    let name = native_attachment::native_name(&plan.current.instance)?.to_owned();
    let native = IncusRootRepairBackend::local();
    let (raw, _) = native.instance(&name).await?;
    match journal.phase.as_str() {
        "prepared" | "stop-intent" | "stopped" | "hardened" | "exchange-intent"
        | "exchanged" | "start-intent" | "running" | "harden-intent" => {
            verify_recovery_native(plan, journal, &raw)?;
        }
        _ => anyhow::bail!("native-root upgrade phase is not recoverable"),
    }

    let storage = tokio::task::spawn_blocking({
        let name = name.clone();
        let session = plan.session_id.clone();
        move || inspect_native_storage(&name, &session)
    })
    .await??;
    ensure!(
        storage.pool_fsid == plan.current.pool_fsid
            && same_subvolume_pin(&storage.sled, &plan.current.sled),
        "native-root recovery pool or identity sled changed"
    );
    let old_root = same_subvolume_pin(&storage.root, &plan.current.root)
        && storage.root_parent_uuid == plan.current.golden_subvolume_uuid;
    let after_exchange = matches!(
        journal.phase.as_str(),
        "exchanged" | "start-intent" | "running"
    );
    if old_root {
        ensure!(
            !after_exchange,
            "journal records an exchange but the old root remains active"
        );
    } else {
        ensure!(
            journal.phase == "exchange-intent" || after_exchange,
            "native root changed before the journaled exchange intent"
        );
        let exchanged = inspected_upgrade(plan, journal).await?;
        ensure!(
            storage.root.id == exchanged.volume_treeid
                && storage.root.uuid == exchanged.volume_uuid
                && storage.root_parent_uuid == plan.new_seed_uuid
                && (journal.phase == "exchange-intent"
                    || (journal.new_root_id == exchanged.volume_treeid
                        && journal.new_root_uuid == exchanged.volume_uuid
                        && journal.rollback_name == exchanged.rollback_name)),
            "exchanged root or preserved rollback differs from the stored plan"
        );
    }
    Ok(())
}

async fn recovery_effect_started(
    plan: &UpgradePlan,
    journal: &NativeRootUpgradeJournal,
) -> anyhow::Result<bool> {
    match journal.phase.as_str() {
        "prepared" => Ok(false),
        "stop-intent" => {
            let name = native_attachment::native_name(&plan.current.instance)?;
            let (raw, _) = IncusRootRepairBackend::local().instance(name).await?;
            match raw["status"].as_str() {
                Some("Running") => Ok(false),
                Some("Stopped") => Ok(true),
                _ => anyhow::bail!("stop-intent native state is neither running nor stopped"),
            }
        }
        _ => Ok(true),
    }
}

enum RecoveryCandidate {
    Service { session: String, key: String },
    Human { session: String, receipt: String },
}

impl RecoveryCandidate {
    fn session(&self) -> &str {
        match self {
            Self::Service { session, .. } | Self::Human { session, .. } => session,
        }
    }
}

async fn recover_candidate(
    runtime: &Runtime,
    candidate: &RecoveryCandidate,
) -> anyhow::Result<bool> {
    let session = candidate.session();
    let lifetime = Arc::new(NativeLifetime::default());
    let store = IdentitySledStore {
        cozo: runtime.identity_store().clone(),
        lifetime: lifetime.clone(),
        allow_pending_rename: false,
    };
    let Some(journal) = read_journal(&store, &session).await? else {
        return Ok(false);
    };
    if journal.phase == "identity-committed" && journal.committed_revision != 0 {
        return Ok(false);
    }
    require_published_identity(&store).await?;
    let plan: UpgradePlan = serde_json::from_str(&journal.plan_json)?;
    plan.validate()?;
    match candidate {
        RecoveryCandidate::Service { key, .. } => ensure!(
            plan.authority()? == UpgradeAuthority::ControlPlaneServiceSelf
                && plan.current.wireguard_pubkey == key.as_str(),
            "open service upgrade belongs to another configured identity"
        ),
        RecoveryCandidate::Human { receipt, .. } => ensure!(
            plan.authority()? == UpgradeAuthority::HumanSelf
                && plan.release_receipt_sha256.as_deref() == Some(receipt.as_str()),
            "open human upgrade differs from the configured login receipt"
        ),
    }
    verify_recovery_state(&plan, &journal).await?;
    if !recovery_effect_started(&plan, &journal).await? {
        // A prepared journal (or a stop intent whose native is still running)
        // has no durable effect to recover. A fresh exact login/FUSE admission
        // must resume it; startup authority cannot manufacture user intent.
        return Ok(false);
    }
    let caller = recovery_caller(runtime, &plan, &journal).await?;
    let engine = NativeOwner {
        runtime: runtime.clone(),
        caller,
        plugin: "identity_sled".into(),
        method: "upgrade_own_native_root".into(),
        operation_id: journal.operation_id.clone(),
        request_event_id: 0,
        request_event_hash: String::new(),
        resume_root_upgrade: true,
        lifetime: lifetime.clone(),
    };
    let receipt_digest = plan
        .release_receipt_sha256
        .clone()
        .context("native-root recovery receipt digest is absent")?;
    let output: UpgradeOwnNativeRootOutput = serde_json::from_value(
        upgrade(
            &engine,
            &store,
            VerifiedIdentityActor {
                actor_id: &plan.caller_principal_id,
                session_id: &plan.caller_session_id,
                genesis: &plan.caller_genesis,
            },
            UpgradeOwnNativeRootInput {
                plan_sha256: None,
                release_receipt_sha256: Some(receipt_digest.clone()),
            },
        )
        .await?,
    )?;
    ensure!(
        output.session_id == session
            && output.native_uuid == plan.native_uuid
            && output.plan_sha256 == journal.plan_sha256
            && output.release_receipt_sha256.as_deref() == Some(receipt_digest.as_str())
            && output.operation_id == journal.operation_id
            && output.committed_revision > journal.expected.revision,
        "native-root recovery completion receipt differs from the stored journal"
    );
    require_published_identity(&store).await?;
    Ok(true)
}

/// Continue only already-open, receipt-pinned self-upgrade journals selected
/// by the configured chatbot binding or the exact login-upgrade setting. The
/// actor is reconstructed from committed SID1 state; no stopped mount, host
/// identity, target selector, or new plan participates in recovery.
pub(super) async fn recover_startup(runtime: &Runtime) -> anyhow::Result<bool> {
    let mut candidates = Vec::with_capacity(2);
    match (configured_chatbot_key(), control_plane_chatbot_session_id()) {
        (Some(key), Some(session)) => {
            ensure!(
                op_identity::session::derive_session_id(&key) == session,
                "configured chatbot recovery session/key mismatch"
            );
            candidates.push(RecoveryCandidate::Service { session, key });
        }
        (None, None) => {}
        _ => anyhow::bail!("configured chatbot recovery binding is incomplete"),
    }
    if let Some((session, receipt)) = crate::browser_login_owner::configured_root_upgrade()? {
        ensure!(
            candidates
                .iter()
                .all(|candidate| candidate.session() != session.as_str()),
            "login and service recovery select the same session"
        );
        candidates.push(RecoveryCandidate::Human { session, receipt });
    }
    let mut recovered = false;
    for candidate in &candidates {
        recovered |= recover_candidate(runtime, candidate).await?;
    }
    Ok(recovered)
}

pub(super) async fn upgrade(
    engine: &NativeOwner,
    store: &IdentitySledStore,
    actor: VerifiedIdentityActor<'_>,
    input: UpgradeOwnNativeRootInput,
) -> anyhow::Result<JsonValue> {
    ensure!(
        input.plan_sha256.is_some() ^ input.release_receipt_sha256.is_some(),
        "supply exactly one human plan digest or own-identity release receipt digest"
    );
    let sid = actor.session_id.to_owned();
    engine.retain(store.lifecycle_lock(&sid).await.lock_owned().await);
    let seal = seed_provision::capture_method_seal("upgrade_own_native_root")?;
    let previous = read_journal(store, &sid).await?;
    let (plan, digest) = if let Some(plan_digest) = input.plan_sha256 {
        ensure!(
            root_repair::valid_digest(&plan_digest),
            "invalid own-root upgrade plan digest"
        );
        let read_sid = sid.clone();
        let read_digest = plan_digest.clone();
        let bytes = tokio::task::spawn_blocking(move || {
            root_repair::trusted_plan_bytes_at(
                Path::new(LEGACY_PLAN_DIR),
                &read_sid,
                &read_digest,
                0,
            )
        })
        .await??;
        let plan: UpgradePlan = upgrade_stage(
            "decode plan",
            serde_json::from_slice(&bytes).map_err(Into::into),
        )?;
        ensure!(
            plan.authority()? == UpgradeAuthority::HumanSelf,
            "configured service upgrades must select a release receipt"
        );
        (plan, plan_digest)
    } else {
        let receipt_digest = input
            .release_receipt_sha256
            .as_deref()
            .context("own-identity release receipt digest absent")?;
        let retained = previous
            .as_ref()
            .map(|journal| -> anyhow::Result<Option<(UpgradePlan, String)>> {
                let plan: UpgradePlan = serde_json::from_str(&journal.plan_json)?;
                plan.authority()?;
                if plan.release_receipt_sha256.as_deref() == Some(receipt_digest) {
                    ensure!(
                        journal.plan_sha256
                            == hex::encode(Sha256::digest(journal.plan_json.as_bytes())),
                        "retained receipt-pinned upgrade plan digest changed"
                    );
                    return Ok(Some((plan, journal.plan_sha256.clone())));
                }
                ensure!(
                    journal.committed_revision != 0,
                    "another native-root upgrade remains unresolved"
                );
                Ok(None)
            })
            .transpose()?
            .flatten();
        match retained {
            Some(retained) => retained,
            None => upgrade_stage(
                "build receipt plan",
                build_receipt_plan(engine, store, &actor, receipt_digest).await,
            )?,
        }
    };
    upgrade_stage("validate plan", plan.validate())?;
    let operation = format!("native-upgrade-{digest}");
    let replayed = previous
        .as_ref()
        .is_some_and(|journal| journal.operation_id == operation);
    if let Some(receipt) = upgrade_stage("validate release receipt", reread_release_receipt(&plan))? {
        ensure!(
            !matches!(receipt.kind, ReceiptKind::GuestRuntimeSuccessor { .. })
                || input.release_receipt_sha256.is_some(),
            "guest runtime upgrades require the explicit successor receipt"
        );
        let location = plan.location(false)?;
        upgrade_stage(
            "verify receipted guest bytes",
            tokio::task::spawn_blocking(move || {
                verify_receipted_seed_files(&receipt, &location, !replayed)
            })
            .await?,
        )?;
    }
    upgrade_stage(
        "admit caller",
        admitted(engine, store, &actor, &seal, &plan, true).await,
    )?;
    upgrade_stage(
        "check identity publication",
        preflight_native_identity_effect().await,
    )?;
    let live_receipt_replay = replayed
        && plan.release_receipt_sha256.is_some()
        && !engine.resume_root_upgrade;
    let mut journal = if let Some(journal) =
        previous.filter(|journal| journal.operation_id == operation)
    {
        ensure!(
            journal.plan_sha256 == digest && journal.plan_json == serde_json::to_string(&plan)?,
            "upgrade replay plan changed"
        );
        journal
    } else {
        let expected = load_revision(store, &sid).await?;
        ensure!(
            expected.revision == plan.current.expected_revision
                && expected.operation_id == plan.current.expected_revision_operation_id,
            "upgrade identity revision changed"
        );
        let old = revision_sled(&expected)?.context("upgrade identity absent")?;
        engine.verify_own(&old).await?;
        let (guard, native) = upgrade_stage(
            "verify current root",
            native_attachment::proof(store, &plan.current, true).await,
        )?;
        engine.retain(guard);
        ensure!(
            old.instance.as_ref().is_some_and(
                |bound| identity_instance_matches(&old, &native) && bound.name == native.name
            ),
            "upgrade target is not its committed native UUID"
        );
        let location = upgrade_stage("check approved seed", plan.location(true))?;
        upgrade_stage(
            "inspect approved seed",
            tokio::task::spawn_blocking(move || op_container::inspect_seed(&location)).await?,
        )?;
        let cozo = store.cozo.clone();
        let new_journal = NativeRootUpgradeJournal {
            operation_id: operation.clone(),
            plan_sha256: digest.clone(),
            plan_json: serde_json::to_string(&plan)?,
            expected,
            phase: "prepared".into(),
            native_before_json: serde_json::to_string(&native)?,
            native_after_json: String::new(),
            stopped_native_raw_json: String::new(),
            stopped_native_etag: String::new(),
            hardened_native_raw_json: String::new(),
            old_root_uuid: plan.current.root.uuid.clone(),
            new_root_uuid: String::new(),
            new_root_id: 0,
            rollback_name: String::new(),
            committed_revision: 0,
        };
        upgrade_stage(
            "open upgrade journal",
            tokio::task::spawn_blocking(move || cozo.begin_native_root_upgrade(new_journal))
                .await?
                .map_err(Into::into),
        )?
    };
    let native = IncusRootRepairBackend::local();
    let name = native_attachment::native_name(&plan.current.instance)?.to_owned();
    if journal.phase == "identity-committed" {
        inspected_upgrade(&plan, &journal).await?;
        require_published_identity(store).await?;
        return output(&plan, &journal, true);
    }
    ensure!(
        load_revision(store, &sid).await? == journal.expected,
        "upgrade identity was revoked or changed"
    );
    if engine.resume_root_upgrade
        && matches!(
            journal.phase.as_str(),
            "stopped" | "harden-intent" | "hardened" | "exchange-intent" | "exchanged"
        )
    {
        admitted(engine, store, &actor, &seal, &plan, false).await?;
        let (before, _) = native.instance(&name).await?;
        verify_recovery_native(&plan, &journal, &before)?;
        if before["status"] == "Running" {
            // An independent owner may have restored availability after the
            // bridge died. The stored self-upgrade journal is the only authority
            // to park that same UUID again before reconciliation.
            store.mark_effect();
            let result = IncusPlugin::set_bound_identity_session_power_state(
                &sid,
                &name,
                IdentitySessionPowerState::Stopped,
            )
            .await;
            let (after, _) = native.instance(&name).await?;
            verify_recovery_native(&plan, &journal, &after)?;
            ensure!(
                after["status"] == "Stopped",
                "native-root recovery could not restore the journaled stopped state"
            );
            result?;
        }
        let (stopped, _) = native.instance(&name).await?;
        verify_recovery_native(&plan, &journal, &stopped)?;
        ensure!(
            stopped["status"] == "Stopped",
            "native-root recovery requires the journaled stopped native UUID"
        );
    }
    let fresh_stop = journal.phase == "prepared";
    if fresh_stop {
        journal = advance(store, journal, "stop-intent", None, None).await?;
    }
    if journal.phase == "stop-intent" {
        admitted(engine, store, &actor, &seal, &plan, true).await?;
        let (before, _) = native.instance(&name).await?;
        verify_native(&plan, &journal, &before)?;
        if before["status"] == "Running" {
            ensure!(
                fresh_stop || engine.resume_root_upgrade || live_receipt_replay,
                "unknown stop outcome: reconcile original operation without repeating native stop"
            );
            store.mark_effect();
            let result = IncusPlugin::set_bound_identity_session_power_state(
                &sid,
                &name,
                IdentitySessionPowerState::Stopped,
            )
            .await;
            let (after, _) = native.instance(&name).await?;
            verify_native(&plan, &journal, &after)?;
            ensure!(
                after["status"] == "Stopped",
                "native stop did not produce stopped readback"
            );
            result?;
        }
        let (stopped, _) = native.instance(&name).await?;
        verify_native(&plan, &journal, &stopped)?;
        ensure!(
            stopped["status"] == "Stopped",
            "native guest is not stopped"
        );
        journal = advance(store, journal, "stopped", Some(&stopped), None).await?;
    }
    let fresh_hardening = journal.phase == "stopped";
    if fresh_hardening {
        admitted(engine, store, &actor, &seal, &plan, false).await?;
        let (stopped, etag) = native.instance(&name).await?;
        verify_native(&plan, &journal, &stopped)?;
        ensure!(
            stopped["status"] == "Stopped",
            "hardening requires the same stopped native guest"
        );
        let cozo = store.cozo.clone();
        let expected = journal.clone();
        let raw = serde_json::to_string(&stopped)?;
        journal = tokio::task::spawn_blocking(move || {
            cozo.record_native_root_hardening(&expected, "harden-intent", &raw, &etag)
        })
        .await??;
    }
    if journal.phase == "harden-intent" {
        admitted(engine, store, &actor, &seal, &plan, false).await?;
        let (before, etag) = native.instance(&name).await?;
        plan.verify_mapping(&before)?;
        ensure!(
            before["status"] == "Stopped",
            "native guest started during hardening"
        );
        let old: JsonValue = serde_json::from_str(&journal.stopped_native_raw_json)?;
        let already_hardened = op_cozo_store::native_root_policy_transition_matches(
            &journal.stopped_native_raw_json,
            &serde_json::to_string(&before)?,
        );
        if !already_hardened {
            ensure!(
                (fresh_hardening || engine.resume_root_upgrade)
                    && before == old
                    && etag == journal.stopped_native_etag,
                "unknown hardening outcome: reconcile exact old/new policy without repeating PATCH"
            );
            store.mark_effect();
            let effect = native
                .harden_stopped_identity(&name, &plan.native_uuid, &old, &etag)
                .await;
            let (after, _) = native.instance(&name).await?;
            plan.verify_mapping(&after)?;
            ensure!(
                op_cozo_store::native_root_policy_transition_matches(
                    &journal.stopped_native_raw_json,
                    &serde_json::to_string(&after)?
                ),
                "native hardening readback changed unrelated authority"
            );
            effect?;
        }
        let (hardened, _) = native.instance(&name).await?;
        plan.verify_mapping(&hardened)?;
        let cozo = store.cozo.clone();
        let expected = journal.clone();
        let raw = serde_json::to_string(&hardened)?;
        journal = tokio::task::spawn_blocking(move || {
            cozo.record_native_root_hardening(&expected, "hardened", &raw, "")
        })
        .await??;
    }
    if journal.phase == "hardened" {
        journal = advance(store, journal, "exchange-intent", None, None).await?;
    }
    if journal.phase == "exchange-intent" {
        admitted(engine, store, &actor, &seal, &plan, false).await?;
        let (stopped, _) = native.instance(&name).await?;
        verify_native(&plan, &journal, &stopped)?;
        ensure!(
            stopped["status"] == "Stopped",
            "root exchange requires the same stopped native UUID"
        );
        let location = plan.location(true)?;
        let target = name.clone();
        let operation_digest = digest.to_owned();
        let old_uuid = uuid::Uuid::parse_str(&journal.old_root_uuid)?;
        store.mark_effect();
        let receipt = tokio::task::spawn_blocking(move || {
            op_container::upgrade_from_seed(&location, &target, &operation_digest, old_uuid)
        })
        .await??;
        let (after, _) = native.instance(&name).await?;
        verify_native(&plan, &journal, &after)?;
        ensure!(
            after["status"] == "Stopped",
            "native guest started during root exchange"
        );
        journal = advance(store, journal, "exchanged", Some(&after), Some(&receipt)).await?;
    }
    let fresh_start = journal.phase == "exchanged";
    if fresh_start {
        inspected_upgrade(&plan, &journal).await?;
        journal = advance(store, journal, "start-intent", None, None).await?;
    }
    if journal.phase == "start-intent" {
        admitted(engine, store, &actor, &seal, &plan, false).await?;
        inspected_upgrade(&plan, &journal).await?;
        let (before, _) = native.instance(&name).await?;
        verify_native(&plan, &journal, &before)?;
        if before["status"] == "Stopped" {
            ensure!(
                fresh_start || engine.resume_root_upgrade,
                "unknown start outcome: reconcile original operation without repeating native start"
            );
            // Incus retains its existing current/next map and last_state=[];
            // rootfs remains uid0 under its already-established idmapped mount.
            // Neither the shared seed nor the private snapshot is chowned here.
            store.mark_effect();
            let result = IncusPlugin::set_bound_identity_session_power_state(
                &sid,
                &name,
                IdentitySessionPowerState::Running,
            )
            .await;
            let (after, _) = native.instance(&name).await?;
            verify_native(&plan, &journal, &after)?;
            ensure!(
                after["status"] == "Running",
                "upgraded native guest did not start"
            );
            result?;
        }
        let (running, _) = native.instance(&name).await?;
        verify_native(&plan, &journal, &running)?;
        ensure!(
            running["status"] == "Running" && native.instance_init_pid(&name).await? > 0,
            "native running/init-PID proof absent"
        );
        inspected_upgrade(&plan, &journal).await?;
        journal = advance(store, journal, "running", Some(&running), None).await?;
    }
    ensure!(
        journal.phase == "running",
        "root upgrade phase is unresolved"
    );
    admitted(engine, store, &actor, &seal, &plan, false).await?;
    let (running, _) = native.instance(&name).await?;
    verify_native(&plan, &journal, &running)?;
    ensure!(
        running["status"] == "Running",
        "native power changed before upgrade commit"
    );
    inspected_upgrade(&plan, &journal).await?;
    let mut record = journal
        .expected
        .record
        .clone()
        .context("upgrade original identity absent")?;
    // The live binding was verified above. Commit the journaled text itself:
    // config is an unordered map, so a second serialization never matches it.
    record.instance_json = journal.native_after_json.clone();
    record.active = true;
    let cozo = store.cozo.clone();
    let committing = journal.clone();
    let commit_sid = sid.clone();
    let commit_operation = operation.clone();
    let publication = engine
        .commit_retained_root_upgrade_intent(operation, move |_| {
            let result = cozo.apply_identity_intent(
                &commit_sid,
                &commit_operation,
                IdentityIntent::UpgradeNativeRoot {
                    journal: Box::new(committing),
                    record,
                },
            )?;
            let state = cozo.read_identity_recovery_state(MAX_EVENTS_IN_STATE)?;
            Ok((
                Some(state_value(&state)?),
                DurableResult {
                    value: result.current.revision,
                    replayed: result.replayed,
                },
            ))
        })
        .await?;
    journal.committed_revision = publication_value(publication)?;
    output(&plan, &journal, replayed)
}

fn output(
    plan: &UpgradePlan,
    journal: &NativeRootUpgradeJournal,
    replayed: bool,
) -> anyhow::Result<JsonValue> {
    Ok(serde_json::to_value(UpgradeOwnNativeRootOutput {
        session_id: plan.session_id.clone(),
        native_uuid: plan.native_uuid.clone(),
        plan_sha256: journal.plan_sha256.clone(),
        release_receipt_sha256: plan.release_receipt_sha256.clone(),
        operation_id: journal.operation_id.clone(),
        old_root_uuid: journal.old_root_uuid.clone(),
        new_root_uuid: journal.new_root_uuid.clone(),
        rollback_name: journal.rollback_name.clone(),
        committed_revision: journal.committed_revision,
        replayed,
    })?)
}

/// A stopped, externally exchanged distro root has a different parent from
/// the last bridge exchange. Require a private, session-specific reconciliation
/// record AND both retained roots. Never derive approval from the live root.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DistroReconciliation {
    session_id: String,
    native_uuid: String,
    previous_plan_sha256: String,
    bus_sha256: String,
    exchange_sha256: String,
    seed_uuid: String,
    root: native_attachment::SubvolumePin,
}

fn distro_reconciliation(sid: &str) -> anyhow::Result<Option<DistroReconciliation>> {
    ensure!(uuid::Uuid::parse_str(sid)?.to_string() == sid, "invalid reconciliation session");
    let path = Path::new(RELEASE_RECEIPT_ROOT).join(format!("distro-{sid}")).join("receipt.json");
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        result => { result?; }
    }
    let record: DistroReconciliation = serde_json::from_slice(&trusted_release_receipt_bytes(&path)?)?;
    ensure!(record.session_id == sid && root_repair::valid_digest(&record.bus_sha256)
        && root_repair::valid_digest(&record.exchange_sha256), "invalid distro reconciliation pins");
    Ok(Some(record))
}

pub(super) fn execution_root(journal: &NativeRootUpgradeJournal) -> anyhow::Result<String> {
    if let Some(record) = distro_reconciliation(&journal.expected.session_id)?
        && record.previous_plan_sha256 == journal.plan_sha256
    {
        return Ok(record.root.uuid);
    }
    Ok(journal.new_root_uuid.clone())
}

fn prove_distro_exchange(
    plan: &UpgradePlan,
    journal: &NativeRootUpgradeJournal,
    record: &DistroReconciliation,
) -> anyhow::Result<String> {
    let name = native_attachment::native_name(&plan.current.instance)?;
    ensure!(plan.authority()? == UpgradeAuthority::HumanSelf && plan.native_uuid == record.native_uuid
        && plan.session_id == record.session_id && plan.current.session_id == record.session_id
        && journal.plan_sha256 == record.previous_plan_sha256
        && journal.old_root_uuid == plan.current.root.uuid
        && journal.rollback_name == format!(".{name}.upgrade-{}", journal.plan_sha256)
        && root_repair::valid_digest(&journal.plan_sha256),
        "distro exchange identity or predecessor differs");
    let bus = Path::new(RELEASE_RECEIPT_ROOT).join(format!("guest-bus-{}", record.bus_sha256));
    let before = private_release_member(&bus.join("before.json"))?;
    let prior: JsonValue = serde_json::from_slice(&before)?;
    ensure!(hex::encode(Sha256::digest(&before)) == record.bus_sha256
        && std::str::from_utf8(&private_release_member(&bus.join("complete"))?)?.trim() == record.bus_sha256
        && prior["name"] == name && prior["session"] == plan.session_id
        && prior["native_uuid"] == plan.native_uuid && prior["root_uuid"] == journal.new_root_uuid
        && prior["new"] == "plugins-bus-v1" && prior["old"] == plan.current.instance["devices"]["lungs"],
        "guest bus cutover receipt differs");
    let old = plan.location(false)?;
    op_container::inspect_seed(&old).context("previous image proof")?;
    let pool = open_absolute_directory(Path::new("/var/lib/incus/storage-pools/3tched-pool"))?;
    let containers = open_child_directory(&pool, "containers")?;
    let fsid = btrfs_fsid(&pool)?;
    ensure!(uuid::Uuid::from_bytes(fsid).to_string() == plan.current.pool_fsid
        && std::env::var("OP_IDENTITY_POOL_FSID")? == plan.current.pool_fsid, "distro pool changed");
    for (path, id, uuid, parent) in [
        (journal.rollback_name.clone(), plan.current.root.id, &journal.old_root_uuid, &plan.current.golden_subvolume_uuid),
        (format!(".{name}.upgrade-{}", record.exchange_sha256), journal.new_root_id, &journal.new_root_uuid, &plan.new_seed_uuid),
    ] {
        let volume = open_child_directory(&containers, &path)?;
        let (pin, ancestor) = btrfs_subvolume_pin(&volume, false)?;
        ensure!(pin.id == id && pin.uuid == *uuid && btrfs_fsid(&volume)? == fsid
            && uuid::Uuid::from_bytes(ancestor).to_string() == *parent, "retained root differs");
    }
    let mut image = old;
    image.seed_name = std::env::var("OP_IDENTITY_DISTRO_SEED_NAME")?;
    image.expected_seed_uuid = Some(std::env::var("OP_IDENTITY_DISTRO_SUBVOLUME_UUID")?.parse()?);
    image.expected_seed_treeid = Some(std::env::var("OP_IDENTITY_DISTRO_SUBVOLUME_ID")?.parse()?);
    let mut metadata = [0; 32];
    hex::decode_to_slice(std::env::var("OP_IDENTITY_DISTRO_METADATA_SHA256")?, &mut metadata)?;
    image.expected_metadata_sha256 = Some(metadata);
    ensure!(op_container::inspect_distro(&image).context("distro image proof")? == record.seed_uuid,
        "distro image changed");
    let active = op_container::inspect_upgrade(&image, name, &record.exchange_sha256,
        uuid::Uuid::parse_str(&journal.new_root_uuid)?).context("active exchange proof")?;
    ensure!(active.volume_uuid == record.root.uuid && active.volume_treeid == record.root.id,
        "distro root differs");
    Ok(image.seed_name)
}

pub(super) async fn guard_start(
    store: &IdentitySledStore,
    revision: &IdentityRevision,
    sled: &ContainerIdentitySled,
) -> anyhow::Result<Option<clean_provision::CleanRootGuard>> {
    let Some(journal) = read_journal(store, &sled.session_id).await.context("read committed upgrade")? else {
        return Ok(None);
    };
    ensure!(
        journal.phase == "identity-committed"
            && journal.committed_revision != 0
            && revision.revision >= journal.committed_revision,
        "native root upgrade remains unresolved"
    );
    let mut plan: UpgradePlan = serde_json::from_str(&journal.plan_json).context("decode committed plan")?;
    let record = distro_reconciliation(&sled.session_id).context("read distro selection")?;
    let mut hardened = serde_json::from_str(&journal.hardened_native_raw_json)?;
    // The distro receipt pins the predecessor upgrade that was current when the
    // external distro root was exchanged. A later committed native-root upgrade
    // replaces that journal, so start/exec must prove the current upgrade.
    if let Some(record) = record.filter(|record| record.previous_plan_sha256 == journal.plan_sha256) {
        ensure!(sled.principal_kind.as_deref() == Some("human")
            && plan.current.wireguard_pubkey == sled.wireguard_pubkey, "distro owner differs");
        let old = plan.clone();
        let previous = journal.clone();
        let proof = tokio::task::spawn_blocking(move || {
            let seed = prove_distro_exchange(&old, &previous, &record)?;
            Ok::<_, anyhow::Error>((record, seed))
        }).await?.inspect_err(|error| {
            let stage = match error.to_string().as_str() {
                "previous image proof" => "previous image",
                "guest bus cutover receipt differs" => "guest bus cutover",
                "retained root differs" => "retained ancestry",
                "distro image proof" => "distro image",
                "active exchange proof" => "active exchange",
                "distro exchange identity or predecessor differs" => "previous exchange",
                _ => "selection",
            };
            tracing::warn!(stage, "distro exchange verification refused");
        })?;
        op_cozo_store::project_human_bus_cutover(&mut plan.current.instance, &sled.session_id)
            .context("original guest bus layout differs")?;
        op_cozo_store::project_human_bus_cutover(&mut hardened, &sled.session_id)
            .context("hardened guest bus layout differs")?;
        plan.validate().context("projected plan invalid")?;
        reread_release_receipt(&plan).context("previous release receipt invalid")?;
        plan.current.root = proof.0.root;
        plan.current.golden_subvolume_uuid = proof.0.seed_uuid;
        plan.current.golden_seed_name = proof.1;
    } else {
        plan.validate().context("committed plan invalid")?;
        reread_release_receipt(&plan).context("upgrade release receipt invalid")?;
        inspected_upgrade(&plan, &journal).await.context("committed root inspection failed")?;
        plan.current.root.uuid = journal.new_root_uuid;
        plan.current.root.id = journal.new_root_id;
        plan.current.golden_subvolume_uuid = plan.new_seed_uuid;
        plan.current.golden_seed_name = plan.new_seed_name;
    }
    let mut current = plan.current.clone();
    current.instance = hardened;
    let (guard, native) = native_attachment::proof(store, &current, false).await
        .context("upgraded native attachment proof failed")?;
    ensure!(
        identity_instance_matches(sled, &native),
        "upgraded native binding no longer matches identity"
    );
    Ok(Some(clean_provision::CleanRootGuard {
        should_start: root_repair::decide_seeded_native_start(sled.active, &native.status)?,
        _storage: guard,
    }))
}

#[cfg(test)]
mod tests {
    fn running_root_receipt() -> serde_json::Value {
        serde_json::json!({
            "version": 1, "phase": "staged", "kind": "running-root-successor",
            "instance": "Gnoppix",
            "source_root_uuid": "75523d06-4cb2-af48-8b3b-7af2d507b7f4",
            "snapshot_at": "2026-12-17T12:00:00Z", "crash_consistent": true,
            "seed": "/var/lib/incus/storage-pools/3tched-pool/images/@gnoppix-successor-20261217",
            "seed_id": 400,
            "seed_uuid": "11111111-2222-4333-8444-555555555555",
            "seed_metadata_sha256": "c".repeat(64),
            "pool_fsid": "b6a13d79-ed2d-4057-8d0c-252fb7947f94",
            "seed_location": {
                "incus_dir": "/var/lib/incus", "pool": "3tched-pool", "seed_dir": "images",
                "seed_name": "@gnoppix-successor-20261217"
            },
            "source_commit": "a".repeat(40),
            "changed": {
                "/usr/local/libexec/op-dbus/op-guest-backend":
                    { "from_sha256": "d".repeat(64), "sha256": "e".repeat(64) }
            },
            "removed": ["backup.yaml", "credentials (empty)"]
        })
    }

    fn parse(value: &serde_json::Value) -> anyhow::Result<super::ReleaseReceiptPins> {
        use sha2::Digest as _;
        let bytes = serde_json::to_vec(value).unwrap();
        let digest = hex::encode(sha2::Sha256::digest(&bytes));
        super::parse_release_receipt(
            std::path::Path::new("/var/lib/opdbus-release/gnoppix/receipt.json"),
            &digest,
            &bytes,
        )
    }

    #[test]
    fn running_root_receipt_pins_its_seed_runner_guest_and_source_root() {
        let pins = parse(&running_root_receipt()).unwrap();
        assert_eq!(pins.seed_name, "@gnoppix-successor-20261217");
        assert_eq!(pins.seed_id, 400);
        assert_eq!(
            pins.binaries,
            vec![(super::GUEST_RUNNER_PATH.to_owned(), "e".repeat(64))]
        );
        assert_eq!(
            pins.kind,
            super::ReceiptKind::RunningRootSuccessor {
                instance: "Gnoppix".into(),
                source_root_uuid: "75523d06-4cb2-af48-8b3b-7af2d507b7f4".into(),
            }
        );
    }

    #[test]
    fn running_root_receipt_rejects_golden_names_extra_changes_and_other_kinds() {
        let mut golden = running_root_receipt();
        golden["seed_location"]["seed_name"] = "@golden-500".into();
        golden["seed"] = "/var/lib/incus/storage-pools/3tched-pool/images/@golden-500".into();
        assert!(parse(&golden).is_err());

        let mut extra = running_root_receipt();
        extra["changed"]["/usr/local/bin/op-identity-accept"] =
            serde_json::json!({ "sha256": "f".repeat(64) });
        assert!(parse(&extra).is_err());

        let mut unstaged = running_root_receipt();
        unstaged["phase"] = "snapshotted".into();
        assert!(parse(&unstaged).is_err());

        let mut same_root = running_root_receipt();
        same_root["seed_uuid"] = "75523d06-4cb2-af48-8b3b-7af2d507b7f4".into();
        assert!(parse(&same_root).is_err());

        let mut unknown = running_root_receipt();
        unknown["kind"] = "other".into();
        assert!(parse(&unknown).is_err());

        let mut digest = running_root_receipt();
        digest["seed_metadata_sha256"] = "C".repeat(64).into();
        assert!(parse(&digest).is_err());
    }

    #[test]
    fn native_idmap_requires_exact_isolated_uid_and_gid_ranges() {
        let mapping = r#"[{"Isuid":true,"Isgid":false,"Hostid":1196608,"Nsid":0,"Maprange":65536},{"Isuid":false,"Isgid":true,"Hostid":1196608,"Nsid":0,"Maprange":65536}]"#;
        assert!(super::validate_idmap(mapping, 1196608).is_ok());
        assert!(super::validate_idmap(mapping, 0).is_err());
        assert!(super::validate_idmap(mapping, 1196609).is_err());
        assert!(super::validate_idmap(&mapping.replace("65536", "1"), 1196608).is_err());
        assert!(
            super::validate_idmap(
                &mapping.replace("\"Isgid\":true", "\"Isgid\":false"),
                1196608
            )
            .is_err()
        );
    }
}
