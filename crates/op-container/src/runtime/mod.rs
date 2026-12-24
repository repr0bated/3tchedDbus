//! A release is selected by an explicit root-owned approval, never by directory
//! order. Reconciliation checks the recorded immutable version, not today's choice.
mod files;
mod inventory;
mod layout;

use self::files::*;
use self::inventory::Inventory;
use crate::btrfs::{self, SUBVOL_RDONLY, SUBVOL_ROOT_INO};
use crate::{SeedLocation, inspect_container, inspect_seed};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use uuid::Uuid;

pub const POOL_FSID: &str = "af3c13af-6a50-4b36-8651-f039772dd970";
const PAYLOADS: &str = "/var/lib/incus/storage-pools/3tched-pool/guest-payloads";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestRuntimePin {
    pub payload: String,
    pub manifest_sha256: String,
    pub source_uuid: String,
    pub received_id: String,
    pub payload_uuid: String,
    pub pool_fsid: String,
    pub payload_generation: String,
    pub inventory_sha256: String,
}

#[derive(Deserialize)]
struct Approval {
    phase: String,
    finished_at: String,
    required_libraries: Vec<String>,
    required_glibc: String,
    #[serde(flatten)]
    pin: GuestRuntimePin,
}

#[derive(Deserialize)]
struct Receipt {
    phase: String,
    finished_at: String,
    payload: String,
    manifest_sha256: String,
    source_uuid: String,
    received_id: String,
}

#[derive(Deserialize)]
struct Manifest {
    version: u32,
    init: String,
    source_commit: String,
    execution_sha256: String,
    seal_sha256: String,
    catalog_manifest_sha256: String,
    ui_tree_sha256: String,
    nextdns_archive_sha256: String,
    tree_sha256: String,
}

fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn pool(location: &SeedLocation) -> Result<File> {
    ensure!(location.incus_dir == std::path::Path::new("/var/lib/incus")
        && location.pool == "3tched-pool"
        && location.expected_pool_fsid == Some(Uuid::parse_str(POOL_FSID)?), "native pool pin required");
    let pools = btrfs::open_absolute_dir(&location.incus_dir.join("storage-pools"))?;
    let pool = btrfs::open_dir(&pools, location.pool.as_bytes())?.context("pool missing")?;
    ensure!(pool.metadata()?.ino() == SUBVOL_ROOT_INO
        && btrfs::mount_id(&pool)? != btrfs::mount_id(&pools)?
        && Uuid::from_bytes(btrfs::fsid(&pool)?).to_string() == POOL_FSID,
        "not the approved native Btrfs mount");
    Ok(pool)
}

fn native_pool() -> Result<File> {
    pool(&SeedLocation { expected_pool_fsid: Some(Uuid::parse_str(POOL_FSID)?), ..Default::default() })
}

fn private_dir(parent: &File, name: &str) -> Result<File> {
    let dir = directory(parent, name)?;
    let meta = dir.metadata()?;
    ensure!(meta.gid() == 0 && meta.mode() & 0o7777 == 0o700, "unprotected {name}");
    Ok(dir)
}

fn subvolume(parent: &File, name: &str, readonly: bool) -> Result<(File, btrfs::SubvolumeInfo)> {
    ensure!(!name.contains('/') && !matches!(name, "" | "." | ".."), "unsafe volume name");
    let fd = btrfs::open_dir(parent, name.as_bytes())?.context("subvolume absent")?;
    let info = btrfs::subvolume_info(&fd)?;
    ensure!(fd.metadata()?.ino() == SUBVOL_ROOT_INO
        && btrfs::mount_id(&fd)? == btrfs::mount_id(parent)?
        && btrfs::fsid(&fd)? == btrfs::fsid(parent)?
        && info.name == name.as_bytes() && info.parent_id == btrfs::subvolume_info(parent)?.treeid
        && (info.flags & SUBVOL_RDONLY != 0) == readonly, "incorrect volume or readonly state: {name}");
    Ok((fd, info))
}

fn selection(pool: &File) -> Result<Approval> {
    let versions = private_dir(pool, "guest-payloads")?;
    approval_file(file(&versions, "current.json")?)
}

fn approval_file(input: File) -> Result<Approval> {
    let meta = input.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1 && meta.uid() == 0 && meta.gid() == 0
            && meta.mode() & 0o7777 == 0o600 && meta.len() <= 65536,
        "expected a private, root-owned runtime approval"
    );
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    input.take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == meta.len(), "runtime approval changed while reading");
    let approval: Approval = serde_json::from_slice(&bytes)?;
    ensure!(approval.phase == "received" && !approval.finished_at.is_empty()
        && !approval.required_libraries.is_empty() && approval.required_glibc.starts_with("GLIBC_"),
        "incomplete runtime approval");
    Ok(approval)
}

fn version_for(path: &str) -> Result<&str> {
    path.strip_prefix(PAYLOADS).and_then(|s| s.strip_prefix('/'))
        .and_then(|s| s.strip_suffix("/payload")).filter(|v| is_hex(v, 16))
        .context("noncanonical payload location")
}

fn received(pool: &File, version: &str, expected: &str) -> Result<(GuestRuntimePin, Inventory)> {
    ensure!(is_hex(version, 16) && is_hex(expected, 64), "invalid runtime version or manifest pin");
    let versions = private_dir(pool, "guest-payloads")?;
    let dir = private_dir(&versions, version)?;
    let receipt: Receipt = serde_json::from_slice(&read(&dir, "receipt.json", 65536)?)?;
    let (volume, info) = subvolume(&dir, "payload", true)?;
    ensure!(receipt.phase == "received" && !receipt.finished_at.is_empty()
        && receipt.payload == format!("{PAYLOADS}/{version}/payload")
        && receipt.manifest_sha256 == expected && receipt.received_id == info.treeid.to_string()
        && info.received_uuid != [0; 16] && receipt.source_uuid == Uuid::from_bytes(info.received_uuid).to_string(),
        "immutable receive receipt mismatch");
    ensure!(btrfs::list(&volume)? == [b"manifest.json".as_slice(), b"rootfs".as_slice()],
        "unexpected payload wrapper");
    let bytes = read(&volume, "manifest.json", 65536)?;
    ensure!(hex::encode(Sha256::digest(&bytes)) == expected, "received manifest digest differs");
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    ensure!(manifest.version == 1 && manifest.init == "systemd" && is_hex(&manifest.source_commit, 40)
        && manifest.execution_sha256.starts_with(version)
        && [&manifest.execution_sha256, &manifest.seal_sha256, &manifest.catalog_manifest_sha256,
            &manifest.ui_tree_sha256, &manifest.nextdns_archive_sha256, &manifest.tree_sha256]
            .iter().all(|value| is_hex(value, 64)), "invalid systemd release manifest");
    // The operator verifies the legacy GNU tar digest before approving this
    // additional native digest. Never rewrite a v1 manifest or its receipt.
    let inventory = Inventory::load(directory(&volume, "rootfs")?)?;
    let pin = GuestRuntimePin {
        payload: receipt.payload,
        manifest_sha256: receipt.manifest_sha256,
        source_uuid: receipt.source_uuid,
        received_id: receipt.received_id,
        payload_uuid: Uuid::from_bytes(info.uuid).to_string(),
        pool_fsid: Uuid::from_bytes(btrfs::fsid(pool)?).to_string(),
        payload_generation: info.generation.to_string(),
        inventory_sha256: inventory.sha256(),
    };
    Ok((pin, inventory))
}

pub fn inspect_runtime(version: &str, manifest: &str) -> Result<GuestRuntimePin> {
    Ok(received(&native_pool()?, version, manifest)?.0)
}

pub fn runtime_tree(root: &str) -> Result<String> {
    let version = version_for(root.strip_suffix("/rootfs").context("expected payload rootfs")?)?;
    let dir = private_dir(&private_dir(&native_pool()?, "guest-payloads")?, version)?;
    let (volume, info) = subvolume(&dir, "payload", true)?;
    ensure!(info.received_uuid != [0; 16], "not a received payload");
    Ok(Inventory::load(directory(&volume, "rootfs")?)?.sha256())
}

fn pinned(pool: &File, pin: &GuestRuntimePin) -> Result<Inventory> {
    let (actual, inventory) = received(pool, version_for(&pin.payload)?, &pin.manifest_sha256)?;
    ensure!(actual == *pin, "runtime version, native identity or tree changed");
    Ok(inventory)
}

pub fn current_guest_runtime(location: &SeedLocation) -> Result<GuestRuntimePin> {
    let pool = pool(location)?;
    let approval = selection(&pool)?;
    pinned(&pool, &approval.pin)?;
    Ok(approval.pin)
}

pub(crate) struct Release {
    inventory: Inventory,
    approval: Approval,
}

pub(crate) fn admit_current(pool: &File, pin: &GuestRuntimePin) -> Result<Release> {
    let approval = selection(pool)?;
    ensure!(approval.pin == *pin, "runtime is no longer selected");
    Ok(Release { inventory: pinned(pool, pin)?, approval })
}

fn image(location: &SeedLocation, pool: &File) -> Result<File> {
    ensure!(location.seed_dir == "images" && location.seed_name.starts_with('@')
        && location.expected_metadata_sha256.is_some() && location.expected_seed_uuid.is_some()
        && location.expected_seed_treeid.is_some(), "exact image pins required");
    let uuid = inspect_seed(location)?;
    let (seed, info) = subvolume(&directory(pool, "images")?, &location.seed_name, true)?;
    ensure!(Uuid::from_bytes(info.uuid).to_string() == uuid && Some(info.treeid) == location.expected_seed_treeid,
        "seed changed after inspection");
    Ok(seed)
}

pub fn inspect_distro(location: &SeedLocation) -> Result<String> {
    let seed = image(location, &pool(location)?)?;
    layout::distro(&seed)?;
    Ok(Uuid::from_bytes(btrfs::subvolume_info(&seed)?.uuid).to_string())
}

/// Before selection, exercise the real installer on one disposable clone of
/// the approved OS. Neither the destination nor an instance is caller-chosen.
pub fn check_runtime(
    location: &SeedLocation,
    manifest: &str,
    candidate: File,
) -> Result<GuestRuntimePin> {
    let pool = pool(location)?;
    let seed = image(location, &pool)?;
    layout::distro(&seed)?;
    let approval = approval_file(candidate)?;
    ensure!(approval.pin.manifest_sha256 == manifest, "wrong candidate manifest");
    let release = Release { inventory: pinned(&pool, &approval.pin)?, approval };
    let staging = private_dir(&pool, "guest-staging")?;
    staging.try_lock().context("private staging is busy")?;
    let name = format!("@check-{}", Uuid::new_v4());
    btrfs::snapshot(&seed, &staging, name.as_bytes())?;
    let (child, created) = subvolume(&staging, &name, false)
        .with_context(|| format!("inspect private snapshot {name}"))?;
    ensure!(
        created.parent_uuid == btrfs::subvolume_info(&seed)?.uuid && created.uuid != [0; 16],
        "unproven ancestry; preserve {name} for reconciliation"
    );

    let installed = release.install(&child, false, false);
    // Always clean our own child, including ABI/reflink/readback failures.
    // Hold the original fd and staging lock through the identity check and delete.
    let (_, current) = subvolume(&staging, &name, false)?;
    ensure!(
        current.uuid == created.uuid && current.treeid == created.treeid
            && current.parent_uuid == created.parent_uuid,
        "private snapshot changed; refusing to remove {name}"
    );
    btrfs::destroy_subvolume(&staging, name.as_bytes())
        .with_context(|| format!("remove disposable snapshot {name}"))?;
    ensure!(btrfs::open_dir(&staging, name.as_bytes())?.is_none(), "{name} still present");
    installed?;
    Ok(release.approval.pin)
}

/// The identity owner has bound the role and ancestry in the successor receipt.
/// Do not require a previously journaled release to still be current.
pub fn verify_guest_runtime(
    location: &SeedLocation,
    pin: &GuestRuntimePin,
    control_plane: bool,
    require_current: bool,
) -> Result<()> {
    let pool = pool(location)?;
    if require_current {
        ensure!(selection(&pool)?.pin == *pin, "runtime is no longer selected");
    }
    let seed = image(location, &pool)?;
    pinned(&pool, pin)?.verify(&seed, true, control_plane)
}

pub fn verify_container_runtime(location: &SeedLocation, name: &str, pin: &GuestRuntimePin) -> Result<()> {
    let pool = pool(location)?;
    let proof = inspect_container(location, name)?;
    let containers = directory(&pool, "containers")?;
    let volume = btrfs::open_volume(&containers, name.as_bytes(), location.expected_container_uid)?
        .context("container absent")?;
    ensure!(btrfs::mount_id(&volume)? == btrfs::mount_id(&pool)?
        && Uuid::from_bytes(btrfs::subvolume_info(&volume)?.uuid).to_string() == proof.volume_uuid,
        "container changed after inspection");
    pinned(&pool, pin)?.verify(&volume, false, false)
}

/// Operator tooling can only modify a pinned writable snapshot under the
/// private staging directory. It cannot name a container or published image.
pub fn install_runtime(stage: &str, uuid: Uuid, parent: Uuid, guest_uid: u32, manifest: &str,
    role: &str) -> Result<GuestRuntimePin> {
    let label = stage.strip_prefix('@').context("expected @stage")?;
    ensure!(label.len() <= 128 && label.starts_with(|c: char| c.is_ascii_alphanumeric())
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        && guest_uid == 0 && !parent.is_nil() && !uuid.is_nil()
        && matches!(role, "distro" | "human" | "control-plane"), "unsupported staging arguments");
    let pool = native_pool()?;
    let staging = private_dir(&pool, "guest-staging")?;
    let (volume, info) = subvolume(&staging, stage, false)?;
    ensure!(info.uuid == *uuid.as_bytes() && info.parent_uuid == *parent.as_bytes(), "wrong staging ancestry");
    let approval = selection(&pool)?;
    ensure!(approval.pin.manifest_sha256 == manifest, "runtime selection changed");
    let release = Release { inventory: pinned(&pool, &approval.pin)?, approval };
    if role == "distro" { layout::distro(&volume)?; }
    release.install(&volume, role != "distro", role == "control-plane")?;
    btrfs::syncfs(&volume)?;
    Ok(release.approval.pin)
}
