# op-deployment

> Container and image deployment management

| | |
|---|---|
| Path | `crates/op-deployment` |
| Package | `op-deployment` |
| Workspace member | yes |
| Source lines | 8601 |
| Entry | `crates/op-deployment/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-deployment: Container and image deployment

Features:
- Container image management
- Deployment orchestration

## Binaries

- `op-release`
- `release`

## Top-level modules (1)

`image_manager`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-deployment/src/bin/op-release.rs`: Root-owner base-system release controller. Application deployment is native
- `crates/op-deployment/src/bin/release/boot.rs`: Public: fn `ready`, fn `pending`, fn `transition`, fn `complete`, fn `run`.
- `crates/op-deployment/src/bin/release/fs.rs`: Descriptor-bound Linux mount operations for the base-system release CLI. Public: fn `relative`, fn `open_beneath`, fn `directory`, fn `secure_absolute`, fn `detached_btrfs`, fn `release_base`, fn `detached_overlay`, fn `place`, fn `detach`, fn `unmount`, fn `mount_id`, fn `hash_file`, and 9 more.
- `crates/op-deployment/src/bin/release/inventory.rs`: Public: struct `Entry`, struct `Service`, struct `Inventory`, fn `normalized`, fn `service_name`, fn `protected`, fn `validate_targets`, fn `load`, fn `changed`.
- `crates/op-deployment/src/bin/release/lifetime.rs`: Adapter for the pinned downstream Btrfs quiescent-destroy ABI. Public: fn `destroy`.
- `crates/op-deployment/src/bin/release/loggers.rs`: Public: fn `plan`, fn `commit_original_receipts`, fn `apply`, fn `cleanup_created`.
- `crates/op-deployment/src/bin/release/model.rs`: Public: STATE `&str`, LOCK `&str`, READY `&str`, APPROVAL `&str`, RELEASE_BASE `&str`, GOLDEN `&str`, SEND `&str`, SEND_ORPHANED `&str`, RESET_PLAN `&str`, GRAPH `&str`, SHIPPED `&str`, PERSISTED `&str`, and 26 more.
- `crates/op-deployment/src/bin/release/mod.rs`: Public: fn `run`.
- `crates/op-deployment/src/bin/release/mounts.rs`: Public: struct `Mount`, fn `table`, fn `parent`, fn `verify_parent`, fn `visible`, struct `Candidate`, fn `build`, fn `switch`, fn `revert`.
- `crates/op-deployment/src/bin/release/preserve.rs`: Public: struct `Approval`, fn `approval`, fn `fingerprint`, fn `plan_hooks`, fn `apply_hooks`, fn `plan`, fn `apply`, fn `links`, enum `RestorePhase`, fn `restore`.
- `crates/op-deployment/src/bin/release/recovery.rs`: Public: fn `report_failure`, fn `revert_activation`, fn `recover`.
- `crates/op-deployment/src/bin/release/reset.rs`: `op-release-launch reset` retires an explicitly approved native release set.
- `crates/op-deployment/src/bin/release/services.rs`: Public: fn `run`, fn `linked`, fn `status`, fn `plan`, fn `exit_added`, fn `down`, fn `restore`, fn `restore_original`, fn `require_supervisor`, fn `reload_loggers`, fn `reconcile_catalog`, fn `catalog`, and 1 more.
- `crates/op-deployment/src/bin/release/storage.rs`: Root-owned host storage binding, outside every application release overlay. Public: struct `Storage`, fn `initialize`, fn `config`, fn `fsid`, fn `parent_subvolume`.
- `crates/op-deployment/src/bin/release/system.rs`: Explicit base-system payloads. Never infer rootfs writes from overlay inventory. Public: struct `SystemFile`, struct `Fingerprint`, enum `Identity`, struct `FileChange`, struct `DirectoryChange`, struct `Transaction`, struct `Receipt`, fn `receipt`, fn `plan`, fn `supplies_dispatcher`, fn `installed_down`, fn `owns_directory`, and 5 more.
- `crates/op-deployment/src/bin/release/transfer.rs`: Public: fn `verify_root`, fn `top`, fn `provision`, fn `provision_resume`, fn `deploy`, fn `install_received`, fn `recover_transfer`, fn `abort_orphan`, fn `abort_transfer`.
- `crates/op-deployment/src/image_manager.rs`: Btrfs deployment images with symlink deduplication. Public: struct `ImageMetadata`, struct `FileEntry`, struct `ImageManager`.
- `crates/op-deployment/src/lib.rs`: op-deployment: Container and image deployment Public: mod `image_manager`, mod `prelude`.

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_deployment` rustdoc](../api/op_deployment/index.html).
The link works only after that build; `cargo doc` is not run by default.

