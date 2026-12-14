# op-container

> Container storage: new Incus containers as writable CoW snapshots of the shared read-only seed

| | |
|---|---|
| Path | `crates/op-container` |
| Package | `op-container` |
| Workspace member | yes |
| Source lines | 932 |
| Entry | `crates/op-container/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Container storage for op-dbus.

Every container on the Incus Btrfs pool is a writable copy-on-write
snapshot of one shared, read-only seed subvolume (`images/@seed`). The
seed has the Incus volume layout (`metadata.yaml` + `rootfs/`), so the
snapshot *is* the container volume `containers/<name>`: one flat
subvolume per container that shares the seed's extents and stores only
that container's own changes.

Native Btrfs ioctls only; no subprocesses.

## Binaries

- `op-container`

## Top-level modules (3)

`btrfs`, `seed`, `upgrade`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-container/src/bin/op-container.rs`: `op-container from-seed <name>`: turn the empty, stopped Incus container
- `crates/op-container/src/btrfs.rs`: Minimal fd-pinned Btrfs and directory primitives (kernel ABI from Public: SUBVOL_RDONLY `u64`, SUBVOL_ROOT_INO `u64`, struct `SubvolumeInfo`, fn `open_absolute_dir`, fn `open_dir`, fn `open_volume`, fn `mount_id`, fn `fsid`, fn `subvolume_info`, fn `snapshot`, fn `destroy_subvolume`, fn `exchange`, and 2 more.
- `crates/op-container/src/lib.rs`: Container storage for op-dbus. Public: mod `seed`.
- `crates/op-container/src/seed.rs`: Create a container volume as a writable snapshot of the shared seed. Public: struct `SeedLocation`, struct `SeedContainer`, fn `create_from_seed`, fn `inspect_seed`, fn `inspect_container`.
- `crates/op-container/src/upgrade.rs`: Explicit stopped-instance root upgrade. Never deletes the old root or user data. Public: struct `RootUpgradeReceipt`, fn `upgrade_from_seed`, fn `inspect_upgrade`.

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_container` rustdoc](../api/op_container/index.html).
The link works only after that build; `cargo doc` is not run by default.

