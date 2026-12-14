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

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_container` rustdoc](../api/op_container/index.html).
The link works only after that build; `cargo doc` is not run by default.

