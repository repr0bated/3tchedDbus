# op-snowball

> Streaming snowball ledger; timing, vectors, and state are ordinary directories

| | |
|---|---|
| Path | `crates/op-snowball` |
| Package | `op-snowball` |
| Workspace member | yes |
| Source lines | 5241 |
| Entry | `crates/op-snowball/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-snowball: streaming snowball. Timing, vectors, and state are ordinary
directories. This crate does not create a Btrfs subvolume.

This crate provides:
- Streaming snowball for audit trails
- Plugin footprints for change tracking
- Ordinary directories for timing, vectors, and state
- Rolling retention fields loaded from an existing file
- No Btrfs subvolume or snapshot of its own

## Top-level modules (7)

`btrfs_delta`, `btrfs_numa_integration`, `footprint`, `replication`, `retention`, `snapshot`, `snowball`

## Path dependencies

- [op-cache](op-cache.md)

## Used by

- [op-cognitive](op-cognitive.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-introspection](op-introspection.md)
- [op-plugins](op-plugins.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_snowball` rustdoc](../api/op_snowball/index.html).
The link works only after that build; `cargo doc` is not run by default.

