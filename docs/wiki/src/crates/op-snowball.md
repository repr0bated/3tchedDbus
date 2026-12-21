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

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-snowball/src/btrfs_delta.rs`: Native btrfs delta primitives: generation numbers, `find-new` deltas, and Public: struct `FindNewDelta`, fn `find_new_since`, fn `generation`, fn `creation_time`, fn `received_uuid`.
- `crates/op-snowball/src/btrfs_numa_integration.rs`: Unified BTRFS cache and NUMA integration for snowball footprints Public: struct `OptimizedSnowball`.
- `crates/op-snowball/src/footprint.rs`: Block events and plugin footprints for the streaming snowball Public: struct `BlockEvent`, struct `PluginFootprint`.
- `crates/op-snowball/src/lib.rs`: op-snowball: streaming snowball. Timing, vectors, and state are ordinary Public: mod `btrfs_delta`, mod `btrfs_numa_integration`, mod `footprint`, mod `replication`, mod `retention`, mod `snapshot`, mod `snowball`, mod `prelude`.
- `crates/op-snowball/src/replication.rs`: Explicit transport of one operator-prepared, read-only Btrfs snapshot. Public: struct `PreparedSnapshotTransfer`, struct `PreparedSnapshotReport`, fn `transfer_prepared_snapshot`.
- `crates/op-snowball/src/retention.rs`: Stored snapshot-retention fields. Public: struct `RetentionPolicy`.
- `crates/op-snowball/src/snapshot.rs`: Snapshot interval configuration Public: enum `SnapshotInterval`.
- `crates/op-snowball/src/snowball.rs`: Streaming snowball. Timing, vectors, and state are ordinary directories Public: SNAPSHOT_LABELS `[&str`, struct `SnowballTransferReport`, struct `ChainVectorDump`, struct `ChainVectorDumpReport`, type `WriterPlacement`, struct `StreamingSnowball`, struct `ChainBlockRef`, fn `parse_block_number`, fn `parse_vector_block_number`, fn `decode_vector`, fn `encode_vector`.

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

