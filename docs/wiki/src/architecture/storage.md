# Storage

Sources: `AGENTS.md` (identity storage lifecycle, btrfs, no SQLite); crate
pages [op-cozo-store](../crates/op-cozo-store.md),
[cozo-ublk](../crates/cozo-ublk.md), [op-container](../crates/op-container.md),
[op-cache](../crates/op-cache.md); Library page
[snapshot automation](../library/docs/SNAPSHOT_AUTOMATION.md).

## CozoDB, not SQLite

CozoDB (`op-cozo-store`) is the embedded database. Do not add `rusqlite` or
other SQLite use. `op-cache` still has `rusqlite` in `workstack_cache.rs`,
`workflow_cache.rs`, `workflow_tracker.rs` and `pattern_tracker.rs`; that is
migration debt, not a pattern to copy. `btrfs_cache.rs` already uses a Cozo
index.

Release builds of anything that pulls in Cozo's RocksDB need
`CXXFLAGS="-include cstdint"` (see [Building](../guide/building.md)).

## cozo-ublk

`cozo-ublk` exposes Cozo-backed storage as a ublk block device
`/dev/ublkb<ID>` with 4 KiB blocks and 64 KiB chunks. runit services
`cozo-ublk`, `cozo-ublk-500g` and `cozo-ublk-lxd` appear under `deploy/runit/`.

## Containers

`op-container` creates Incus containers as btrfs copy-on-write snapshots of
`images/@seed`. Per `AGENTS.md` (owner correction 2026-10-05):

- One immutable seed is shared through read-only views.
- Each identity has its own writable leaf and its existing seven subvolumes.
- Only the external host provisioner adds a new blank leaf, once, at creation.
- Login, start, stop, logout, restart, recovery and failed-start cleanup never
  add or remove btrfs members. `attached=false` means logically detached, not
  removed.
- No root copies, new subvolumes or OverlayFS fallback during provisioning.
- Never change a seed while leaves depend on it.

## btrfs

- Deployment is btrfs send/receive of a prepared snapshot. See
  [Golden releases](../operations/golden.md).
- Cache category subvolumes and the timing, vector and state subvolumes from
  the original `operation-dbus-proto` design are kept (owner, 2026-09-23). The
  earlier five-subvolume limit is withdrawn.
- A parent snapshot does not include nested subvolumes; snapshot and transport
  each member explicitly.
- Never flatten subvolumes or delete historical data to meet a limit.

## Shared memory and runtime state

| Path | What |
| --- | --- |
| `/dev/shm/opdbus/plugin-blobs/` | Sealed plugin blobs. |
| `/dev/shm/opdbus/state/` | Plugin state projections. |
| `/dev/shm/opdbus/capability-grants.json` | Materialized capability grants. |
| `/var/lib/opdbus/` | Containers, identity, plugin blobs, and backups. |

These were seen on antix1 on 2026-12-14 (names only).
