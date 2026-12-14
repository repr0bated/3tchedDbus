# op-cache

> BTRFS-based caching with NUMA awareness and gRPC services

| | |
|---|---|
| Path | `crates/op-cache` |
| Package | `op-cache` |
| Workspace member | yes |
| Source lines | 11833 |
| Entry | `crates/op-cache/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-cache: BTRFS-based caching with NUMA awareness and agent orchestration.

Features:
- BTRFS subvolume cache management
- NUMA-aware memory allocation
- Snapshot management for rollback
- Agent registry with capabilities
- Workstack orchestration with caching
- Pattern tracking for workstack promotion
- gRPC services

## Top-level modules (14)

`agent`, `agent_registry`, `btrfs_cache`, `capability_resolver`, `grpc`, `managed_process`, `numa`, `orchestrator`, `pattern_tracker`, `snapshot_manager`, `workflow_cache`, `workflow_executor`, `workflow_tracker`, `workstack_cache`

## Used by

- [op-snowball](op-snowball.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_cache` rustdoc](../api/op_cache/index.html).
The link works only after that build; `cargo doc` is not run by default.

