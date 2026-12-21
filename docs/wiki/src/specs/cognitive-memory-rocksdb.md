# cognitive memory on the identity's own RocksDB

Spec `cognitive-memory-rocksdb`, source `.kiro/specs/cognitive-memory-rocksdb/` (design.md, requirements.md, tasks.md).

**Status:** SPEC ONLY: implementation deferred until after the build. Owner request of 2026-11-19 ("did you map the soul and namespace memories to the rocksdb in container ... you decide"). Implementation authorizes source and tests in `crates/op-cognitive` and one visibility change in `crates/op-plugins` (`memory_methods.rs`). It authorizes no edit of the bridge (`crates/op-grpc-bridge`), 3tchedFS / `threetched-fs`, FUSE, `op-cozo-store` (claimed by OD-126), `cozo-ublk`, pools, the seed, the overlay, ZeroClaw or sealed blobs, and no service start, container creation or live data migration.

## Introduction

"The container IS the identity" (`runtime_sled_ledger.rs`). Each identity
container has a sled: the pool volume `identity-<session>`, mounted read-only
in the container at `/agent/user`, written only by the host bridge.

Today the cognitive memory of every identity lives in shared, host-global
stores and is separated only by a `session/<session>/` name prefix:

- the soul (`soul_memories`, `agent_namespace_bindings`, and the
  `soul:user-container:<ns>` namespace written by `cognitive_memory
  ensure_soul`) and the namespace memories (`memory_namespaces`,
  `memory_entries`) of `op-cognitive` live in one Cozo-on-RocksDB database at
  `COGNITIVE_DB_PATH` (default `/var/lib/op-dbus/cognitive-memory.db`), with
  vectors in Qdrant;
- the `memory` plugin's namespace/entry CRUD lives as one runtime document per
  (principal, session) in the shared plugin-runtime Cozo store
  (`/var/lib/op-dbus/plugin-runtime-cozo`).

This feature gives every identity its own Cozo/RocksDB memory store inside its
identity volume, and moves soul memory, namespace memory, memory-plugin CRUD
and the memory vectors there. Calls still arrive only as FUSE call files; the
bridge stays the only writer and the only caller-authorization point.

In scope: a per-identity store resolver; per-identity soul, namespace and
memory-plugin stores; a local vector index with a pluggable embedder (Qdrant
is down); a single dispatch entry point for the bridge; an offline, dry-run
first migration tool; tests.

Out of scope (blockers, see `design.md`): wiring the entry point into
`runtime_cognitive.rs` (bridge code), running the migration on antix1,
starting Qdrant, any FUSE/3tchedFS change, grants changes.

## Requirements (6)

- Requirement 1 — One memory store per identity, inside its identity volume
- Requirement 2 — Soul memory per identity
- Requirement 3 — Namespace memories per identity
- Requirement 4 — Vectors without Qdrant
- Requirement 5 — Migration from the shared stores
- Requirement 6 — Grants and exposure

## Design sections

- What exists today (origin/dev `ff85735`, read 2026-11-19)
- Overview
- Components and interfaces
- Data models (key schema)
- Error handling
- Security
- Testing strategy
- Blockers (owner decisions)
- Open questions

## Tasks: 0 of 5 done

Open tasks (first line of each, up to 20):

- 1. Identity volume locator and per-identity store cache
- 2. Local vector index and embedder
- 3. Router: one dispatch entry point for memory and cognitive memory
- 4. Offline migration and admin command
- 5. Exposure check and handoff

