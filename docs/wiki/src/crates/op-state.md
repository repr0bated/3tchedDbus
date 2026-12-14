# op-state

> State management system with plugin infrastructure, crypto, and schema validation

| | |
|---|---|
| Path | `crates/op-state` |
| Package | `op-state` |
| Workspace member | yes |
| Source lines | 2034 |
| Entry | `crates/op-state/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-state: State Plugin System

Provides:
- StatePlugin trait for pluggable state management
- Crypto utilities for state hashing/signing
- Schema-catalog-backed validation
- Plugin tree for hierarchical state
- StateStore trait access via op-state-store
- Auto-plugin generation

StateManager has been excised — mutations go through the MutationEngine
(the single write door), and the projected tree reads 1:1 from shm. There
is no "manager" because there is no desired-vs-actual gap to reconcile:
after mutation, the state IS what the mutation made it.

## Top-level modules (8)

`authority`, `crypto`, `dbus_plugin_base`, `dbus_server`, `plugin`, `plugin_workflow`, `plugtree`, `schema_validator`

## Path dependencies

- [op-core](op-core.md)
- [op-state-store](op-state-store.md)

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)
- [op-plugins](op-plugins.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_state` rustdoc](../api/op_state/index.html).
The link works only after that build; `cargo doc` is not run by default.

