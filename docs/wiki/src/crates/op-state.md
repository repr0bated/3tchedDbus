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

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-state/src/authority.rs`: Network-manager authority through the runit D-Bus lifecycle gate. Public: struct `NetworkAuthority`.
- `crates/op-state/src/crypto.rs`: Public: struct `EncryptedState`, struct `StateEncryption`, mod `state_file`.
- `crates/op-state/src/dbus_plugin_base.rs`: Base trait for D-Bus state plugins Public: struct `PluginFootprint`, trait `DbusStatePluginBase`, mod `conversion`.
- `crates/op-state/src/dbus_server.rs`: D-Bus interface for individual plugin objects. Public: struct `PluginDbusHost`, type `SharedSchemaCatalog`, type `SharedSchemaRegistry`.
- `crates/op-state/src/lib.rs`: op-state: State Plugin System Public: mod `authority`, mod `crypto`, mod `dbus_plugin_base`, mod `dbus_server`, mod `plugin`, mod `plugin_workflow`, mod `plugtree`, mod `schema_validator`, mod `prelude`.
- `crates/op-state/src/plugin.rs`: Public: struct `DesiredState`, enum `StateSource`, struct `StateChange`, enum `ChangeOperation`, struct `ValidationResult`, struct `ValidationError`, struct `PluginMetadata`, trait `StatePlugin`, struct `StateDiff`, struct `DiffMetadata`, enum `StateAction`, struct `ApplyResult`, and 1 more.
- `crates/op-state/src/plugin_workflow.rs`: Plugin Workflow System - Node-Based Architecture for Plugins Public: enum `PluginWorkflowState`, struct `WorkflowPluginNode`, struct `PluginWorkflowManager`, struct `WorkflowPluginNodeBuilder`.
- `crates/op-state/src/plugtree.rs`: PlugTree - Hierarchical plugin pattern for managing collections of resources Public: trait `PlugTree`, fn `extract_pluglets`, fn `find_pluglet_by_id`.
- `crates/op-state/src/schema_validator.rs`: Schema Validator - Prevents random/unrealistic schema generation Public: struct `UseCaseTemplate`, struct `FieldCombination`, struct `Dependency`, struct `Constraint`, enum `ConstraintType`, struct `SchemaValidator`, struct `ValidationResult`.

## Path dependencies

- [op-core](op-core.md)
- [op-state-store](op-state-store.md)

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)
- [op-plugins](op-plugins.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_state` rustdoc](../api/op_state/index.html).
The link works only after that build; `cargo doc` is not run by default.

