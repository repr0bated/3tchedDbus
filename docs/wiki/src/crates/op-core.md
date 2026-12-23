# op-core

> Core types and utilities for op-dbus-v2

| | |
|---|---|
| Path | `crates/op-core` |
| Package | `op-core` |
| Workspace member | yes |
| Source lines | 5147 |
| Entry | `crates/op-core/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Core types and utilities for op-dbus-v2

### Modules

- `config`: Configuration management
- `error`: Error types and Result alias
- `security`: Security types (IP access, permissions)
- `self_identity`: Self repository identification
- `types`: Common types used across op-dbus-v2

## Top-level modules (18)

`config`, `error`, `execution`, `identity_projection_transaction`, `identity_projection_transaction_tests`, `private_document_publication`, `private_document_publication_tests`, `private_projection_directory`, `private_projection_directory_tests`, `projection_batch_publication`, `projection_shm`, `projection_transactions`, `projection_transactions_tests`, `runit`, `security`, `self_identity`, `state_publisher`, `types`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-core/src/config.rs`: Environment Configuration Loader Public: OPDBUS_BUS_NAME `&str`, PLUGIN_BASE_PATH `&str`, MIRROR_BUS_NAME `&str`, SESSION_BUS_SOCKET_PATH `&str`, SESSION_BUS_ADDRESS `&str`, DEFAULT_ENV_FILE `&str`, ENV_FILE_PATHS `&[&str]`, fn `load_environment`, fn `get_config`, fn `get_config_opt`, fn `get_config_bool`, fn `get_config_int`.
- `crates/op-core/src/error.rs`: Error types for op-dbus-v2 Public: enum `Error`, type `Result`.
- `crates/op-core/src/execution.rs`: Execution Tracking for Tool and Agent Operations Public: enum `ExecutionStatus`, struct `ExecutionRecord`, struct `ExecutionTracker`, struct `ExecutionStats`.
- `crates/op-core/src/identity_projection_transaction.rs`: Identity's durable-store boundary within the existing SHM manifest/lock. Public: enum `CredentialPublication`, fn `pending_identity_publication_in`, fn `commit_identity_projection_durable_in`, fn `recover_identity_projection_in`.
- `crates/op-core/src/lib.rs`: Core types and utilities for op-dbus-v2 Public: mod `config`, mod `error`, mod `execution`, mod `projection_shm`, mod `runit`, mod `security`, mod `self_identity`, mod `state_publisher`, mod `types`.
- `crates/op-core/src/private_document_publication.rs`: Durable private documents share the canonical SHM lock and commit manifest. Public: enum `PrivateDocumentCommit`, enum `PrivateDocumentPublication`, fn `pending_projection_publication_in`.
- `crates/op-core/src/private_projection_directory.rs`: Service-private namespaces using the canonical projection transaction. Public: struct `PrivateProjectionDirectory`.
- `crates/op-core/src/projection_batch_publication.rs`: Multi-plugin raw state publication under one canonical namespace manifest. Public: type `ProjectionDocuments`, struct `ProjectionBatchCommit`, enum `ProjectionBatchPublication`, fn `commit_projection_batch_durable_in`, fn `recover_projection_batch_in`.
- `crates/op-core/src/projection_shm.rs`: Shared-memory projection layer for the projected plugin tree. Public: SHM_STATE_DIR `&str`, SHM_CREDENTIAL_DIR `&str`, SHM_PROJECTION_DIR `&str`, SHM_PROJECTION_MANIFEST `&str`, fn `shm_state_dir`, fn `atomic_write_shm`, fn `atomic_write_shm_with_permissions`, fn `projection_file_path`, fn `projection_file_path_in`, fn `credential_projection_dir_for_state_dir`, fn `credential_projection_dir`, fn `credential_projection_file_path`, and 8 more.
- `crates/op-core/src/projection_transactions.rs`: Locked publication/read transactions for the canonical raw SHM state tree. Public: struct `ProjectionSnapshot`, struct `ProjectionCommit`, struct `PendingDocumentPublication`, struct `PendingCredentialPublication`, fn `prepare_projection_directory_in`, fn `read_projection_snapshot_in`, fn `read_projection_snapshot_bounded_in`, fn `read_projection_snapshot`, fn `update_projection_in`, fn `restrict_projection_file_in`, fn `update_projection`, fn `update_projection_with_credentials_in`.
- `crates/op-core/src/runit.rs`: Runit service-supervision paths — the single source of truth. Public: SV_DIR `&str`, RUNSVDIR_DEFAULT `&str`, SERVICE_DIR `&str`, DESKTOP_PILOT `&str`, SV_BIN `&str`, RUNSVDIR_PROC `&str`, fn `definition_path`, fn `live_path`, fn `enabled_path`, fn `supervise_stat_path`, fn `log_current_path`.
- `crates/op-core/src/security.rs`: Core security types and access control logic Public: enum `SecurityLevel`, enum `AccessZone`, struct `NetworkConfig`, fn `trust_networks`.
- `crates/op-core/src/self_identity.rs`: Self-Repository Identity Public: fn `get_self_repo_path`, fn `is_self_repo_configured`, struct `SelfRepositoryInfo`.
- `crates/op-core/src/state_publisher.rs`: Public: enum `ChangeType`, trait `StatePublisher`.
- `crates/op-core/src/types.rs`: Common types used across op-dbus-v2 Public: enum `BusType`, struct `ServiceInfo`, struct `ObjectInfo`, struct `InterfaceInfo`, struct `MethodInfo`, struct `SignalInfo`, struct `PropertyInfo`, struct `ArgInfo`, enum `ArgDirection`, enum `PropertyAccess`, struct `ToolDefinition`, struct `ToolRequest`, and 10 more.

## Used by

- [op-chat](op-chat.md)
- [op-identity](op-identity.md)
- [op-mcp](op-mcp.md)
- [op-network](op-network.md)
- [op-plugins](op-plugins.md)
- [op-runit-systemctl](op-runit-systemctl.md)
- [op-state](op-state.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_core` rustdoc](../api/op_core/index.html).
The link works only after that build; `cargo doc` is not run by default.

