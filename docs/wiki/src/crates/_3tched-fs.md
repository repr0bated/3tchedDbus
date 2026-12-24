# _3tched-fs

> Schema-driven FUSE projection over authoritative typed OP-DBUS blobs

| | |
|---|---|
| Path | `crates/_3tched-fs` |
| Package | `_3tched-fs` |
| Workspace member | yes |
| Source lines | 23267 |
| Entry | `crates/_3tched-fs/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Shared binary discovery, bounded execution, and the fused filesystem.

The fused filesystem is the runtime mirror of the sealed blobs. A read
through the mount is the shared-memory object.

## Binaries

- `3tched-fs`

## Top-level modules (22)

`dispatch`, `duplex`, `fuse_buffers`, `fuse_desktop`, `fused_mount`, `fuse_duplex`, `fuse_fs`, `fuse_process`, `fuse_publication`, `invocation`, `ipfs`, `mcp`, `model`, `mounted`, `namespace`, `publication`, `remote_duplex`, `source`, `store`, `threetched-surface`, `typed_bindings`, `typed_runtime`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/_3tched-fs/src/dispatch.rs`: Public: DEFAULT_BUS_ADDRESS `&str`, struct `CallReceipt`, enum `CallError`, fn `method_decl`, fn `duplex_stream_decl`, fn `validate_arguments`, fn `call`, fn `call_over_bus`, struct `LiveProgress`, fn `call_over_bus_live`, fn `publication`, fn `authorize_transport`, and 3 more.
- `crates/_3tched-fs/src/duplex.rs`: Async client for one schema-declared duplex stream projected by 3tchedFS. Public: SHUT_WR_IOCTL `u32`, ABORT_IOCTL `u32`, struct `Unsupported`, struct `Duplex`.
- `crates/_3tched-fs/src/fuse_desktop.rs`: Per-description desktop rendezvous. No key is placed in a process-wide Public: struct `DesktopRequest`, struct `DesktopExchange`.
- `crates/_3tched-fs/src/fused_mount.rs`: Inspect the identity namespace owned by the existing host mount service. Public: FUSED_MOUNTPOINT `&str`, fn `existing_identity_mount`.
- `crates/_3tched-fs/src/fuse_duplex.rs`: Descriptor table for schema-derived opaque duplex byte streams.
- `crates/_3tched-fs/src/fuse_fs.rs`: Public: BIND_CALL_IOCTL `u32`, CANCEL_CALL_IOCTL `u32`, SHUT_WR_STREAM_IOCTL `u32`, ABORT_STREAM_IOCTL `u32`, enum `DuplexOpen`, trait `LocalExecutor`, trait `BoundDuplexStream`, trait `BoundLocalCall`, enum `CallRoute`, struct `TypedFuse`.
- `crates/_3tched-fs/src/fuse_process.rs`: Bounded execution of the binary-backed filesystem surface. Public: enum `Error`, struct `CommandOutput`, fn `run_command`.
- `crates/_3tched-fs/src/fuse_publication.rs`: Descriptor table for the protected projection. Reply asynchronously on the
- `crates/_3tched-fs/src/invocation.rs`: One transport envelope for operation-file bytes; plugin arguments remain unchanged. Public: APPLICATION_BUDGET `Duration`, ORDINARY_BUDGET `Duration`, struct `Deadline`, enum `CallFormat`, struct `CallMetadata`, struct `CallInput`.
- `crates/_3tched-fs/src/ipfs.rs`: Private IPFS exchange of content-addressed 3tchedFS views (feature `ipfs`). Public: SWITCH `&str`, fn `ensure_enabled`, fn `read_swarm_key`, fn `cid_for`, fn `hash_for`, fn `start`, fn `publish_view`, fn `fetch_view`.
- `crates/_3tched-fs/src/lib.rs`: Shared binary discovery, bounded execution, and the fused filesystem. Public: mod `dispatch`, mod `duplex`, mod `fuse_fs`, mod `fuse_process`, mod `ipfs`, mod `model`, mod `mounted`, mod `namespace`, mod `publication`, mod `source`, mod `store`, mod `threetched_surface`.
- `crates/_3tched-fs/src/mcp.rs`: The identity's built-in MCP server. Public: enum `Surface`, struct `Toolset`, struct `IdentityMcp`.
- `crates/_3tched-fs/src/model.rs`: Public: FORMAT_VERSION `&str`, enum `StateValueScope`, struct `TypedObjectBlob`, struct `PluginSchema`, struct `FieldSchema`, enum `FieldType`, struct `ReadOnlyCondition`, enum `Constraint`, struct `MethodDecl`, struct `DuplexStreamDecl`, enum `SideEffect`, struct `SignalDecl`, and 3 more.
- `crates/_3tched-fs/src/mounted/desktop.rs`: Restricted desktop guard ABI. Fixed-size little-endian records, no Public: enum `DesktopPhase`, struct `DesktopStatus`, enum `DesktopRefusal`, enum `DesktopRight`, enum `DesktopReport`, enum `DesktopDecision`, enum `DesktopCommand`, struct `DesktopGuard`.
- `crates/_3tched-fs/src/mounted/proposal.rs`: A human proposal decision travels only on the open browser carrier that
- `crates/_3tched-fs/src/mounted/provider.rs`: A Linux provider's attachment travels only on the open carrier that
- `crates/_3tched-fs/src/mounted.rs`: Direct operation access through the mounted identity namespace. No backend fallback. Public: mod `stop`, BIND_CALL_IOCTL `u32`, CANCEL_CALL_IOCTL `u32`, GUEST_UI_MOUNT `&str`, enum `IdentityMode`, struct `MountedDiagnostic`, struct `BrowserTls`, struct `BrowserCarrier`, struct `DesktopCall`, struct `DesktopReceipt`, struct `MountedNamespace`.
- `crates/_3tched-fs/src/mounted/stop.rs`: A single private exchange on an existing set_mode call description. Public: SIZE `usize`, REPLY `usize`, SUBMIT `u32`, FINISH `u32`, EXIT `u32`, enum `StopTarget`, enum `StopResult`, fn `request`, fn `response`.
- `crates/_3tched-fs/src/mounted/tls.rs`: Bind a read of tls.get_connection to the open TLS carrier. The fixed Public: struct `NegotiatedTls`.
- `crates/_3tched-fs/src/namespace.rs`: Public: ROOT_INO `u64`, enum `MountIdentity`, enum `Surface`, enum `FileSource`, enum `ProjectionTarget`, struct `Namespace`, struct `Node`, enum `NodeKind`, struct `WriteTarget`, fn `encode_component`.
- `crates/_3tched-fs/src/publication.rs`: Read-only projection. One opened file binds one native caller. No method, Public: NODE `&str`, MAX_DOCUMENT `usize`, fn `binding_tag`, type `PluginPins`, HEARTBEAT `std`, enum `Request`, type `Pending`, trait `Readiness`, enum `CarrierRef`, trait `Source`, struct `Reader`.
- `crates/_3tched-fs/src/remote_duplex.rs`: Bounded client side of a schema-declared duplex stream over the existing
- `crates/_3tched-fs/src/source.rs`: Public: DEFAULT_CATALOG_DIR `&str`, DEFAULT_STATE_DIR `&str`, MAX_SNAPSHOT_BYTES `u64`, struct `CommittedPublicValue`, struct `CommittedPublicSnapshot`, fn `verify_pinned_catalog`, fn `read_committed_public_snapshot`, fn `read_committed_public_value`, struct `SourceCatalog`, struct `SourceSnapshot`.
- `crates/_3tched-fs/src/store.rs`: Public: DEFAULT_STORE_DIR `&str`, MAX_DOCUMENT_BYTES `u64`, struct `StageConflict`, struct `ViewManifest`, struct `Workspace`, struct `ObjectStore`, fn `render_document`, fn `render_arguments`.
- `crates/_3tched-fs/src/threetched-surface.rs`: Public: struct `ThreetchedSurface`, struct `SurfaceSnapshot`, struct `CapturedCommand`, struct `SectionMethod`, fn `test_fixture_binary`, fn `nested_fixture_binary`.
- `crates/_3tched-fs/src/typed_bindings.rs`: Public: enum `JsonValue`, struct `PluginId`, struct `MethodId`, struct `SessionId`, struct `WorkspaceId`, struct `ViewId`, struct `ObjectHash`, struct `MountMetadata`, type `ViewManifest`, type `Workspace`, type `TypedObject`, type `PluginSchema`, and 87 more.
- `crates/_3tched-fs/src/typed_runtime.rs`: Runtime for schema-generated node contracts. This module adds no backend control plane. Public: enum `NodeError`, fn `validate_identifier`, fn `validate_session`, fn `validate_plugin`, fn `validate_schema_hash`, fn `validate_hash`, fn `validate_store_name`, fn `validate_pointer`, fn `validate_root`, struct `BlobRef`, struct `ShmHandle`, enum `HandleKind`, and 5 more.

## Used by

- [op-chat-interface](op-chat-interface.md)
- [op-dbus-cli](op-dbus-cli.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-linux-desktop](op-linux-desktop.md)
- [op-plugins](op-plugins.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`_3tched_fs` rustdoc](../api/_3tched_fs/index.html).
The link works only after that build; `cargo doc` is not run by default.

## README

Included verbatim from `crates/_3tched-fs/README.md`. Its relative links point into the repository.

{{#include ../../../../crates/_3tched-fs/README.md}}

