# _3tched-fs

> Schema-driven FUSE projection over authoritative typed OP-DBUS blobs

| | |
|---|---|
| Path | `crates/_3tched-fs` |
| Package | `_3tched-fs` |
| Workspace member | yes |
| Source lines | 20614 |
| Entry | `crates/_3tched-fs/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Shared binary discovery, bounded execution, and the fused filesystem.

The fused filesystem is the runtime mirror of the sealed blobs. A read
through the mount is the shared-memory object.

## Binaries

- `3tched-fs`

## Top-level modules (21)

`dispatch`, `duplex`, `fuse_buffers`, `fuse_duplex`, `fuse_fs`, `fuse_process`, `fuse_publication`, `fused_mount`, `invocation`, `ipfs`, `mcp`, `model`, `mounted`, `namespace`, `publication`, `remote_duplex`, `source`, `store`, `threetched-surface`, `typed_bindings`, `typed_runtime`

## Used by

- [op-chat-interface](op-chat-interface.md)
- [op-dbus-cli](op-dbus-cli.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-plugins](op-plugins.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`_3tched_fs` rustdoc](../api/_3tched_fs/index.html).
The link works only after that build; `cargo doc` is not run by default.

## README

Included verbatim from `crates/_3tched-fs/README.md`. Its relative links point into the repository.

{{#include ../../../../crates/_3tched-fs/README.md}}

