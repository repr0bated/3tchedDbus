# op-jsonrpc

> JSON-RPC server with OVSDB and NonNet database support for op-dbus-v2

| | |
|---|---|
| Path | `crates/op-jsonrpc` |
| Package | `op-jsonrpc` |
| Workspace member | yes |
| Source lines | 1225 |
| Entry | `crates/op-jsonrpc/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-jsonrpc: JSON-RPC server with OVSDB and NonNet support

This crate provides:
- JSON-RPC 2.0 server over Unix sockets
- OVSDB client for Open vSwitch integration
- NonNet database for non-network plugin state

## Top-level modules (3)

`ovsdb`, `protocol`, `server`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-jsonrpc/src/lib.rs`: op-jsonrpc: JSON-RPC server with OVSDB and NonNet support Public: mod `ovsdb`, mod `protocol`, mod `server`, mod `prelude`.
- `crates/op-jsonrpc/src/ovsdb.rs`: OVSDB JSON-RPC client for Open vSwitch integration Public: struct `OvsdbDbusClient`.
- `crates/op-jsonrpc/src/protocol.rs`: JSON-RPC 2.0 protocol types Public: struct `JsonRpcRequest`, struct `JsonRpcResponse`, struct `JsonRpcError`, mod `error_codes`, fn `parse_request`.
- `crates/op-jsonrpc/src/server.rs`: JSON-RPC server implementation Public: type `HandlerFn`, struct `JsonRpcServerConfig`, struct `JsonRpcServer`.

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_jsonrpc` rustdoc](../api/op_jsonrpc/index.html).
The link works only after that build; `cargo doc` is not run by default.

