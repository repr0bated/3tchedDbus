# op-gateway

> MCP Gateway with WireGuard authentication and smart routing

| | |
|---|---|
| Path | `crates/op-gateway` |
| Package | `op-gateway` |
| Workspace member | yes |
| Source lines | 1877 |
| Entry | `crates/op-gateway/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-gateway: MCP Gateway with WireGuard authentication and smart routing

## Top-level modules (4)

`encrypted_storage`, `error`, `mcp_gateway`, `wireguard_auth`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-gateway/src/encrypted_storage.rs`: Encrypted storage for WireGuard keys using Btrfs subvolumes Public: struct `EncryptedStorageConfig`, struct `KdfParams`, struct `EncryptedKeyStorage`, struct `EncryptedKeyEntry`, enum `KeyType`, struct `StorageStats`.
- `crates/op-gateway/src/error.rs`: Error types for op-gateway Public: enum `GatewayError`.
- `crates/op-gateway/src/lib.rs`: op-gateway: MCP Gateway with WireGuard authentication and smart routing Public: mod `encrypted_storage`, mod `mcp_gateway`, mod `wireguard_auth`.
- `crates/op-gateway/src/mcp_gateway.rs`: Legacy MCP gateway route selection Public: struct `RoutingDecision`, enum `AccessLevel`, struct `McpClientInfo`, struct `McpSession`, struct `McpGatewayManager`.
- `crates/op-gateway/src/wireguard_auth.rs`: WireGuard authentication and session management integration Public: struct `WireGuardDatabase`, struct `WireGuardSession`, struct `WireGuardStats`, struct `WireGuardAuthManager`, struct `SimdCryptoEngine`, struct `ClientInfo`, struct `SessionFilter`.

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_gateway` rustdoc](../api/op_gateway/index.html).
The link works only after that build; `cargo doc` is not run by default.

