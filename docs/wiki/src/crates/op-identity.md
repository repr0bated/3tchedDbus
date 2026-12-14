# op-identity

> (no description in Cargo.toml)

| | |
|---|---|
| Path | `crates/op-identity` |
| Package | `op-identity` |
| Workspace member | yes |
| Source lines | 6307 |
| Entry | `crates/op-identity/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Identity crate – WireGuard pubkey as identity + OAuth token cache via
org.freedesktop.secrets. Zero passwords; the WireGuard handshake is the login.

## Binaries

- `op-decoy-browser-carrier`
- `op-decoy-issuer`
- `op-identity-accept`
- `op-identity-headers`

## Top-level modules (18)

`browser_route_carrier`, `browser_route_lease`, `decoy_browser_route`, `depreciated-wg`, `gcloud_auth`, `identity_projection_reads_tests`, `identity_vault`, `issued_identity`, `oracle_assertion`, `recovery`, `registration`, `schema_bridge`, `sealed_id`, `session`, `session_genesis`, `session_projection`, `wg`, `wireguard`

## Path dependencies

- [op-core](op-core.md)

## Used by

- [op-assistant-grpc](op-assistant-grpc.md)
- [op-chat-responder](op-chat-responder.md)
- [op-cognitive](op-cognitive.md)
- [op-cozo-store](op-cozo-store.md)
- [op-dbus-cli](op-dbus-cli.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-mcp-door](op-mcp-door.md)
- [op-services](op-services.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_identity` rustdoc](../api/op_identity/index.html).
The link works only after that build; `cargo doc` is not run by default.

