# op-mcp-door

> TLS-only MCP Streamable HTTP endpoint on the door; every tool call is a 3tchedFS call-file write

| | |
|---|---|
| Path | `crates/op-mcp-door` |
| Package | `op-mcp-door` |
| Workspace member | yes |
| Source lines | 6444 |
| Entry | `crates/op-mcp-door/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

`op-mcp-door`: the external MCP endpoint on the door.

TLS-only MCP Streamable HTTP in front; 3tchedFS call files behind. The
door opens no gRPC channel, D-Bus connection or bridge socket: whatever
serves a FUSE call behind the mount is not its concern.
Spec: `.kiro/specs/mcp-door-adapter/`.

## Binaries

- `op-mcp-door`

## Top-level modules (15)

`app`, `audit`, `canonical`, `catalog`, `classify`, `config`, `encode`, `fusecall`, `grants`, `identity`, `mcp`, `policy`, `readiness`, `server`, `toolsets`

## Path dependencies

- [op-identity](op-identity.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_mcp_door` rustdoc](../api/op_mcp_door/index.html).
The link works only after that build; `cargo doc` is not run by default.

