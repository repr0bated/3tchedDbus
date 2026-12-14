# op-mcp

> MCP protocol, tool-registry, and transport library for bridge-owned frontends

| | |
|---|---|
| Path | `crates/op-mcp` |
| Package | `op-mcp` |
| Workspace member | yes |
| Source lines | 6730 |
| Entry | `crates/op-mcp/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-mcp: MCP protocol and tool-runtime library.

The crate owns no production listener binary. `op-grpc-bridge` owns the
authenticated external MCP frontend and uses these protocol/tool primitives
for embedded execution. Library consumers can compose the following modes:
- **Compact**: 5 meta-tools with per-request lazy tool loading (recommended for LLMs)
- **Agents**: Always-on cognitive agents (memory, sequential_thinking, etc.)
- **Full**: All tools directly exposed (may hit client limits)
- **BlobSchema**: sealed plugin-blob catalog (schema/manifest/methods)

Supports multiple transports:
- Stdio (standard MCP transport)
- HTTP (REST endpoints)
- SSE (Server-Sent Events)
- HTTP+SSE (bidirectional)
- WebSocket (full duplex)
- gRPC (high-performance RPC)

## Top-level modules (11)

`agents_server`, `blob_schema`, `cognitive_bridge`, `compact`, `external_client`, `grpc`, `protocol`, `resources`, `server`, `tool_registry`, `transport`

## Path dependencies

- [op-blob](op-blob.md)
- [op-core](op-core.md)
- [op-introspection](op-introspection.md)
- [op-tools](op-tools.md)

## Used by

- [op-cognitive](op-cognitive.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_mcp` rustdoc](../api/op_mcp/index.html).
The link works only after that build; `cargo doc` is not run by default.

## README

Included verbatim from `crates/op-mcp/README.md`. Its relative links point into the repository.

{{#include ../../../../crates/op-mcp/README.md}}

