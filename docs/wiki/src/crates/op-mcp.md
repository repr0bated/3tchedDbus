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

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-mcp/src/agents_server.rs`: Agents MCP Server - D-Bus First Architecture Public: struct `DiscoveredAgent`, struct `AgentTool`, struct `AgentsServer`.
- `crates/op-mcp/src/blob_schema.rs`: Read-only MCP tools over the sealed plugin-blob catalog. Public: struct `BlobSchemaExecutor`, fn `read_schema_resource`.
- `crates/op-mcp/src/cognitive_bridge.rs`: Bridge-backed tool executor: the fan-in proxy's engine. Public: struct `BridgeToolExecutor`, struct `MergedToolExecutor`.
- `crates/op-mcp/src/compact.rs`: Compact Mode Public: struct `PrewarmedOpToolsExecutor`, type `LazyOpToolsExecutor`, struct `SessionContext`, struct `CompactServer`, fn `compact_tools_schema`, fn `run_compact_stdio_server`, fn `run_compact_unix_server`.
- `crates/op-mcp/src/external_client.rs`: External MCP Client - Connect to and introspect other MCP servers Public: struct `ExternalMcpConfig`, enum `ExternalMcpTransport`, enum `AuthMethod`, struct `ExternalTool`, struct `ExternalMcpClient`, struct `ExternalMcpManager`.
- `crates/op-mcp/src/grpc/client.rs`: gRPC Client for MCP Public: struct `GrpcClientConfig`, struct `GrpcClient`.
- `crates/op-mcp/src/grpc/mod.rs`: gRPC Transport for op-mcp Public: mod `proto`.
- `crates/op-mcp/src/grpc/server.rs`: gRPC Server Transport with Infrastructure Integration Public: struct `GrpcConfig`, struct `GrpcTransport`, fn `run_grpc_server`, fn `run_grpc_server_lightweight`.
- `crates/op-mcp/src/grpc/service.rs`: MCP gRPC Service Implementation Public: struct `GrpcInfrastructure`, struct `McpGrpcService`.
- `crates/op-mcp/src/lib.rs`: op-mcp: MCP protocol and tool-runtime library. Public: mod `agents_server`, mod `blob_schema`, mod `cognitive_bridge`, mod `compact`, mod `external_client`, mod `protocol`, mod `resources`, mod `server`, mod `transport`, mod `tool_registry`, mod `grpc`, PROTOCOL_VERSION `&str`, and 3 more.
- `crates/op-mcp/src/protocol.rs`: MCP Protocol Types Public: struct `McpRequest`, struct `McpResponse`, struct `JsonRpcError`, type `McpError`.
- `crates/op-mcp/src/resources.rs`: Resource Registry for MCP Public: struct `ResourceInfo`, struct `ResourceTemplateInfo`, struct `ResourceRegistry`.
- `crates/op-mcp/src/server.rs`: Unified MCP Server Public: struct `McpServerConfig`, struct `ToolInfo`, trait `ToolExecutor`, struct `DefaultToolExecutor`, struct `McpServer`.
- `crates/op-mcp/src/tool_registry.rs`: Tool Registry - All Tools Always Loaded Public: struct `ToolDescriptor`, trait `Tool`, type `BoxedTool`, struct `ToolRegistry`, struct `RegistryExecutor`.
- `crates/op-mcp/src/transport/http.rs`: HTTP Transport Public: trait `AuthValidator`, struct `EnvAllowListValidator`, struct `HttpTransport`, struct `SseTransport`, struct `HttpSseTransport`.
- `crates/op-mcp/src/transport/mod.rs`: Transport Layer Public: trait `McpHandler`, trait `Transport`.
- `crates/op-mcp/src/transport/stdio.rs`: Stdio Transport Public: struct `StdioTransport`.
- `crates/op-mcp/src/transport/websocket.rs`: WebSocket Transport Public: struct `WebSocketTransport`.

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

