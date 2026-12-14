# op-assistant-grpc

> gRPC gateway for Assistant integration with D-Bus first transport and RPC fallback

| | |
|---|---|
| Path | `crates/op-assistant-grpc` |
| Package | `op-assistant-grpc` |
| Workspace member | yes |
| Source lines | 2962 |
| Entry | `crates/op-assistant-grpc/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-assistant-grpc — gRPC gateway for Assistant integration.

Architecture:
```text
 gRPC Client  →  AssistantGrpcServer  →  Transport (D-Bus | HTTP-RPC)  →  Assistant
```

- Authentication verifies session genesis against the identity projection
  (same gate as op-cognitive).
- Primary transport is D-Bus; falls back to JSON-RPC over HTTP when D-Bus is unavailable.
- Each Assistant API surface (agents, sessions, tasks, models, cron, soul, namespace,
  memory) is exposed as its own gRPC service.

## Binaries

- `op-assistant-grpc`

## Top-level modules (17)

`agents`, `auth`, `client`, `cognitive_client`, `convert`, `cron`, `dbus_service`, `error`, `incus`, `memory`, `models`, `namespace`, `server`, `sessions`, `soul`, `tasks`, `transport`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-assistant-grpc/src/agents.rs`: AgentService implementation. Proxies all calls into the Assistant via the Public: struct `AgentServiceImpl`.
- `crates/op-assistant-grpc/src/auth.rs`: Admission for the retired standalone Assistant compatibility transport. Public: WIREGUARD_PUBKEY_HEADER `&str`, struct `WireGuardIdentity`, fn `wireguard_auth_interceptor`.
- `crates/op-assistant-grpc/src/bin/op-assistant-grpc.rs`: op-assistant-grpc — gRPC gateway for the self-hosted Assistant.
- `crates/op-assistant-grpc/src/client.rs`: Assistant client wrapper. Thin convenience layer on top of [`Transport`] Public: struct `AssistantClient`, fn `unwrap_jsonrpc`.
- `crates/op-assistant-grpc/src/cognitive_client.rs`: Client of the cognitive owner over the session-bus plugin socket. Public: DEFAULT_SESSION_BUS_ADDRESS `&str`, fn `default_cognitive_bus_address`, struct `CognitivePluginClient`.
- `crates/op-assistant-grpc/src/convert.rs`: Shared helpers for converting between JSON values returned by the Assistant Public: fn `str_field`, fn `u32_field`, fn `u64_field`, fn `bool_field`, fn `opt_str`, fn `string_list`, fn `ts_field`, fn `struct_to_json`, fn `pvalue_to_json`, fn `json_to_struct`, fn `json_to_pvalue`, fn `opt_struct`.
- `crates/op-assistant-grpc/src/cron.rs`: CronService implementation. Public: struct `CronServiceImpl`.
- `crates/op-assistant-grpc/src/dbus_service.rs`: D-Bus side of the Assistant gateway. Exposes a generic `call(method, Public: struct `AssistantDbusService`, fn `serve`.
- `crates/op-assistant-grpc/src/error.rs`: Public: enum `AssistantError`, fn `map_http_status`, type `Result`.
- `crates/op-assistant-grpc/src/incus.rs`: Host gRPC-bridge endpoint + Xray schema-tag routing. Public: DEFAULT_GRPC_ENDPOINT `&str`, DEFAULT_WG_XRAY_ENDPOINT `&str`, DEFAULT_XRAY_MCP_ENDPOINT `&str`, ENV_RPC_ENDPOINT `&str`, ENV_XRAY_MCP `&str`, HEADER_GENESIS `&str`, HEADER_FOOTPRINT `&str`, HEADER_TRACE_ID `&str`, struct `SchemaTags`.
- `crates/op-assistant-grpc/src/lib.rs`: op-assistant-grpc — gRPC gateway for Assistant integration. Public: mod `agents`, mod `auth`, mod `client`, mod `cognitive_client`, mod `convert`, mod `cron`, mod `dbus_service`, mod `error`, mod `incus`, mod `memory`, mod `models`, mod `namespace`, and 6 more.
- `crates/op-assistant-grpc/src/memory.rs`: MemoryService implementation. Public: struct `MemoryServiceImpl`, fn `ensure_namespace`.
- `crates/op-assistant-grpc/src/models.rs`: ModelService implementation. Public: struct `ModelServiceImpl`.
- `crates/op-assistant-grpc/src/namespace.rs`: NamespaceMemoryService — agent → namespace mapping plus the namespace Public: struct `NamespaceMemoryServiceImpl`.
- `crates/op-assistant-grpc/src/server.rs`: Tonic gRPC server wiring. Registers every Assistant gateway service, Public: DEFAULT_GRPC_PORT `u16`, DEFAULT_GRPC_HOST `&str`, struct `ServerConfig`, struct `AssistantGrpcServer`, fn `run_grpc_server`.
- `crates/op-assistant-grpc/src/sessions.rs`: SessionService implementation. Public: struct `SessionServiceImpl`.
- `crates/op-assistant-grpc/src/soul.rs`: SoulService — persistent agent identity. Public: struct `SoulServiceImpl`.
- `crates/op-assistant-grpc/src/tasks.rs`: TaskService implementation. Public: struct `TaskServiceImpl`.
- `crates/op-assistant-grpc/src/transport.rs`: D-Bus first transport layer for the Assistant compatibility client. Public: DEFAULT_DBUS_NAME `&str`, DEFAULT_DBUS_PATH `&str`, DEFAULT_RPC_ENDPOINT `&str`, DEFAULT_HTTP_TIMEOUT_SECS `u64`, struct `TransportConfig`, enum `TransportKind`, struct `Transport`.

## Path dependencies

- [op-cognitive](op-cognitive.md)
- [op-identity](op-identity.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_assistant_grpc` rustdoc](../api/op_assistant_grpc/index.html).
The link works only after that build; `cargo doc` is not run by default.

