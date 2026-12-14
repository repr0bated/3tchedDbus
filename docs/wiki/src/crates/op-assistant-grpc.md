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

## Path dependencies

- [op-cognitive](op-cognitive.md)
- [op-identity](op-identity.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_assistant_grpc` rustdoc](../api/op_assistant_grpc/index.html).
The link works only after that build; `cargo doc` is not run by default.

