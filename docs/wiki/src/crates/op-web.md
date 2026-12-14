# op-web

> Unified web server for op-dbus-v2 - consolidates all HTTP services

| | |
|---|---|
| Path | `crates/op-web` |
| Package | `op-web` |
| Workspace member | yes |
| Source lines | 12891 |
| Entry | `crates/op-web/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-web: Unified Web Server for op-dbus-v2

This crate consolidates ALL HTTP services into a single server:
- REST API for tools, agents, chat, status
- WebSocket for real-time chat
- SSE for streaming events
- Static file serving for web UI

#### Architecture

```text
┌─────────────────────────────────────────────────────────────────┐
│                      op-web Server (:8080)                       │
├─────────────────────────────────────────────────────────────────┤
│  /api/health     - Health check                                 │
│  /api/status     - System status                                │
│  /api/tools      - Tool registry                                │
│  /api/agents     - Agent management                             │
│  /api/chat       - Chat API                                     │
│  /api/events     - SSE event stream                             │
│  /ws             - WebSocket chat                               │
│  /               - Static files (WASM frontend)                 │
└─────────────────────────────────────────────────────────────────┘
```

## Binaries

- `op-web-server`

## Top-level modules (20)

`chat_store`, `door_proxy`, `email`, `groups_admin`, `handlers`, `middleware`, `orchestrator`, `privacy_container`, `privacy_network`, `privacy_openflow`, `privacy_routes`, `routes`, `sse`, `sse_tests`, `state`, `state_manager_client`, `state_tree`, `users`, `websocket`, `wireguard`

## Path dependencies

- [op-agents](op-agents.md)
- [op-cozo-store](op-cozo-store.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-llm](op-llm.md)
- [op-mcp-aggregator](op-mcp-aggregator.md)
- [op-state-store](op-state-store.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_web` rustdoc](../api/op_web/index.html).
The link works only after that build; `cargo doc` is not run by default.

