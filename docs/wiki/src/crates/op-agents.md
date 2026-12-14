# op-agents

> Secure agent registry and D-Bus agent implementations for op-dbus-v2

| | |
|---|---|
| Path | `crates/op-agents` |
| Package | `op-agents` |
| Workspace member | yes |
| Source lines | 30369 |
| Entry | `crates/op-agents/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-agents: Agent implementations for op-dbus

This crate provides agent types and the factory function to create them.
Agents are domain-specific AI assistants that can be invoked via D-Bus or MCP.

## Binaries

- `dbus-agent`
- `dbus-agent-manager`
- `gen-agent-defs`
- `op-agent-manager`

## Top-level modules (16)

`agent_catalog`, `agent_registry`, `agent_schema`, `agents`, `dbus_service`, `dynamic`, `execution_plan`, `generator`, `historical_sources`, `inference`, `judgment`, `object_graph`, `recipes`, `router`, `security`, `unified`

## Path dependencies

- [op-state-store](op-state-store.md)

## Used by

- [op-chat](op-chat.md)
- [op-cognitive](op-cognitive.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-plugins](op-plugins.md)
- [op-tools](op-tools.md)
- [op-web](op-web.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_agents` rustdoc](../api/op_agents/index.html).
The link works only after that build; `cargo doc` is not run by default.

