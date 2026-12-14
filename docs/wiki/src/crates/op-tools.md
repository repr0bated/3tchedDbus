# op-tools

> Tool registry and execution for op-dbus-v2

| | |
|---|---|
| Path | `crates/op-tools` |
| Package | `op-tools` |
| Workspace member | yes |
| Source lines | 11870 |
| Entry | `crates/op-tools/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-tools: Tool Registry and Execution

Provides the tool registry, built-in tools, and HTTP router.

#### Security

Security is enforced at the ACCESS level, not command level:
- **Unrestricted (Admin)**: Full access - can run any command
- **Restricted**: Limited read-only access for untrusted users

The chatbot is designed to be a full system administrator.
Rate limiting prevents runaway loops.

#### Orchestration Plugin

The `orchestration_plugin` module provides hooks for tracking all activity:
- Tool executions (commands, file ops, etc.)
- LLM decisions and tool calls
- Session lifecycle events

This integrates with snowball for immutable audit logging.

## Binaries

- `op-packagekit-install`

## Top-level modules (10)

`builtin`, `discovery`, `dynamic_tool`, `mcptools`, `orchestration_plugin`, `registry`, `router`, `security`, `tool`, `validation`

## Path dependencies

- [op-agents](op-agents.md)
- [op-core](op-core.md)
- [op-http](op-http.md)
- [op-inspector](op-inspector.md)
- [op-introspection](op-introspection.md)
- [op-network](op-network.md)

## Used by

- [op-chat](op-chat.md)
- [op-dynamic-loader](op-dynamic-loader.md)
- [op-mcp](op-mcp.md)
- [op-web](op-web.md)
- [op-workflows](op-workflows.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_tools` rustdoc](../api/op_tools/index.html).
The link works only after that build; `cargo doc` is not run by default.

