# op-chat

> Chat functionality and LLM integration for op-dbus-v2

| | |
|---|---|
| Path | `crates/op-chat` |
| Package | `op-chat` |
| Workspace member | yes |
| Source lines | 21669 |
| Entry | `crates/op-chat/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-chat: Chat Orchestration Layer

This crate provides:
- ChatActor: Central message processor
- TrackedToolExecutor: Tool execution with tracking
- ForcedExecutionOrchestrator: Hallucination detection
- NLAdminOrchestrator: Natural language server administration
- SessionManager: Conversation state management

## Binaries

- `chat_send_client`
- `list_tools_client`

## Top-level modules (11)

`actor`, `agent_tools`, `chat_service`, `forced_execution`, `forced_tool_pipeline`, `memory_loop`, `nl_admin`, `orchestration`, `session`, `system_prompt`, `tool_executor`

## Path dependencies

- [op-agents](op-agents.md)
- [op-cognitive](op-cognitive.md)
- [op-core](op-core.md)
- [op-execution-tracker](op-execution-tracker.md)
- [op-llm](op-llm.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_chat` rustdoc](../api/op_chat/index.html).
The link works only after that build; `cargo doc` is not run by default.

