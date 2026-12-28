# op-chat

> Chat functionality and LLM integration for op-dbus-v2

| | |
|---|---|
| Path | `crates/op-chat` |
| Package | `op-chat` |
| Workspace member | yes |
| Source lines | 21676 |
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

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-chat/src/actor.rs`: Chat Actor - Central message processor Public: struct `ChatActorConfig`, enum `RpcRequest`, struct `RpcResponse`, struct `ChatActorHandle`, struct `ChatActor`.
- `crates/op-chat/src/agent_tools.rs`: Agent Tools - Register agent-based tools with the ToolRegistry Public: struct `AgentInfo`, fn `register_context_agents`, struct `AgentOperationTool`, fn `get_default_agents`, fn `register_agent_management_tools`, struct `ListAgentsTool`, fn `register_all_agent_tools`.
- `crates/op-chat/src/bin/chat_send_client.rs`: Minimal end-to-end test client for the Chat_Route (ChatService).
- `crates/op-chat/src/chat_service.rs`: ChatService gRPC server implementation. Public: struct `ChatServiceImpl`.
- `crates/op-chat/src/forced_execution.rs`: Forced Tool Execution - Anti-Hallucination Architecture Public: struct `HallucinationCheck`, struct `HallucinationIssue`, enum `HallucinationType`, enum `IssueSeverity`, struct `ForcedExecutionOrchestrator`, struct `ToolCall`, struct `ToolCallResult`, struct `SequenceExecutionResult`, struct `TurnStats`, fn `parse_tool_calls`, fn `detect_raw_text_output`.
- `crates/op-chat/src/forced_tool_pipeline.rs`: Forced Tool Execution Pipeline Public: struct `PipelineResult`, struct `ForcedToolPipeline`.
- `crates/op-chat/src/lib.rs`: op-chat: Chat Orchestration Layer Public: mod `actor`, mod `agent_tools`, mod `chat_service`, mod `forced_execution`, mod `forced_tool_pipeline`, mod `memory_loop`, mod `nl_admin`, mod `orchestration`, mod `session`, mod `system_prompt`, mod `tool_executor`.
- `crates/op-chat/src/memory_loop.rs`: Memory Loop — Hierarchical memory injection + post-turn persistence Public: CHATBOT_SOUL_ID `&str`, enum `MemoryCategory`, struct `SessionMemory`, struct `MemoryLoop`, fn `inject_memory_into_messages`.
- `crates/op-chat/src/nl_admin.rs`: Natural Language Server Administration Public: struct `ExtractedToolCall`, enum `ToolCallSource`, struct `NLAdminResult`, struct `ToolExecutionResult`, struct `ToolCallParser`, struct `NLAdminOrchestrator`.
- `crates/op-chat/src/orchestration/error.rs`: Comprehensive error types for orchestration Public: enum `ErrorCode`, struct `OrchestrationError`, struct `RetryInfo`, type `OrchestrationResult`, trait `ResultExt`.
- `crates/op-chat/src/orchestration/grpc_pool.rs`: gRPC Agent Pool - Production Implementation Public: struct `AgentPoolConfig`, enum `CircuitState`, struct `StreamChunk`, enum `StreamType`, struct `GrpcAgentPool`, struct `AgentOperation`, struct `AgentOperationResult`, struct `PoolStatus`, struct `AgentHealth`.
- `crates/op-chat/src/orchestration/mod.rs`: Orchestration Module - Unified execution coordination Public: mod `error`, mod `grpc_pool`, mod `proto`, mod `services`, mod `skills`, mod `workstack_executor`, struct `VerifiedScope`, type `ScopeFuture`, trait `ScopeVerifier`, enum `ExecutionControl`, trait `WorkstackEventSink`, fn `builtin_workstacks`.
- `crates/op-chat/src/orchestration/proto/mod.rs`: Public: mod `op_chat_orchestration`, mod `op_chat_chat`, FILE_DESCRIPTOR_SET `&[u8]`.
- `crates/op-chat/src/orchestration/proto/op_chat.chat.rs`: Public: struct `SendRequest`, struct `ApproveRequest`, struct `CancelRequest`, struct `ChatFrame`, mod `chat_frame`, struct `UiMessagePart`, struct `ApprovalRequired`, struct `StreamError`, struct `Heartbeat`, struct `StreamDone`, struct `ApproveResponse`, struct `CancelResponse`, and 2 more.
- `crates/op-chat/src/orchestration/proto/op_chat.orchestration.rs`: Public: struct `StartSessionRequest`, struct `StartSessionResponse`, struct `EndSessionRequest`, struct `EndSessionResponse`, struct `HealthCheckRequest`, struct `HealthCheckResponse`, struct `WatchAgentsRequest`, struct `AgentStatusEvent`, struct `ShutdownRequest`, struct `ShutdownResponse`, struct `AgentInfo`, struct `AgentError`, and 112 more.
- `crates/op-chat/src/orchestration/services/agent_execution.rs`: AgentExecution gRPC service implementation.
- `crates/op-chat/src/orchestration/services/agent_lifecycle.rs`: AgentLifecycle gRPC service implementation.
- `crates/op-chat/src/orchestration/services/backend_architect.rs`: BackendArchitectService gRPC implementation
- `crates/op-chat/src/orchestration/services/context_manager.rs`: ContextManagerService gRPC implementation
- `crates/op-chat/src/orchestration/services/memory_service.rs`: MemoryService gRPC service implementation.
- `crates/op-chat/src/orchestration/services/mod.rs`: Orchestration gRPC Services Public: mod `agent_execution`, mod `agent_lifecycle`, mod `backend_architect`, mod `context_manager`, mod `memory_service`, mod `rust_pro`, mod `sequential_thinking`, mod `workstack`, struct `MemoryEntry`, struct `ThinkingChain`, struct `ThoughtEntry`, enum `ChainStatusInternal`, and 4 more.
- `crates/op-chat/src/orchestration/services/rust_pro.rs`: RustProService gRPC implementation
- `crates/op-chat/src/orchestration/services/sequential_thinking.rs`: SequentialThinkingService gRPC service implementation.
- `crates/op-chat/src/orchestration/services/workstack.rs`: WorkstackService gRPC implementation
- `crates/op-chat/src/orchestration/skills.rs`: Skills System - Knowledge augmentation for tool execution Public: struct `SkillMetadata`, struct `SkillContext`, struct `SkillConstraint`, enum `ConstraintType`, struct `Skill`, struct `SkillRegistry`.
- `crates/op-chat/src/orchestration/workstack_executor.rs`: Workstack Executor - Production Implementation Public: struct `Workstack`, struct `WorkstackPhase`, struct `PhaseToolCall`, enum `PhaseStatus`, struct `PhaseResult`, struct `ToolResult`, struct `AgentResult`, struct `WorkstackResult`, enum `WorkstackEvent`, trait `ToolExecutor`, struct `WorkstackExecutor`, enum `ExecutionStatus`, and 1 more.
- `crates/op-chat/src/session.rs`: Chat session management Public: struct `ChatSession`, struct `SessionManager`, struct `SessionInfo`.
- `crates/op-chat/src/system_prompt.rs`: System Prompt Generator Public: fn `load_custom_prompt`, fn `save_custom_prompt`, fn `invalidate_prompt_cache`, fn `get_fixed_prompt`, fn `generate_system_prompt`, fn `generate_minimal_prompt`, fn `create_session_with_system_prompt`, fn `get_prompt_metadata`, struct `PromptMetadata`.
- `crates/op-chat/src/tool_executor.rs`: Tool Executor with Tracking and Rate Limiting Public: struct `RateLimitConfig`, struct `TrackedToolExecutor`, struct `TrackedResult`.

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

