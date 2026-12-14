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

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-tools/src/bin/op-packagekit-install.rs`: Install packages via PackageKit D-Bus (no CLI fallbacks).
- `crates/op-tools/src/builtin/agent_tool.rs`: Agent Tool - D-Bus Agent Registration and Runtime Controls Public: enum `BusType`, struct `AgentConnectionRegistry`, struct `DbusAgentExecutor`, trait `AgentExecutor`, struct `AgentTool`, struct `AgentDef`, AGENT_DEFINITIONS `&[AgentDef]`, fn `register_agent_tool`, fn `register_all_agents`, fn `create_agent_tool`, fn `create_agent_tool_with_executor`.
- `crates/op-tools/src/builtin/anydesk.rs`: AnyDesk tools use the runit D-Bus owner for service state and control. Public: fn `register_anydesk_tools`.
- `crates/op-tools/src/builtin/code_search.rs`: Context-Aware Code Search Integration Public: struct `CodeContext`, struct `CodeSnippet`, fn `inject_code_context`, fn `augment_arguments_with_context`.
- `crates/op-tools/src/builtin/dbus_introspection.rs`: D-Bus introspection tools (granular APIs). Public: fn `register_dbus_introspection_tools`.
- `crates/op-tools/src/builtin/file.rs`: File Tools with Access Level Security Public: fn `register_file_tools`, struct `SecureFileTool`, type `FileTool`.
- `crates/op-tools/src/builtin/gcloud_tools.rs`: GCloud CLI introspection tools. Public: fn `register_gcloud_tools`.
- `crates/op-tools/src/builtin/mod.rs`: Built-in tools for op-dbus Public: mod `agent_tool`, mod `response_tools`, mod `anydesk`, mod `code_search`, mod `dbus_introspection`, mod `file`, mod `gcloud_tools`, mod `ovs_tools`, mod `rtnetlink_tools`, mod `shell`, mod `sv`, fn `register_all_builtin_tools`, and 1 more.
- `crates/op-tools/src/builtin/ovs_tools.rs`: OVS Tools for Chat Interface Public: struct `TestTool`, struct `OvsListBridgesTool`, struct `OvsListDatapathsTool`, struct `OvsListVportsTool`, struct `OvsCapabilitiesTool`, struct `OvsDumpFlowsTool`, struct `OvsCreateBridgeTool`, struct `OvsDeleteBridgeTool`, struct `OvsAddPortTool`, struct `OvsListPortsTool`, fn `register_ovs_tools`, struct `OvsGetBridgeInfoTool`, and 6 more.
- `crates/op-tools/src/builtin/response_tools.rs`: Response Tools - Force LLM to use tools for all responses Public: struct `LlmResponse`, struct `ResponseAccumulator`, fn `init_response_accumulator`, fn `get_response_accumulator`, fn `get_response_accumulator`, struct `RespondToUserTool`, struct `CannotPerformTool`, struct `RequestClarificationTool`, fn `create_response_tools`.
- `crates/op-tools/src/builtin/rtnetlink_tools.rs`: Rtnetlink tools - native network interface and route management Public: struct `RtnetlinkListInterfacesTool`, struct `RtnetlinkGetDefaultRouteTool`, struct `RtnetlinkAddAddressTool`, struct `RtnetlinkLinkUpTool`, struct `RtnetlinkLinkDownTool`, struct `RtnetlinkSetMacAddressTool`, struct `RtnetlinkAddDefaultRouteTool`, struct `RtnetlinkDelDefaultRouteTool`, struct `RtnetlinkFlushAddressesTool`, fn `register_rtnetlink_tools`.
- `crates/op-tools/src/builtin/shell.rs`: Shell Execution Tool with Access Level Security Public: struct `ShellExecuteTool`, struct `ShellExecuteBatchTool`, fn `register_shell_tools`.
- `crates/op-tools/src/builtin/sv.rs`: Runit service-management tools, exposed to agents over the tool registry. Public: struct `SvStartServiceTool`, struct `SvStopServiceTool`, struct `SvRestartServiceTool`, struct `SvStatusTool`, struct `SvListServicesTool`, fn `register_sv_tools`.
- `crates/op-tools/src/discovery/mod.rs`: Tool Discovery System Public: mod `projection_engine`, mod `sources`, enum `SourceType`, struct `ToolSourceInfo`, enum `DiscoveryCachePolicy`, trait `ToolDiscoverySource`, struct `BuiltinToolSource`, struct `DiscoveryStats`, struct `ToolDiscoverySystem`.
- `crates/op-tools/src/discovery/projection_engine.rs`: Projection Engine - Auto-Discovery of D-Bus APIs as tools Public: struct `ProjectionEngine`.
- `crates/op-tools/src/discovery/sources/agent.rs`: Agent Discovery Source Public: struct `AgentDiscoverySource`.
- `crates/op-tools/src/discovery/sources/dbus.rs`: D-Bus Discovery Source Public: struct `DbusDiscoverySource`, enum `BusType`.
- `crates/op-tools/src/discovery/sources/mod.rs`: Discovery Sources
- `crates/op-tools/src/discovery/sources/plugin.rs`: Plugin Discovery Source Public: struct `PluginDiscoverySource`.
- `crates/op-tools/src/dynamic_tool.rs`: Public: struct `DynamicDbusTool`.
- `crates/op-tools/src/lib.rs`: op-tools: Tool Registry and Execution Public: mod `builtin`, mod `discovery`, mod `dynamic_tool`, mod `orchestration_plugin`, mod `registry`, mod `router`, mod `security`, mod `tool`, mod `validation`, enum `ToolsError`, fn `register_builtin_tools`.
- `crates/op-tools/src/mcptools.rs`: MCP Tools integration via the mcptools CLI. Public: fn `register_mcp_tools`.
- `crates/op-tools/src/orchestration_plugin.rs`: Orchestration Activity Plugin Public: struct `ToolExecutedEvent`, struct `ToolExecutionResult`, struct `LlmDecisionEvent`, struct `TokenUsage`, struct `SessionEvent`, enum `SessionEventType`, trait `OrchestrationActivityPlugin`, struct `OrchestrationPluginRegistry`, fn `init_orchestration_registry`, fn `get_orchestration_registry`, fn `create_tool_event`, struct `LoggingActivityPlugin`, and 1 more.
- `crates/op-tools/src/registry.rs`: Tool Registry Public: struct `ToolDefinition`, struct `RegistryStats`, struct `ToolRegistry`.
- `crates/op-tools/src/router.rs`: Tools Router - HTTP endpoints for tool management Public: struct `ToolsState`, fn `create_router`, struct `ToolsServiceRouter`.
- `crates/op-tools/src/security.rs`: Security Module for Tool Execution - Access Level Control Public: enum `SecurityError`, enum `AccessLevel`, struct `ToolSecurityProfile`, NATIVE_ALTERNATIVES `&[`, fn `get_native_recommendation`, struct `SecurityValidator`, fn `init_security_validator`, fn `get_security_validator`, fn `get_security_validator`.
- `crates/op-tools/src/tool.rs`: Core Tool trait and types Public: enum `SecurityLevel`, trait `Tool`, type `BoxedTool`, struct `SimpleTool`.
- `crates/op-tools/src/validation.rs`: Input Validation and Sanitization for Tool Execution Public: FORBIDDEN_CHARS `&[char]`, MAX_PATH_LENGTH `usize`, MAX_COMMAND_LENGTH `usize`, MAX_ARGS_LENGTH `usize`, MAX_INPUT_LENGTH `usize`, struct `ValidationConfig`, struct `InputValidator`, struct `ValidatedInput`.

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

