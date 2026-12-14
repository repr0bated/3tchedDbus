# op-workflows

> Workflow engine with plugin/service nodes for op-dbus-v2

| | |
|---|---|
| Path | `crates/op-workflows` |
| Package | `op-workflows` |
| Workspace member | yes |
| Source lines | 3426 |
| Entry | `crates/op-workflows/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-workflows: Workflow engine with plugin/service nodes

Features:
- PocketFlow-style flow-based programming
- Plugins and services as workflow nodes
- State transitions and event-driven execution
- Parallel and sequential execution modes

## Top-level modules (9)

`builtin`, `context`, `engine`, `flow`, `history`, `node`, `object_graph`, `orchestrator`, `workflows`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-workflows/src/builtin/dbus_node.rs`: D-Bus Method Node - Calls a D-Bus method as a workflow node Public: struct `DbusMethodNode`.
- `crates/op-workflows/src/builtin/definitions.rs`: Built-in Workflow Definitions Public: fn `builtin_workflows`.
- `crates/op-workflows/src/builtin/mod.rs`: Built-in workflow nodes Public: mod `dbus_node`, mod `definitions`, mod `plugin_node`, mod `tool_node`, struct `LogNode`, struct `DelayNode`.
- `crates/op-workflows/src/builtin/plugin_node.rs`: Plugin Node - Wraps a StatePlugin as a workflow node Public: struct `PluginNode`, enum `PluginOperation`.
- `crates/op-workflows/src/builtin/tool_node.rs`: Tool Node - Executes a tool as a workflow node Public: struct `ToolNode`.
- `crates/op-workflows/src/context.rs`: Workflow Context - Execution context for workflows Public: struct `WorkflowContext`, struct `LogEntry`, enum `LogLevel`.
- `crates/op-workflows/src/engine.rs`: Workflow Engine - Executes workflow graphs Public: struct `WorkflowExecutionResult`, trait `NodeFactory`, struct `WorkflowEngine`.
- `crates/op-workflows/src/flow.rs`: Workflow Flow - Graph of connected nodes Public: struct `WorkflowDefinition`, struct `WorkflowNodeDef`, struct `Workflow`, enum `WorkflowState`.
- `crates/op-workflows/src/history.rs`: Workflow History - Durable Event Log Public: struct `HistoryEvent`, enum `EventType`, struct `WorkflowHistory`.
- `crates/op-workflows/src/lib.rs`: op-workflows: Workflow engine with plugin/service nodes Public: mod `builtin`, mod `context`, mod `engine`, mod `flow`, mod `history`, mod `node`, mod `object_graph`, mod `orchestrator`, mod `workflows`, mod `prelude`.
- `crates/op-workflows/src/node.rs`: Workflow Node - Plugin/Service as a workflow node Public: enum `NodeState`, struct `NodeResult`, struct `NodePort`, trait `WorkflowNode`, struct `NodeConnection`.
- `crates/op-workflows/src/object_graph.rs`: Object-backed graph validation and bounded data flow; no raw tool executor. Public: MAX_EXPANDED_TASKS `usize`, MAX_PLAN_BYTES `usize`, MAX_STEP_BYTES `usize`, fn `content_digest`, fn `compile_method_contract`, fn `discover_operations`, fn `validate`, fn `bindings`, fn `arguments`, fn `validate_output`.
- `crates/op-workflows/src/orchestrator.rs`: Request orchestrator for tool execution and workstack routing Public: struct `OrchestratorConfig`, struct `WorkflowResult`, struct `StepResult`, struct `ExecutionPattern`, struct `PatternTracker`, struct `IntermediateCache`, struct `CacheStats`, struct `Orchestrator`, struct `OrchestratorStats`.
- `crates/op-workflows/src/workflows.rs`: MCP Workflows using PocketFlow Public: enum `McpWorkflowState`, struct `CodeReviewNode`, struct `TestGenerationNode`, struct `DocumentationNode`, struct `DeploymentNode`, struct `McpWorkflowManager`.

## Path dependencies

- [op-execution-tracker](op-execution-tracker.md)
- [op-plugins](op-plugins.md)
- [op-state-store](op-state-store.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_workflows` rustdoc](../api/op_workflows/index.html).
The link works only after that build; `cargo doc` is not run by default.

