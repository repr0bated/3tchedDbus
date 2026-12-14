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

## Path dependencies

- [op-execution-tracker](op-execution-tracker.md)
- [op-plugins](op-plugins.md)
- [op-state-store](op-state-store.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_workflows` rustdoc](../api/op_workflows/index.html).
The link works only after that build; `cargo doc` is not run by default.

