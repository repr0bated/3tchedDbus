# op-dynamic-loader

> Dynamic Tool Loading Enhancement - Complements existing MCP tool loading with intelligent caching and execution tracking

| | |
|---|---|
| Path | `crates/op-dynamic-loader` |
| Package | `op-dynamic-loader` |
| Workspace member | yes |
| Source lines | 409 |
| Entry | `crates/op-dynamic-loader/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

OP Dynamic Loader - Intelligent Tool Loading Enhancement

Complements existing MCP tool loading by adding:
- LRU caching for frequently used tools
- Execution-aware loading decisions
- Integration with execution tracking
- Memory-efficient tool management

## Top-level modules (4)

`dynamic_registry`, `error`, `execution_aware_loader`, `loading_strategy`

## Path dependencies

- [op-execution-tracker](op-execution-tracker.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_dynamic_loader` rustdoc](../api/op_dynamic_loader/index.html).
The link works only after that build; `cargo doc` is not run by default.

