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

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-dynamic-loader/src/dynamic_registry.rs`: Public: struct `DynamicToolRegistry`, trait `EnhancedToolRegistry`.
- `crates/op-dynamic-loader/src/error.rs`: Public: enum `DynamicLoaderError`.
- `crates/op-dynamic-loader/src/execution_aware_loader.rs`: Public: struct `ExecutionAwareLoader`, trait `ExecutionAwareToolRegistry`.
- `crates/op-dynamic-loader/src/lib.rs`: OP Dynamic Loader - Intelligent Tool Loading Enhancement Public: mod `dynamic_registry`, mod `error`, mod `execution_aware_loader`, mod `loading_strategy`.
- `crates/op-dynamic-loader/src/loading_strategy.rs`: Public: trait `LoadingStrategy`, struct `SmartLoadingStrategy`.

## Path dependencies

- [op-execution-tracker](op-execution-tracker.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_dynamic_loader` rustdoc](../api/op_dynamic_loader/index.html).
The link works only after that build; `cargo doc` is not run by default.

