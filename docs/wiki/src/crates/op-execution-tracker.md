# op-execution-tracker

> Scoped receipt-linked execution control records and core-proof materialization

| | |
|---|---|
| Path | `crates/op-execution-tracker` |
| Package | `op-execution-tracker` |
| Workspace member | yes |
| Source lines | 928 |
| Entry | `crates/op-execution-tracker/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Scoped execution-control records and receipt-proof materialization.

One operation context/status model, redacted wakeups and bounded active/
unresolved retention. BridgeCore owns durable proofs and cumulative aggregate
snapshots; this crate neither executes tools nor establishes semantic approval.

## Top-level modules (5)

`execution_context`, `execution_tracker`, `metrics`, `record`, `telemetry`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-execution-tracker/src/execution_context.rs`: Public: struct `ExecutionContext`, struct `DelegationAttribution`, struct `ExecutionResult`.
- `crates/op-execution-tracker/src/execution_tracker.rs`: Public: struct `ExecutionStats`, enum `ExecutionEvent`, struct `ExecutionTracker`.
- `crates/op-execution-tracker/src/lib.rs`: Scoped execution-control records and receipt-proof materialization. Public: mod `execution_context`, mod `execution_tracker`, mod `metrics`, mod `telemetry`, mod `record`.
- `crates/op-execution-tracker/src/metrics.rs`: Public: struct `ExecutionMetrics`.
- `crates/op-execution-tracker/src/record.rs`: Safe control projection; native effect proofs remain in BridgeCore. Public: enum `ExecutionStatus`, struct `ExecutionProof`, struct `ExecutionRecord`.
- `crates/op-execution-tracker/src/telemetry.rs`: Public: struct `ExecutionTelemetry`.

## Used by

- [op-chat](op-chat.md)
- [op-dynamic-loader](op-dynamic-loader.md)
- [op-workflows](op-workflows.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_execution_tracker` rustdoc](../api/op_execution_tracker/index.html).
The link works only after that build; `cargo doc` is not run by default.

