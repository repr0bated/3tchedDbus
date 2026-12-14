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

## Used by

- [op-chat](op-chat.md)
- [op-dynamic-loader](op-dynamic-loader.md)
- [op-workflows](op-workflows.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_execution_tracker` rustdoc](../api/op_execution_tracker/index.html).
The link works only after that build; `cargo doc` is not run by default.

