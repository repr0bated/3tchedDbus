# op-state-store

> MCP Execution State Store - Persistent job ledger and state tracking

| | |
|---|---|
| Path | `crates/op-state-store` |
| Package | `op-state-store` |
| Workspace member | yes |
| Source lines | 10539 |
| Entry | `crates/op-state-store/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

OP State Store - schema, in-memory state, and event-chain primitives.

Features:
- In-memory StateStore implementation for ephemeral runtime wiring
- Prometheus metrics
- Plugin schema catalog with JSON Schema 2026 support
- Disaster recovery export/import
- OpenTelemetry tracing integration
- Snowball-style event chain for compliance and reproducibility
- Schema-aware canonical hashing with Merkle batching

## Binaries

- `op-public-record`

## Top-level modules (18)

`disaster_recovery`, `error`, `event_chain`, `exact_schema`, `execution_job`, `memory_store`, `method_receipt`, `metrics`, `plugin_schema`, `public_link`, `public_link_tests`, `public_record`, `public_record_tests`, `public_state`, `schema_projection`, `schema_validator`, `state_schema_shape`, `state_store`

## Used by

- [op-agents](op-agents.md)
- [op-cognitive](op-cognitive.md)
- [op-compliance](op-compliance.md)
- [op-dbus-model](op-dbus-model.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-llm](op-llm.md)
- [op-plugins](op-plugins.md)
- [op-state](op-state.md)
- [op-web](op-web.md)
- [op-workflows](op-workflows.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_state_store` rustdoc](../api/op_state_store/index.html).
The link works only after that build; `cargo doc` is not run by default.

