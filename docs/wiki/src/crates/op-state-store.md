# op-state-store

> MCP Execution State Store - Persistent job ledger and state tracking

| | |
|---|---|
| Path | `crates/op-state-store` |
| Package | `op-state-store` |
| Workspace member | yes |
| Source lines | 11135 |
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

## Top-level modules (20)

`disaster_recovery`, `error`, `event_chain`, `exact_schema`, `execution_job`, `field_labels`, `field_semantic_context`, `memory_store`, `method_receipt`, `metrics`, `plugin_schema`, `public_link`, `public_link_tests`, `public_record`, `public_record_tests`, `public_state`, `schema_projection`, `schema_validator`, `state_schema_shape`, `state_store`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-state-store/src/bin/op-public-record.rs`: Public record and hash-chain entry, from the command line. Same commands,
- `crates/op-state-store/src/disaster_recovery.rs`: Disaster Recovery Module Public: struct `SystemDependency`, struct `PluginStateExport`, struct `DisasterRecoveryExport`, struct `HostInfo`, struct `RestoreResult`, fn `get_plugin_dependencies`, fn `get_global_dependencies`, fn `install_dependencies_via_packagekit`, struct `InstallResult`, fn `is_package_installed`, fn `restore_from_export`.
- `crates/op-state-store/src/error.rs`: Public: enum `StateStoreError`, type `Result`.
- `crates/op-state-store/src/event_chain.rs`: Event Chain - Snowball-style Compliance and Reproducibility Layer Public: enum `OperationType`, enum `Decision`, enum `ActionOrigin`, enum `DenyReason`, struct `ChainEvent`, struct `MerkleNode`, struct `EventBatch`, struct `MerkleProof`, struct `StateSnapshot`, struct `EventChain`, struct `ChainConfig`, struct `ChainVerificationResult`, and 2 more.
- `crates/op-state-store/src/exact_schema.rs`: Explicit exact-schema fields, authored once by a plugin and sealed unchanged. Public: struct `ExactSchemaError`, fn `validate_exact_schema_document`, fn `compile_method_schema`, fn `embed_exact_schema`, fn `self_contained_field_schema`, fn `self_contained_method_field_schema`.
- `crates/op-state-store/src/execution_job.rs`: Public: enum `ExecutionStatus`, struct `ExecutionResult`, struct `ExecutionJob`.
- `crates/op-state-store/src/field_labels.rs`: Compact field labels, version 2. They describe what a field holds and Public: FIELD_LABELS_VERSION `u16`, struct `LabelRun`, enum `Verdict`, enum `SettledBy`, struct `Answer`, struct `FieldLabel`, struct `FieldLabels`.
- `crates/op-state-store/src/field_semantic_context.rs`: Source-authored semantic field annotations. These describe candidate Public: FIELD_CONTEXT_EXTENSION `&str`, enum `Judgment`, struct `SourceEvidenceRef`, enum `ReviewContext`, struct `FieldRoutingReview`, FIELD_SUBTYPE_KINDS `&[&str]`, FIELD_SUBTYPE_BASES `&[&str]`, FIELD_SUBTYPE_JEV_MIN_CONFIDENCE `u16`, struct `FieldSemanticType`, struct `FieldSemanticTypeTaxonomy`, struct `FieldSemanticClassification`, fn `take_schema_classifications`.
- `crates/op-state-store/src/lib.rs`: OP State Store - schema, in-memory state, and event-chain primitives. Public: mod `disaster_recovery`, mod `error`, mod `event_chain`, mod `exact_schema`, mod `execution_job`, mod `memory_store`, mod `method_receipt`, mod `metrics`, mod `plugin_schema`, mod `public_link`, mod `public_record`, mod `public_state`, and 8 more.
- `crates/op-state-store/src/memory_store.rs`: Pure in-memory StateStore — no SQLite, no drift. Public: struct `MemoryStore`.
- `crates/op-state-store/src/method_receipt.rs`: Canonical method accountability envelope, independent of domain schemas. Public: MAX_METHOD_ARGUMENT_BYTES `usize`, MAX_METHOD_RECEIPT_BYTES `usize`, struct `UnsupportedBeforeEffect`, struct `AuditedMethodRefusal`, struct `MethodEventProof`, enum `MethodRecoveryStatus`, struct `GetMethodReceiptInput`, struct `MethodReceiptRecovery`, enum `MethodOrigin`, struct `MethodExecutionReceipt`, fn `valid_event_hash`, fn `validate_json_size`, and 1 more.
- `crates/op-state-store/src/metrics.rs`: Prometheus metrics for state store operations Public: fn `register_metrics`, struct `OperationTimer`, fn `record_job_transition`, fn `record_job_completion`, fn `record_plugin_query`, fn `record_plugin_apply`, fn `record_checkpoint`, fn `record_audit_entry`, fn `record_store_error`, fn `update_job_counts`, fn `gather_metrics`.
- `crates/op-state-store/src/plugin_schema.rs`: Plugin schema catalog and derived-document helpers. Public: DEFAULT_SCHEMA_DIALECT `&str`, mod `dialects`, enum `FieldType`, struct `FieldSchema`, struct `ReadOnlyCondition`, enum `Constraint`, enum `SideEffect`, struct `MethodDecl`, struct `DuplexStreamDecl`, MAX_DUPLEX_CHUNK_BYTES `u64`, MAX_DUPLEX_BUFFER_BYTES `u64`, struct `SignalDecl`, and 15 more.
- `crates/op-state-store/src/public_link.rs`: The link between a record on the public chain and 3tched's hash chain: every Public: LINK_VERSION `&str`, DEFAULT_BUBBLE_SECONDS `i64`, DEFAULT_SKEW_SECONDS `i64`, LEDGER_POINT_NAMESPACE `uuid`, fn `ledger_point_id`, struct `PublicRef`, struct `LinkedEventInput`, struct `Bubble`, struct `LinkedEvent`, struct `LinkedVector`, struct `Link`, enum `LinkError`, and 4 more.
- `crates/op-state-store/src/public_link_tests.rs`: Mirrors subsidiary's `link.test.ts`, on the shared record vector.
- `crates/op-state-store/src/public_record.rs`: Public record, private detail: the hash-chain side of a record that starts Public: BUNDLE_VERSION `&str`, ENTRY_VERSION `&str`, enum `ProtectionFloor`, enum `FieldClass`, struct `EntryField`, struct `RecordEntry`, enum `BundleField`, struct `PublicBundle`, struct `Reveal`, enum `RecordError`, fn `canonical_json`, fn `value_hash`, and 14 more.
- `crates/op-state-store/src/public_record_tests.rs`: Shared test vector: subsidiary's `disclosure.test.ts` and
- `crates/op-state-store/src/public_state.rs`: Plugin-authored policy for projecting internal state into shared public views. Public: struct `PublicStatePolicy`, enum `PublicStateProjectionError`.
- `crates/op-state-store/src/schema_projection.rs`: Schema-described projection of a method's arguments (OD-64 / OD-91). Public: struct `DescribedField`, fn `described_fields`, fn `commit_with_private_digests`, fn `omit_secrets`, fn `filter_to_schema`, fn `omit_pii_fields`.
- `crates/op-state-store/src/schema_validator.rs`: Schema Validation Module Public: struct `ValidationReport`, struct `ValidationError`, struct `SchemaValidator`, enum `ValidatorError`, fn `canonicalize_json`.
- `crates/op-state-store/src/state_schema_shape.rs`: Bounded producer preflight for the finite FieldType representation. Public: struct `StateSchemaShapeError`, fn `prepare_state_schema`, fn `validate_state_schema`, fn `decode_component`.
- `crates/op-state-store/src/state_store.rs`: Public: struct `ToolRecord`, trait `StateStore`.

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

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_state_store` rustdoc](../api/op_state_store/index.html).
The link works only after that build; `cargo doc` is not run by default.

