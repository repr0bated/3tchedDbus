# op-introspection

> DBus introspection capabilities for op-dbus-v2

| | |
|---|---|
| Path | `crates/op-introspection` |
| Package | `op-introspection` |
| Workspace member | yes |
| Source lines | 1476 |
| Entry | `crates/op-introspection/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-introspection: DBus introspection capabilities

This crate provides:
- Service discovery
- Interface introspection
- XML parsing to JSON-serializable structures
- Caching of introspection results
- FTS5 full-text search indexer for semantic DBus queries

All introspection results are returned as structs that implement
Serialize/Deserialize for easy JSON conversion in the RPC layer.

## Top-level modules (6)

`cache`, `indexer`, `indexer_manager`, `parser`, `projection`, `scanner`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-introspection/src/cache.rs`: Introspection caching Public: struct `IntrospectionCache`.
- `crates/op-introspection/src/indexer_manager.rs`: Async access to a single shared Cozo-backed D-Bus index handle. Public: struct `IndexerManager`.
- `crates/op-introspection/src/indexer.rs`: Persistent D-Bus introspection index backed by CozoDB. Public: struct `IndexStatistics`, struct `SearchResult`, struct `DbusIndexer`.
- `crates/op-introspection/src/lib.rs`: op-introspection: DBus introspection capabilities Public: mod `cache`, mod `indexer`, mod `indexer_manager`, mod `parser`, mod `projection`, mod `scanner`, struct `IntrospectionService`, mod `prelude`.
- `crates/op-introspection/src/parser.rs`: Introspection XML parser Public: struct `IntrospectionParser`.
- `crates/op-introspection/src/projection.rs`: Public: struct `DbusProjection`.
- `crates/op-introspection/src/scanner.rs`: DBus service scanning Public: struct `ServiceScanner`.

## Path dependencies

- [op-snowball](op-snowball.md)

## Used by

- [op-inspector](op-inspector.md)
- [op-mcp](op-mcp.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_introspection` rustdoc](../api/op_introspection/index.html).
The link works only after that build; `cargo doc` is not run by default.

