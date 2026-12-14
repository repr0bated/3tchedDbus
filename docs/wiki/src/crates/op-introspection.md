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

## Path dependencies

- [op-snowball](op-snowball.md)

## Used by

- [op-inspector](op-inspector.md)
- [op-mcp](op-mcp.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_introspection` rustdoc](../api/op_introspection/index.html).
The link works only after that build; `cargo doc` is not run by default.

