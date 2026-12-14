# op-plugin-lint

> Static audit of plugin .rs files against PLUGIN-RENDER-CONTRACT.md

| | |
|---|---|
| Path | `crates/op-plugin-lint` |
| Package | `op-plugin-lint` |
| Workspace member | yes |
| Source lines | 5039 |
| Entry | `crates/op-plugin-lint/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Static audit of plugin `.rs` sources against `PLUGIN-RENDER-CONTRACT.md`.

External discovery via `--introspect`: prefer Repomix XML (universal source
pack); CLI `--help` walk is secondary.

## Binaries

- `op-plugin-lint`

## Top-level modules (10)

`audit`, `binary`, `emit`, `gadget`, `gaps`, `introspect`, `repomix`, `report`, `rust_emit`, `subid`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-plugin-lint/src/audit.rs`: Syn-based static walk of a plugin `.rs` source against the render contract. Public: struct `CoverageInputs`, fn `audit_source`, fn `audit_source_with_coverage`.
- `crates/op-plugin-lint/src/binary.rs`: External CLI binary introspection via recursive `--help` walks. Public: struct `CliFlag`, struct `CliNode`, struct `BinarySurface`, struct `BinaryIntrospectOpts`, fn `introspect_binary`, fn `introspect_binary_subtree`, fn `surface_as_instance_json`, fn `surface_to_json`, fn `parse_help`, fn `parse_clap_help`, fn `resolve_binary_target`.
- `crates/op-plugin-lint/src/emit.rs`: Emit a full contract-shaped plugin document from a plugin `.rs` source, Public: struct `CompletePluginDocument`, struct `PluginEmit`, struct `FieldEmit`, struct `MethodEmit`, struct `AuditEmit`, struct `IntrospectEmit`, fn `emit_complete_plugin`, fn `complete_to_json`, fn `complete_to_markdown`.
- `crates/op-plugin-lint/src/gadget.rs`: Inspector-Gadget-compatible JSON introspection for element coverage. Public: fn `introspect_json_paths`, fn `introspect_json_text`, fn `paths_from_sealed_schema`, fn `declared_field_paths`, fn `declared_field_paths_multi`, struct `CoverageDiff`, fn `diff_coverage`, fn `introspect_with_live_gadget`.
- `crates/op-plugin-lint/src/gaps.rs`: Gap analysis: introspected surface paths not represented in the plugin. Public: struct `IntrospectGaps`, fn `gaps_from_surface_json`, fn `gaps_from_surface_json_for_plugin`.
- `crates/op-plugin-lint/src/introspect.rs`: Resolve `--introspect <repomix|file|binary>` into coverage inputs. Public: struct `IntrospectOpts`, fn `resolve_introspect_target`, fn `resolve_introspect_target_for_plugin`, fn `resolve_introspect_target_with`.
- `crates/op-plugin-lint/src/lib.rs`: Static audit of plugin `.rs` sources against `PLUGIN-RENDER-CONTRACT.md`.
- `crates/op-plugin-lint/src/main.rs`: CLI for op-plugin-lint.
- `crates/op-plugin-lint/src/repomix.rs`: Introspect a Repomix XML pack into element paths from **schema-convertible** Public: enum `StructuredKind`, struct `StructuredFile`, struct `RepomixSurface`, fn `looks_like_repomix`, fn `introspect_repomix`, fn `surface_to_coverage_json`, fn `read_and_introspect`, struct `V1Config`.
- `crates/op-plugin-lint/src/report.rs`: Public: enum `Severity`, struct `Finding`, struct `Report`.
- `crates/op-plugin-lint/src/rust_emit.rs`: Reviewable Rust augmentation emitted from Inspector Gadget + Repomix gaps. Public: fn `emit_inspector_rust`.
- `crates/op-plugin-lint/src/subid.rs`: Subid taxonomy check. The taxonomy is owned by the OSCAL subid registry Public: fn `validate_subid`, KNOWN_X_KEYS `&[&str]`.

## Used by

- [op-plugins](op-plugins.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_plugin_lint` rustdoc](../api/op_plugin_lint/index.html).
The link works only after that build; `cargo doc` is not run by default.

