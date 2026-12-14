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

## Used by

- [op-plugins](op-plugins.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_plugin_lint` rustdoc](../api/op_plugin_lint/index.html).
The link works only after that build; `cargo doc` is not run by default.

