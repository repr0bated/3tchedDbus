# op-inspector

> Inspector Gadget - Universal object inspector with AI gap-filling and Proxmox introspection

| | |
|---|---|
| Path | `crates/op-inspector` |
| Package | `op-inspector` |
| Workspace member | yes |
| Source lines | 2342 |
| Entry | `crates/op-inspector/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-inspector: Inspector Gadget - Universal Object Inspector

Features:
- Inspect ANY data structure (JSON, XML, binary, Docker, DBus, Proxmox)
- AI-powered gap filling for incomplete introspections
- Schema generation and validation
- Knowledge base integration
- Proxmox LXC template introspection (4500+ editable elements)
- GCloud CLI introspection (100+ command groups, all flags/args)

## Top-level modules (3)

`gcloud`, `introspective_gadget`, `runit`

## Path dependencies

- [op-introspection](op-introspection.md)

## Used by

- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_inspector` rustdoc](../api/op_inspector/index.html).
The link works only after that build; `cargo doc` is not run by default.

