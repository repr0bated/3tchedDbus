# op-dbus-cli

> CLI tool for introspecting the org.opdbus.v1.plugins D-Bus tree

| | |
|---|---|
| Path | `crates/op-dbus-cli` |
| Package | `op-dbus-cli` |
| Workspace member | yes |
| Source lines | 3346 |
| Entry | `crates/op-dbus-cli/src/main.rs` |

## Crate documentation

From the `//!` comments in `main.rs`:

dbus-plugin-cli — Dynamic CLI for org.opdbus.v1.plugins

Introspects the live D-Bus tree and generates subcommands for every
discovered method. Supports:
- `dbus-plugin-cli tree` — show full plugin tree
- `dbus-plugin-cli list` — list plugins
- `dbus-plugin-cli <plugin> <method> [ARGS...]` — call a method
- `dbus-plugin-cli <plugin> get <property>` — read a property
- `dbus-plugin-cli completions <shell>` — generate shell completions

## Binaries

- `dbus-plugin-cli`
- `zcall`

## Top-level modules (2)

`identity`, `introspect`

## Path dependencies

- [_3tched-fs](_3tched-fs.md)
- [op-identity](op-identity.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_dbus_cli` rustdoc](../api/op_dbus_cli/index.html).
The link works only after that build; `cargo doc` is not run by default.

