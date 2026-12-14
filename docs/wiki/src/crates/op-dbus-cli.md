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

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-dbus-cli/src/bin/zcall/args.rs`: `--flag value` tokens to the method's JSON arguments, typed by the sealed Public: struct `CallOptions`, CALL_OPTIONS `[`, fn `build`, fn `parse_bool`, fn `convert`.
- `crates/op-dbus-cli/src/bin/zcall/ask.rs`: `zcall ask "<request>"`: JEV (TypeSafe System One) supplies typed Public: fn `run`.
- `crates/op-dbus-cli/src/bin/zcall/catalog.rs`: zcall's only source of plugins, methods and argument flags is the Public: struct `Catalog`, struct `Method`, struct `Flag`, fn `loose`, fn `value_type`, fn `item_schema`, fn `closed_values`, fn `type_label`, fn `is_switch`.
- `crates/op-dbus-cli/src/bin/zcall/complete.rs`: Shell completion from the mounted 3tchedFS namespace: `zcall <TAB>` lists commands and Public: COMMANDS `[`, enum `Shell`, fn `run`, fn `script`.
- `crates/op-dbus-cli/src/bin/zcall/main.rs`: zcall — operator CLI over the sealed plugin catalog.
- `crates/op-dbus-cli/src/bin/zcall/mount.rs`: The call path: the identity's mounted 3tchedFS namespace. Every call is a Public: DEFAULT_MOUNT `&str`, fn `select`, fn `open`, fn `call_path`, fn `call`, fn `state`.
- `crates/op-dbus-cli/src/identity.rs`: Display the canonical configured session, using the same fail-closed Public: struct `CliIdentity`.
- `crates/op-dbus-cli/src/introspect.rs`: D-Bus Tree Introspection Adapter for org.opdbus.v1.plugins Public: struct `PluginTree`, struct `PluginIntrospection`, struct `InterfaceDetail`, struct `MethodDetail`, struct `PropertyDetail`, struct `SignalDetail`, struct `ArgDetail`, struct `TreeStats`, struct `PluginTreeAdapter`, fn `dbus_signature_to_human`.
- `crates/op-dbus-cli/src/main.rs`: dbus-plugin-cli — Dynamic CLI for org.opdbus.v1.plugins

## Path dependencies

- [_3tched-fs](_3tched-fs.md)
- [op-identity](op-identity.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_dbus_cli` rustdoc](../api/op_dbus_cli/index.html).
The link works only after that build; `cargo doc` is not run by default.

