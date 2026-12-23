# op-linux-desktop

> Transport-only provider wire shared by the bridge, the desktop connector and the protected executor

| | |
|---|---|
| Path | `crates/op-linux-desktop` |
| Package | `op-linux-desktop` |
| Workspace member | yes |
| Source lines | 654 |
| Entry | `crates/op-linux-desktop/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Linux desktop integration: the parts the bridge, the optional desktop
connector and the protected executor share. This crate carries records;
it holds no identity credential and decides no authority.

## Top-level modules (1)

`wire`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-linux-desktop/src/lib.rs`: Linux desktop integration: the parts the bridge, the optional desktop Public: mod `wire`.
- `crates/op-linux-desktop/src/wire.rs`: The provider wire records for `3tched.app.v1` and `3tched.executor.v1` Public: MAX_DEPTH `usize`, CONTROL_LIMIT `usize`, enum `Subprotocol`, enum `Sender`, enum `Kind`, enum `WireError`, struct `Record`, struct `Channel`, fn `signing_input`, fn `parse_u64`, fn `parse_bytes`, fn `encode_bytes`, and 1 more.

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_linux_desktop` rustdoc](../api/op_linux_desktop/index.html).
The link works only after that build; `cargo doc` is not run by default.

