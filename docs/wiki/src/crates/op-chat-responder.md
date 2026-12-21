# op-chat-responder

> Out-of-band chat responder service for OP-DBUS chatbot

| | |
|---|---|
| Path | `crates/op-chat-responder` |
| Package | `op-chat-responder` |
| Workspace member | yes |
| Source lines | 796 |
| Entry | `crates/op-chat-responder/src/main.rs` |

## Crate documentation

From the `//!` comments in `main.rs`:

Authenticated MQTT wake relay for the existing responder identity container.

Wakes carry metadata only. Every accepted turn is queued once, then processed
sequentially inside the verified existing container. No scan, polling,
reconnect loop, automatic effect replay, D-Bus shim, or host chat fallback.

## Binaries

- `op-chat-responder`

## Top-level modules (2)

`identity`, `launcher`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-chat-responder/src/identity.rs`: Forward the configured service's authored MQTT credential; never mint identity.
- `crates/op-chat-responder/src/launcher.rs`: Fixed host maintenance launcher for the already provisioned responder.
- `crates/op-chat-responder/src/main.rs`: Authenticated MQTT wake relay for the existing responder identity container.

## Path dependencies

- [op-identity](op-identity.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_chat_responder` rustdoc](../api/op_chat_responder/index.html).
The link works only after that build; `cargo doc` is not run by default.

