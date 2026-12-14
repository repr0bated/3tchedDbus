# op-xray-daemon

> D-Bus service for managing Xray proxy daemon lifecycle

| | |
|---|---|
| Path | `crates/op-xray-daemon` |
| Package | `op-xray-daemon` |
| Workspace member | yes |
| Source lines | 628 |
| Entry | `crates/op-xray-daemon/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Library surface for op-xray-daemon — exposed so throwaway examples/tests
can dial the commander client directly without spawning the D-Bus daemon.

## Binaries

- `op-xray-daemon`

## Top-level modules (2)

`commander_client`, `dbus`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-xray-daemon/src/commander_client.rs`: Client for xray-core's own commander API (StatsService/RoutingService/ Public: mod `xray`, DEFAULT_API_SOCKET `&str`, fn `connect`, fn `handler_client`, fn `stats_client`, fn `routing_client`, fn `logger_client`.
- `crates/op-xray-daemon/src/dbus.rs`: D-Bus service implementation for Xray daemon management Public: struct `XrayProcessState`, struct `XrayService`.
- `crates/op-xray-daemon/src/lib.rs`: Library surface for op-xray-daemon — exposed so throwaway examples/tests Public: mod `commander_client`.
- `crates/op-xray-daemon/src/main.rs`: Xray D-Bus Daemon

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_xray_daemon` rustdoc](../api/op_xray_daemon/index.html).
The link works only after that build; `cargo doc` is not run by default.

## README

Included verbatim from `crates/op-xray-daemon/README.md`. Its relative links point into the repository.

{{#include ../../../../crates/op-xray-daemon/README.md}}

