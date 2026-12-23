# op-runit-systemctl

> D-Bus service for systemctl-to-runit command mapping on Artix Linux

| | |
|---|---|
| Path | `crates/op-runit-systemctl` |
| Package | `op-runit-systemctl` |
| Workspace member | yes |
| Source lines | 1089 |
| Entry | `crates/op-runit-systemctl/src/main.rs` |

## Crate documentation

From the `//!` comments in `main.rs`:

runit-systemctl D-Bus Daemon

Provides a D-Bus interface that maps systemctl commands to **runit**
operations for Artix Linux. This host boots runit as PID 1 and is controlled
with `sv`; s6 is not installed.

D-Bus object path: /org/opdbus/v1/plugins/runit
Interface: org.opdbus.v1.plugins.runit

#### Mapping Reference

| systemctl command | runit equivalent |
|-------------------|------------------|
| start &lt;svc>       | `sv up <svc>` |
| stop &lt;svc>        | `sv down <svc>` |
| restart &lt;svc>     | `sv restart <svc>` (native, not stop + start) |
| reload &lt;svc>      | `sv hup <svc>` |
| enable &lt;svc>      | symlink into /etc/runit/runsvdir/default + remove `down` |
| disable &lt;svc>     | `sv down` + remove the symlinks |
| status &lt;svc>      | `sv status <svc>` |
| list-units        | list /run/runit/service |
| daemon-reload     | no-op — runit has no compiled service database |

#### Architecture

Per AGENTS.md D-Bus-first rules:
- All service operations go through D-Bus methods
- No direct subprocess spawning from clients
- Schema-driven interface with helpful error messages

## Binaries

- `op-runit-systemctl`
- `svd`

## Top-level modules (1)

`dbus`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-runit-systemctl/src/bin/svd.rs`: s6d — D-Bus wrapper for the canonical runit control-plane service.
- `crates/op-runit-systemctl/src/dbus.rs`: D-Bus service for systemctl-to-runit command mapping on Artix Linux. Public: struct `RunitSystemctlService`.
- `crates/op-runit-systemctl/src/main.rs`: runit-systemctl D-Bus Daemon

## Path dependencies

- [op-core](op-core.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_runit_systemctl` rustdoc](../api/op_runit_systemctl/index.html).
The link works only after that build; `cargo doc` is not run by default.

## README

Included verbatim from `crates/op-runit-systemctl/README.md`. Its relative links point into the repository.

{{#include ../../../../crates/op-runit-systemctl/README.md}}

