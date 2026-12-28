# op-linux-desktop

> Transport-only provider wire shared by the bridge, the desktop connector and the protected executor

| | |
|---|---|
| Path | `crates/op-linux-desktop` |
| Package | `op-linux-desktop` |
| Workspace member | yes |
| Source lines | 5724 |
| Entry | `crates/op-linux-desktop/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Linux desktop integration: the parts the bridge, the optional desktop
connector and the protected executor share. This crate carries records;
it holds no identity credential and decides no authority.

## Binaries

- `gnoppix`
- `op-desktop-agent`
- `op-desktop-connector`
- `op-desktop-mount`
- `op-gnoppix-viewer`

## Top-level modules (7)

`connector`, `mount`, `player`, `revocation`, `session`, `transport`, `wire`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-linux-desktop/src/bin/gnoppix/display.rs`: The XFCE pixel subset of 3tched.desktop.v1. The guest composites the Public: struct `Display`.
- `crates/op-linux-desktop/src/bin/gnoppix/window.rs`: Small SDL2 video-only boundary. SDL runs on the viewer's main thread, never Public: enum `Event`, struct `Window`.
- `crates/op-linux-desktop/src/bin/op-desktop-agent.rs`: The XFCE session agent (design §4). It runs as the desktop owner in the
- `crates/op-linux-desktop/src/bin/op-desktop-connector.rs`: The confined, non-interactive desktop connector (design §4). It owns the
- `crates/op-linux-desktop/src/bin/op-desktop-mount.rs`: The desktop's mount of its identity (design §3, "The desktop's mount of
- `crates/op-linux-desktop/src/bin/op-gnoppix-viewer.rs`: Unprivileged native viewer. No private-key access or network client here.
- `crates/op-linux-desktop/src/connector.rs`: The confined connector's private local handoff (design §4). The agent Public: BUS_NAME `&str`, OBJECT_PATH `&str`, AGENT_GROUP `&str`, ENV_DIR `&str`, KEY_PATH `&str`, enum `Level`, fn `consent_record`, struct `Policy`, struct `MountSettings`, struct `ProcStatus`, fn `parse_status`, fn `session_from_cgroup`, and 6 more.
- `crates/op-linux-desktop/src/lib.rs`: Linux desktop integration: the parts the bridge, the optional desktop Public: mod `wire`, mod `transport`, mod `connector`, mod `session`, mod `revocation`, mod `player`, mod `mount`.
- `crates/op-linux-desktop/src/mount/desktop.rs`: A local viewer may request only its own desktop. The connector owns the Public: ADMISSION `Duration`, MAX_DISPLAY `usize`, fn `viewer_uid`, fn `connect`, fn `serve`, fn `read_record`.
- `crates/op-linux-desktop/src/mount.rs`: The desktop's stateless mount of its identity container (design §3, "The Public: mod `desktop`, mod `proto`, MOUNT_EXPORTER_LABEL `&[u8]`, CHALLENGE_BYTES `usize`, MAX_VIEW_BYTES `usize`, MAX_PROGRESS_BYTES `usize`, KEEPALIVE `Duration`, fn `client_config`, fn `surface_code`, fn `surface_of`, fn `outcome`, fn `outcome_result`, and 3 more.
- `crates/op-linux-desktop/src/player.rs`: The owner's native media players, seen only through the agent's Public: POLICY `&str`, AGENT_PATH `&str`, AGENT_INTERFACE `&str`, CONNECTOR_NAME `&str`, MAX_CHOICES `usize`, enum `Code`, struct `Approved`, fn `parse_policy`, fn `read_policy`, struct `Activation`, enum `Access`, type `SessionCheck`, and 5 more.
- `crates/op-linux-desktop/src/revocation.rs`: The connector's deny-only revocation record (design §8). It counts Public: DIRECTORY `&str`, struct `Revocation`.
- `crates/op-linux-desktop/src/session.rs`: The machine's own login1 evidence for one process's graphical session Public: SYSTEM_BUS `&str`, struct `SessionFacts`, struct `SessionWatch`.
- `crates/op-linux-desktop/src/transport.rs`: The provider's outbound connection to the identity door (design §3). Public: DOOR_NAME `&str`, CA_BUNDLE `&str`, PROVIDER_PATH `&str`, EXPORTER_LABEL `&[u8]`, EXPORTER_BYTES `usize`, UPGRADE_TIMEOUT `Duration`, PROOF_TIMEOUT `Duration`, fn `root_store`, fn `client_config`, fn `upgrade_request`, struct `ProviderSocket`.
- `crates/op-linux-desktop/src/wire.rs`: The provider wire records for `3tched.app.v1` and `3tched.executor.v1` Public: MAX_DEPTH `usize`, CONTROL_LIMIT `usize`, SIGNATURE_DOMAIN `&[u8`, fn `signed_message`, struct `Signer`, struct `Keys`, enum `Subprotocol`, enum `Sender`, enum `Kind`, enum `WireError`, struct `Record`, struct `Channel`, and 5 more.

## Path dependencies

- [_3tched-fs](_3tched-fs.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_linux_desktop` rustdoc](../api/op_linux_desktop/index.html).
The link works only after that build; `cargo doc` is not run by default.

