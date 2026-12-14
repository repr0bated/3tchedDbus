# op-tunnel-mux

> Door tunnel: host door spliced into the door-owning container over a shared socket

| | |
|---|---|
| Path | `crates/op-tunnel-mux` |
| Package | `op-tunnel-mux` |
| Workspace member | yes |
| Source lines | 656 |
| Entry | `crates/op-tunnel-mux/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Host tonic mux delivering the door into the container that owns it.

The socket is `/run/opdbus/tunnel/tunnel.sock`, bound only into the
door-owning container (the control-plane chatbot). That container holds
`Accept` open; each door connection is spliced to it, first frame the
remote address, later frames bytes. More than one waiting container is
refused. Inbound only: NIC-less egress for identity containers is
ct-egress (loopback socat to host Unix sockets); the chatbot has none.
Identity is the Unix peer credential. Cancellation drops the TCP connection.

The host bridge owns the mux as the sealed `tunnel` plugin: its status and
open/close controls are methods visible through 3tchedFS; the bytes stay on
this socket.

## Binaries

- `op-tunnel-door`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-tunnel-mux/src/bin/op-tunnel-door.rs`: `op-tunnel-door [--socket PATH] [--door ADDR] [--waiters N]`
- `crates/op-tunnel-mux/src/lib.rs`: Host tonic mux delivering the door into the container that owns it. Public: mod `proto`, struct `Mux`, struct `MuxStatus`, struct `AbortOnDrop`, fn `serve`.

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_tunnel_mux` rustdoc](../api/op_tunnel_mux/index.html).
The link works only after that build; `cargo doc` is not run by default.

