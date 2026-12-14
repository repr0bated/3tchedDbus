# Networking and GhostBridge

Sources: `AGENTS.md`, "Network map" (checked read-only 2026-11-27) and the
OpenFlow rules; `deploy/runit/op-grpc-bridge/run`; crate pages
[op-network](../crates/op-network.md) and
[op-tunnel-mux](../crates/op-tunnel-mux.md); Library pages
[network topology](../library/docs/network-topology.md),
[network address table](../library/docs/network-address-table.md) and the
dated log [operations/network.md](../library/docs/src/operations/network.md).

`AGENTS.md` asks readers not to re-derive the topology by probing. Re-check only
the one claim you are about to change. `docs/src/operations/network.md` is a
dated log whose sections are superseded; it is not the current map.

## Building blocks

- **Incus** containers, one per identity.
- **Open vSwitch** bridge `ovsbr0` with OpenFlow, driven over native OVSDB
  JSON-RPC, plus rtnetlink.
- **The decoy (Oracle)**: the sole WireGuard termination (`wg-opdbus`,
  `10.0.0.1`). It issues OIA1 assertions. See [Identity](identity.md).
- **WARP**: tunnel `wgcf-ingress`; host egress uses the WARP routing table.
- `ovsbr0` carries `10.0.0.2` as an alias and `10.200.0.1` for OpenFlow.
- `op-tunnel-mux` at `/run/opdbus/tunnel/tunnel.sock` into the door-owning
  chatbot container.
- `ct-egress-bpf-*` runit services: per-identity egress BPF.
- The bridge's runit script installs an nft table `opdbus-decoy-only` gate.

## The map as of 2026-11-27 (from AGENTS.md)

- The browser UI is the container's own `https://127.0.0.1:8443/`. `:8080` is
  not this UI. Do not change ports.
- Not the UI: host `op-grpc-bridge` on `10.0.0.2:20000` and `:20001`; host
  `op-web-server` on `10.0.0.2:8080`; socat relays on `100.96.0.5:8080` and
  `:8090`; incusd on `100.96.0.5:8443`. Inside a container, `10.0.0.2:8090` is
  the identity door.
- Running, not the design: `op-tunnel-door` splices to `127.0.0.1:8443` in the
  kiroween and Jeremy containers, and `3tchedChatbot` splices to
  `10.0.0.2:8090`. A splice delivers bytes; it does not find the container.
- Target, not built: OpenFlow on `ovsbr0` into the container network namespace,
  with no container NIC. Linux drops `127.0.0.0/8` arriving on a non-`lo`
  interface unless `route_localnet` is set there.
- OpenFlow is not carrying this yet: `ovsbr0` had one flow, cookie 0,
  priority 0, action `NORMAL`.

## Rules

- Never put `CloudflareWARP` on `ovsbr0`. It is a layer-3 tun, and bridging it
  cuts every outbound path.
- Flow writes go only through the sealed plugins `openflow`, `ovsdb_bridge`,
  `rovs_commands` and `rtnetlink`. Never write with `ovs-*` tools.
- `rovs-openflow` is a vendored fork (`vendor/rovs-openflow`) for the OF1.5
  `packet_type` match; it is the only `[patch.crates-io]` entry.
- Netmaker is retired, along with the `op-grpc-adapters` crate.
