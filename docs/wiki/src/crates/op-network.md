# op-network

> Native networking: OpenFlow (all versions, pure Rust), OVSDB JSON-RPC, rtnetlink, Proxmox API, container networking

| | |
|---|---|
| Path | `crates/op-network` |
| Package | `op-network` |
| Workspace member | yes |
| Source lines | 20940 |
| Entry | `crates/op-network/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-network: Network Management with OpenFlow, OVSDB, and Container Networking

This crate provides:
- Native OpenFlow protocol implementation (all versions, pure Rust)
- OVSDB JSON-RPC client for OVS bridge management
- Network plugin for OVS/OVSDB persistence
- Socket networking support
- Container networking with OpenFlow routing
- Native Proxmox API client for LXC container management

## Binaries

- `op-identity-storage`
- `op-of-controller`
- `op-ovsbr0-setup`
- `op-rtnetlink-init`

## Top-level modules (36)

`browser_ingress`, `browser_label`, `browser_route`, `btrfs`, `controller`, `controller_flow_verify`, `controller_native_tests`, `datapath_safe`, `dbus_tls`, `door`, `error`, `identity`, `incus_root_subvolume`, `openflow`, `openflow_cookie`, `openflow_packet_in`, `openflow_translate`, `ovs_capabilities`, `ovs_error`, `ovs_netlink`, `ovsdb`, `ovsdb_monitor`, `ovsdb_monitor_tests`, `plugin`, `proxmox`, `rovs_proxy`, `rovs_proxy_native_tests`, `rtnetlink`, `seeded_boot`, `seeded_prepare`, `seeded_root`, `tls_sni`, `transport`, `unixctl`, `wgcf_egress`, `wireguard_kernel`

## Path dependencies

- [op-core](op-core.md)

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)
- [op-plugins](op-plugins.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_network` rustdoc](../api/op_network/index.html).
The link works only after that build; `cargo doc` is not run by default.

