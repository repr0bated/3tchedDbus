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

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-network/src/bin/op-identity-storage.rs`: Root-only identity storage preparation and Incus boot prerequisite.
- `crates/op-network/src/bin/op-identity-storage/lungs_attach.rs`: Operator-only FD transfer: clone in host namespace, then attach after idmap.
- `crates/op-network/src/bin/op-of-controller.rs`: OpenFlow 1.5 mTLS controller for ovsbr0
- `crates/op-network/src/bin/op-ovsbr0-setup.rs`: op-ovsbr0-setup — ensure ovsbr0 exists with datapath_type=system and add ports.
- `crates/op-network/src/bin/op-rtnetlink-init.rs`: Native rtnetlink boot configuration for the ovsbr0 service chain.
- `crates/op-network/src/browser_ingress.rs`: Userspace custody checks for the pinned browser-ingress BPF map. Public: fn `socket_cookie`, struct `BrowserIngressMap`.
- `crates/op-network/src/browser_label.rs`: The identity's UI label: its `session_id` encrypted under the host key. Public: DEFAULT_LABEL_KEY `&str`, DEFAULT_UI_DOMAIN `&str`, UI_PORT `u16`, struct `LabelKey`, fn `label_of`.
- `crates/op-network/src/browser_route.rs`: Opaque browser-route identity derived from one committed identity sled. Public: struct `BrowserConnectionKey`, struct `BrowserRouteHandle`, struct `CommittedBrowserIdentity`, enum `BrowserRouteError`, fn `derive_route_handle`.
- `crates/op-network/src/btrfs.rs`: Native btrfs device operations via ioctl — no CLI subprocesses. Public: fn `device_add`, fn `device_remove`, fn `identity_mount_present`, fn `verify_unmounted_source`, fn `verify_identity_mount`, fn `verify_dedicated_mount`.
- `crates/op-network/src/controller.rs`: OpenFlow 1.5 controller server (passive mode) Public: type `FlowAdmission`, fn `build_flow_mod_add`, fn `build_flow_mod_normal`, struct `OpenFlowController`, struct `OpenFlowControllerHandle`.
- `crates/op-network/src/controller_flow_verify.rs`: OpenFlow 1.5 flow-description readback, used inside the sole connection
- `crates/op-network/src/controller_native_tests.rs`: Isolated native OVS userspace datapath. Every socket and database is private;
- `crates/op-network/src/datapath_safe.rs`: Safe OVS datapath attach helpers (plugin contract). Public: FALLBACK_COOKIE `u64`, MANAGED_COOKIE `u64`, fn `ensure_fallback_normal`, fn `fallback_present`, fn `set_fail_mode`, fn `ensure_controller_in_band`, fn `del_controller`, fn `set_controller`, struct `DatapathHealth`, fn `get_datapath_health`, fn `attach_controller_safe`.
- `crates/op-network/src/dbus_tls.rs`: Private native D-Bus transport between the admitted bridge and a decoy. Public: fn `client_config`, fn `server_config`, struct `TlsDbusSocket`, struct `TlsRead`, struct `TlsWrite`.
- `crates/op-network/src/door/mod.rs`: Handoff to the door over its local socket. Public: mod `proxy`, DEFAULT_LUNGS_SOCKET `&str`, HANDOFF_QUEUE_DEPTH `usize`.
- `crates/op-network/src/door/proxy.rs`: Handoff from a terminated transport into the door's local socket. Public: struct `DoorTarget`, struct `DoorProxy`.
- `crates/op-network/src/error.rs`: Error types for the user-space ingress stack. Public: enum `NetworkError`.
- `crates/op-network/src/identity/mod.rs`: Carrying the decoy's credential into gRPC metadata. Public: mod `sealed_id`, ASSERTION_METADATA_KEY `&str`, trait `IdentityMetadataInjector`, struct `PassthroughInjector`.
- `crates/op-network/src/identity/sealed_id.rs`: The one credential a transport carries to the door. Public: MAX_BLOB_BYTES `usize`, enum `CredentialKind`, struct `SealedIdentityBlob`.
- `crates/op-network/src/incus_root_subvolume.rs`: Read-only proof of an Incus Btrfs container root, distinct from its API Public: enum `RootSubvolumeState`, enum `MissingRootPreparation`, struct `QuarantinedRootStub`, fn `inspect_root_subvolume`, fn `prepare_missing_root_for_rebuild`.
- `crates/op-network/src/lib.rs`: op-network: Network Management with OpenFlow, OVSDB, and Container Networking Public: mod `browser_ingress`, mod `browser_label`, mod `browser_route`, mod `btrfs`, mod `controller`, mod `datapath_safe`, mod `dbus_tls`, mod `incus_root_subvolume`, mod `openflow`, mod `openflow_cookie`, mod `openflow_packet_in`, mod `openflow_translate`, and 16 more.
- `crates/op-network/src/openflow.rs`: OpenFlow protocol types backed by `rovs-openflow`. Public: enum `FlowAction`, struct `FlowEntry`, enum `OpenFlowVersion`, struct `OpenFlowClient`, struct `SwitchFlow`, fn `decode_flow_desc`, struct `SwitchPort`, fn `decode_port_desc`, mod `fake_switch`.
- `crates/op-network/src/openflow_cookie.rs`: Flow identity for the `openflow` plugin: the cookie is derived, never stored. Public: COOKIE_PREFIX `u64`, COOKIE_PREFIX_MASK `u64`, MAX_BRIDGE_LEN `usize`, struct `FlowIdentity`, fn `is_plugin_cookie`.
- `crates/op-network/src/openflow_packet_in.rs`: Packet-in controller wiring (spec rovs-openflow, task 7, design D7). Public: DEFAULT_PACKET_IN_HOST `&str`, DEFAULT_PACKET_IN_PORT `u16`, DEFAULT_PACKET_IN_ADDRESS `&str`, struct `PacketInConfig`, struct `PacketInController`, fn `start`.
- `crates/op-network/src/openflow_translate.rs`: Translates the `openflow` plugin's JSON `FlowEntry`/`FlowAction` schema Public: struct `JsonFlowEntry`, enum `JsonFlowAction`, fn `json_flow_to_add`, fn `json_flow_to_delete`, fn `json_flow_to_modify`.
- `crates/op-network/src/ovs_capabilities.rs`: OVS Capability Detection and LLM Context Generation Public: struct `OvsCapabilities`, fn `counter_excuses`, fn `excuses_to_llm_context`.
- `crates/op-network/src/ovs_error.rs`: OVS-specific error types for better error handling and debugging Public: enum `OvsError`, fn `netlink_error_message`, fn `from_netlink_error`.
- `crates/op-network/src/ovs_netlink.rs`: Native OVS Generic Netlink client - direct kernel datapath communication Public: OVS_DATAPATH_FAMILY `&str`, OVS_VPORT_FAMILY `&str`, OVS_FLOW_FAMILY `&str`, OVS_PACKET_FAMILY `&str`, OVS_DP_HEADER_SIZE `usize`, OVS_DP_CMD_UNSPEC `u8`, OVS_DP_CMD_NEW `u8`, OVS_DP_CMD_DEL `u8`, OVS_DP_CMD_GET `u8`, OVS_DP_CMD_SET `u8`, OVS_DP_ATTR_UNSPEC `u16`, OVS_DP_ATTR_NAME `u16`, and 59 more.
- `crates/op-network/src/ovsdb.rs`: OVSDB client via D-Bus (zbus) Public: struct `OvsdbClient`.
- `crates/op-network/src/ovsdb_monitor.rs`: Event-driven, selected-column OVSDB topology observation. Public: MAX_SNAPSHOT_ROWS `usize`, type `OvsdbRow`, struct `OvsdbSnapshot`, enum `MonitorObservation`, fn `subscribe`, type `ProtocolRow`, type `ProtocolTables`, struct `ProtocolSnapshot`, enum `ProtocolObservation`, struct `MonitorSubscription`, fn `subscribe_protocol`.
- `crates/op-network/src/plugin.rs`: Network plugin with OVS/OVSDB persistence Public: struct `NetworkPlugin`, struct `OvsBridge`, struct `OpenFlowConfig`, struct `NetworkInterface`, struct `OvsdbConfig`.
- `crates/op-network/src/proxmox.rs`: Native Proxmox API Client Public: struct `ProxmoxClient`, struct `ProxmoxToken`, struct `LxcContainer`, struct `CreateContainerRequest`, struct `ContainerStatus`, struct `ProxmoxResponse`, struct `TaskStatus`, struct `ProxmoxVersion`.
- `crates/op-network/src/rovs_proxy.rs`: OVSDB access for the workspace. Public: mod `monitor`, type `NativeAdmission`, struct `OvsdbDbusClient`, struct `ProtocolMonitorStart`, struct `LockReceipt`, struct `UnlockReceipt`.
- `crates/op-network/src/rtnetlink.rs`: Rtnetlink helpers - native netlink operations for IP addresses and routes Public: struct `NetworkInterface`, struct `InterfaceAddress`, fn `list_interfaces`, fn `list_interfaces_strict`, fn `get_default_route`, fn `add_ipv4_address`, fn `del_ipv4_address`, fn `flush_addresses`, fn `link_up`, fn `link_down`, fn `add_default_route`, fn `add_default_route_onlink`, and 12 more.
- `crates/op-network/src/seeded_boot.rs`: Boot prerequisite for Incus: mount trusted prepared leaves, never provision Public: fn `unmount_session`, fn `mount_all`, fn `install_verified`.
- `crates/op-network/src/seeded_prepare.rs`: Root-only, one-shot operator preparation of a blank identity leaf. Public: struct `PreparedLeafReceipt`, fn `prepare_leaf`.
- `crates/op-network/src/seeded_root.rs`: Fail-closed mount gate for a prepared Btrfs seed and writable sprout. Public: struct `SeededRootDescriptor`, struct `SeededProvisionDescriptor`, struct `SeededProvisionReceipt`, struct `SeededProvisionGuard`, struct `SeededRootMount`, fn `unmount_seeded_root`, fn `verify_seeded_root_mounted`, fn `ensure_seeded_root_mounted`, fn `provision_seeded_leaf`.
- `crates/op-network/src/tls_sni.rs`: Read the TLS ClientHello `server_name` from an accepted socket without Public: MAX_CLIENT_HELLO `usize`, enum `ClientHello`, fn `parse_client_hello`, fn `peek_server_name`.
- `crates/op-network/src/transport/mod.rs`: Encrypted user-space ingress transports. Public: mod `masque`, mod `ssh_tunnel`, mod `warp`, TUNNEL_MTU `u16`, enum `TransportKind`, trait `EncryptedTransportListener`.
- `crates/op-network/src/unixctl.rs`: OVS `unixctl` client (the wire protocol behind `ovs-appctl`). Public: fn `vswitchd_ctl_path`, fn `appctl`, fn `appctl_at`, struct `StaticFdbEntry`, fn `static_fdb_from_env`, fn `static_fdb_present`, fn `ensure_static_fdb`, fn `ensure_static_fdb_entries`.
- `crates/op-network/src/wgcf_egress.rs`: Restore the decoy's existing marked WARP route without changing WireGuard Public: struct `PolicyReceipt`, fn `restore_selected_policy`.
- `crates/op-network/src/wireguard_kernel.rs`: Linux kernel WireGuard control for the explicit decoy role. Public: struct `KernelPeerConfig`, struct `KernelDeviceConfig`, struct `KernelPeerSnapshot`, struct `KernelDeviceSnapshot`, fn `generate_keypair`, fn `public_from_private`, fn `apply_device`, fn `remove_peer`, fn `configure_link`, fn `get_device`, fn `list_devices`, fn `delete_device`.

## Path dependencies

- [op-core](op-core.md)

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)
- [op-plugins](op-plugins.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_network` rustdoc](../api/op_network/index.html).
The link works only after that build; `cargo doc` is not run by default.

