# op-plugins

> Plugin system with state management, domain plugins, and snowball footprints

| | |
|---|---|
| Path | `crates/op-plugins` |
| Package | `op-plugins` |
| Workspace member | yes |
| Source lines | 170356 |
| Entry | `crates/op-plugins/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-plugins: Plugin system with state management and snowball footprints

Features:
- Plugin trait with desired state management
- State plugins for network, LXC, systemd, OpenFlow, etc.
- BTRFS subvolume storage per plugin
- Automatic hash footprints for snowball audit trail
- Auto-creation of missing plugins
- Lifecycle hooks
- Canonical plugin-document persistence into the schema catalog

## Binaries

- `op-guest-backend`
- `op-mail-admin`
- `opblob`

## Top-level modules (13)

`auto_create`, `builtin`, `canonical`, `chat`, `default_registry`, `dynamic_loading`, `plugin`, `registry`, `service_def`, `state`, `state_plugins`, `state_publisher`, `threetched_runtime_types`

## Path dependencies

- [_3tched-fs](_3tched-fs.md)
- [ai-sdk](ai-sdk.md)
- [op-agents](op-agents.md)
- [op-core](op-core.md)
- [op-network](op-network.md)
- [op-plugin-lint](op-plugin-lint.md)
- [op-snowball](op-snowball.md)
- [op-state](op-state.md)
- [op-state-store](op-state-store.md)

## Used by

- [op-cognitive](op-cognitive.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-llm](op-llm.md)
- [op-services](op-services.md)
- [op-workflows](op-workflows.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_plugins` rustdoc](../api/op_plugins/index.html).
The link works only after that build; `cargo doc` is not run by default.

