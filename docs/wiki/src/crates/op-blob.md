# op-blob

> Schema-driven plugin object blobs: schemars struct -> PluginSchema (single source of truth) -> sealed zero-copy blob (schema + D-Bus/gRPC identity + reflection descriptors + OSCAL metadata) -> active reflection catalog -> btrfs filesystem image

| | |
|---|---|
| Path | `crates/op-blob` |
| Package | `op-blob` |
| Workspace member | yes |
| Source lines | 4326 |
| Entry | `crates/op-blob/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

### op-blob — schema-driven plugin object blobs

Implements the pipeline defined in
`.kiro/specs/schemars-to-reflection-plugin-pipeline/` and the
schema-coupled-plugin-blob-reflection whitepaper:

```text
Rust state/input/output structs (#[derive(schemars::JsonSchema)])
  -> schemars JSON Schema 2020-12
  -> adapter::plugin_schema_from_json
  -> PluginSchema                      <- SINGLE SOURCE OF TRUTH
  -> blob::blobify
  -> PluginObjectBlob                  <- sealed projection: schema + metadata
       schema_json + schema_hash
       D-Bus identity (/org/opdbus/v1/plugins/<name>)
       gRPC identity + FileDescriptorSet (typed, per-method)
       method manifest (subid, capability, side_effect, idempotent)
  -> catalog::ActiveReflectionCatalog  <- /dev/shm/opdbus/plugin-blobs/<id>.<hash>.blob
  -> btrfs::seal_blobs_into_btrfs_image <- btrfs filesystem in the blob artifact
```

Non-negotiable rules carried over from the whitepaper:
1. `PluginSchema` is the source of truth. The blob is a frozen projection,
   never a second source.
2. The plugin owns its schema; schemars is the derivation tool, not the
   published contract.
3. Blobs are per-object artifacts (one plugin, one blob, one schema hash),
   replacing the monolithic `/dev/shm/live-schema.json` runtime shape.
4. Reflection advertises only active blobs; descriptors are synthesized
   from `MethodDecl.args/returns` — no phantom services.
5. Zero-copy: a sealed blob is a sectioned byte image; `BlobRef` hands out
   borrowed slices (schema JSON, manifest, descriptor bytes) without
   re-parsing or re-allocating on the read path.

Divergences from the full workspace (documented, deliberate):
- The local `PluginSchema` is a reduced WORKING VIEW used only for
  descriptor/manifest synthesis. Real plugins are sealed through
  `blobify_plugin_schema`, which seals the FULL canonical
  `op_state_store::PluginSchema` JSON (signals, guarantees, category, …);
  read it back with `BlobRef::state_store_schema`.
- Plugin descriptor bytes are hand-encoded protobuf (`descriptor.rs`).
  Standard JSON well-known descriptors come from prost-reflect's built-ins.

## Top-level modules (12)

`adapter`, `blob`, `btrfs`, `catalog`, `demo`, `descriptor`, `field_context`, `identity`, `index`, `json_schema_proto`, `schema`, `subid`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-blob/src/adapter.rs`: Translator layer: schemars-derived JSON Schema 2020-12 -> `PluginSchema`. Public: fn `plugin_schema_from_json`, fn `try_plugin_schema_from_json`, fn `apply_state_defaults`, fn `method_decl_from_schemars_with_output`, struct `AckOutput`, struct `EmptyInput`, fn `schema_diffs`.
- `crates/op-blob/src/blob.rs`: `PluginObjectBlob` — the sealed, self-describing projection of one Public: MAGIC `&[u8`, FORMAT_VERSION `u16`, SECTION_SCHEMA_JSON `u32`, SECTION_MANIFEST_JSON `u32`, SECTION_DESCRIPTOR_SET `u32`, SECTION_META_JSON `u32`, fn `state_contract_hash`, struct `DbusIdentity`, struct `GrpcIdentity`, struct `MethodManifest`, struct `BlobManifest`, struct `PluginObjectBlob`, and 8 more.
- `crates/op-blob/src/btrfs.rs`: Btrfs filesystem **in** the blob artifact. Public: struct `BtrfsImageReport`, fn `seal_blobs_into_btrfs_image`, fn `verify_btrfs_image`, fn `which_mkfs`.
- `crates/op-blob/src/catalog.rs`: `ActiveReflectionCatalog` — the bridge-owned mutable layer that Public: DEFAULT_SHM_DIR `&str`, MANIFEST_FILENAME `&str`, struct `ActiveReflectionCatalog`, struct `BlobStore`, fn `read_plugin_state_store_schema`, fn `read_plugin_schema_shm`, fn `read_manifest_plugin_ids`, fn `read_manifest_plugin_ids_shm`.
- `crates/op-blob/src/demo.rs`: Reference plugins proving "the plugin is the schema pipeline" end-to-end. Public: struct `SocketEndpoint`, struct `UnixSocketState`, struct `BindInput`, struct `CloseInput`, fn `unix_socket_schema`, struct `WireGuardPeer`, struct `WireGuardInterface`, struct `WireGuardState`, struct `SetDeviceInput`, struct `AddPeerInput`, fn `wireguard_schema`.
- `crates/op-blob/src/descriptor.rs`: Typed gRPC reflection descriptors synthesized from `PluginSchema.methods` Public: struct `MethodDescriptor`, fn `descriptor_set_for_plugin`, fn `try_descriptor_set_for_plugin`, fn `method_file_descriptor`, fn `try_method_file_descriptor`, fn `proto_field_name`, fn `validate_proto_field_aliases`, fn `validate_json_schema_field_aliases`, fn `pascal_case`, fn `snake_case`, struct `FileSummary`, fn `decode_file_summaries`.
- `crates/op-blob/src/field_context.rs`: Plugin-owned semantic classifications at exact canonical schema paths. Public: struct `PluginFieldContexts`, fn `apply_registered_contexts`.
- `crates/op-blob/src/identity.rs`: WireGuard keypair as the object identity. Public: struct `BlobIdentity`, struct `SessionBinding`, enum `SessionLifespan`, struct `WgKeypair`, fn `b64_encode`, fn `b64_decode`.
- `crates/op-blob/src/index.rs`: Per-blob method index: `<plugin_id>.<hash16>.idx` beside its sealed blob. Public: fn `index_file_name`, fn `index_path_for_blob`, fn `read_index`, fn `build_index`, fn `write_index`, struct `MethodIndex`.
- `crates/op-blob/src/json_schema_proto.rs`: Shared JSON Schema field mapping for sealing, build and runtime gRPC adapters. Public: fn `needs_scalar_presence`, fn `json_schema_type_to_proto`.
- `crates/op-blob/src/lib.rs`: Implements the pipeline defined in Public: mod `adapter`, mod `blob`, mod `field_context`, mod `btrfs`, mod `catalog`, mod `demo`, mod `descriptor`, mod `identity`, mod `index`, mod `json_schema_proto`, mod `schema`, mod `subid`, and 7 more.
- `crates/op-blob/src/schema.rs`: `PluginSchema` — the published single source of truth for a plugin's Public: DIALECT_2020_12 `&str`, enum `FieldType`, enum `Constraint`, struct `FieldSchema`, enum `SideEffect`, struct `MethodDecl`, struct `PluginSchema`, struct `PluginSchemaBuilder`, fn `hex`.
- `crates/op-blob/src/subid.rs`: OSCAL subid validation per `subid-taxonomy.md`:

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)
- [op-mcp](op-mcp.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_blob` rustdoc](../api/op_blob/index.html).
The link works only after that build; `cargo doc` is not run by default.

## README

Included verbatim from `crates/op-blob/README.md`. Its relative links point into the repository.

{{#include ../../../../crates/op-blob/README.md}}

