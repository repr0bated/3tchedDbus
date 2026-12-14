# op-blob

> Schema-driven plugin object blobs: schemars struct -> PluginSchema (single source of truth) -> sealed zero-copy blob (schema + D-Bus/gRPC identity + reflection descriptors + OSCAL metadata) -> active reflection catalog -> btrfs filesystem image

| | |
|---|---|
| Path | `crates/op-blob` |
| Package | `op-blob` |
| Workspace member | yes |
| Source lines | 3920 |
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

## Top-level modules (10)

`adapter`, `blob`, `btrfs`, `catalog`, `demo`, `descriptor`, `identity`, `json_schema_proto`, `schema`, `subid`

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)
- [op-mcp](op-mcp.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_blob` rustdoc](../api/op_blob/index.html).
The link works only after that build; `cargo doc` is not run by default.

## README

Included verbatim from `crates/op-blob/README.md`. Its relative links point into the repository.

{{#include ../../../../crates/op-blob/README.md}}

