# Schema and sealed blobs

Sources: `crates/op-blob/src/lib.rs` (crate docs), `AGENTS.md` invariants,
`crates/op-oscal-subid/src/lib.rs`, and the Library pages
[schema-coupled plugin blob whitepaper](../library/docs/schema-coupled-plugin-blob-reflection-whitepaper.md),
[schema from structs](../library/docs/schema-from-structs.md) and
[blob page spec](../library/docs/blob-page-spec.md).

## One schema per plugin

Each plugin defines its schema in Rust under
`crates/op-plugins/src/state_plugins/`, using `plugin_scaffold_helpers.rs`.
That schema is the single source of truth. D-Bus method signatures, 3tchedFS
operation files, gRPC shapes and UI field renderers all derive from it, and
inputs are validated against it. There is no parallel schema directory, and the
file `plugin_schema_defs.rs` that older docs mention does not exist.

## The pipeline

From the `op-blob` crate docs:

```text
Rust state/input/output structs (#[derive(schemars::JsonSchema)])
  -> schemars JSON Schema 2020-12
  -> adapter::plugin_schema_from_json
  -> PluginSchema                      <- single source of truth
  -> blob::blobify
  -> PluginObjectBlob                  <- sealed projection: schema + metadata
       schema_json + schema_hash
       D-Bus identity (/org/opdbus/v1/plugins/<name>)
       gRPC identity + FileDescriptorSet (typed, per method)
       method manifest (subid, capability, side_effect, idempotent)
  -> catalog::ActiveReflectionCatalog  <- /dev/shm/opdbus/plugin-blobs/<id>.<hash>.blob
  -> btrfs::seal_blobs_into_btrfs_image <- btrfs filesystem in the blob artifact
```

Rules the crate carries:

1. `PluginSchema` is the source; the blob is a frozen projection.
2. The plugin owns its schema; schemars only derives it.
3. One plugin, one blob, one schema hash.
4. Reflection advertises only active blobs; descriptors are built from the
   declared method arguments and returns, so there are no phantom services.
5. Zero-copy: consumers borrow slices of the sealed image and never re-hash.

Real plugins are sealed with `blobify_plugin_schema`, which seals the full
canonical `op_state_store::PluginSchema` JSON.

## The catalog

- Sealed blobs: `/dev/shm/opdbus/plugin-blobs/<plugin_id>.<schema_hash16>.blob`,
  each with a `.manifest.json`. The blob format magic is `OPBLOB01`.
- A plugin exists if and only if its blob is in the catalog. The sole writer is
  the sealer in `op-blob`, driven by the `opblob` binary (`seal-shm`,
  `persist`, `seal-plugins`). See [Building](../guide/building.md).
- Plugin state projections live in `/dev/shm/opdbus/state/<plugin>.json`.
- `crates/op-grpc-bridge/src/schema_loader.rs` reads only manifest-pinned
  schemas from the sealed catalog. It is not a file fallback.
- Retired: `/dev/shm/opdbus/schemas`, `live-schema.json`,
  `/dev/shm/plugin_schema.dat`.

The `threetched` plugin's schema is captured from the verified
`/usr/bin/threetched` binary (`threetched config schema`) on every seal
(owner, 2026-10-18).

## Sub-identifiers

Every artifact carries a stable `uuid` and a readable `subid`
(`crates/op-oscal-subid`, the single source of the taxonomy):

```text
<category>.<component-type>.<subject>.<verb>[.<facet>][@vN]
```

Categories in source: `src`, `prj`, `sch`, `mut`, `obs`, `evt`, `exp`. The
`uuid` and compliance mappings live in metadata, never in the subid string.
Example from source: `mut.service.session-genesis.mint@v1`. See
[Compliance](compliance.md) and the Library pages
[sub-id taxonomy](../library/docs/subid-taxonomy.md) and
[sub-id projection catalog](../library/docs/subid-projection-catalog.md).
