# Logical Cozo cell recovery before chunk-backed storage

The logical archive conversion and the block-device chunker are separate
layers. A Btrfs send stream or a CBLK header cannot identify Cozo relations,
columns, native values or keys. Never interpret existing 64 KiB disk frames
as cell-level recovery evidence.

## Portable conversion (initial implementation)

`cozo-cell-blobs pack input.json cells.blob` reads the existing validated
Cozo relation archive format on ordinary staging storage, before copying any
converted data to a new ublk-backed filesystem. Each cell is an independently
framed, Zstd-compressed tagged native value together with its primary key;
the uncompressed frame header includes the complete relation schema, exact
column, relation/row/column ordinal, codec and schema digest. Relation frames
preserve empty relations. The manifest/end frames commit to the canonical
original archive. Decoding rejects missing, altered, reordered or additional
frames, schema/row-key mismatches, and duplicate keys. This detects corruption;
integrity hashes are not proof of origin or an authentication signature.

Use `verify` for an independent readback, and `unpack` to reconstruct the
typed portable archive without needing a separate schema catalog. Input and
reconstructed archive obey the existing portable export limits (64 MiB,
100,000 rows, 256 relations). The existing native restore path is still responsible for
Cozo type, schema, index and trigger validation. Native export currently
rejects unsupported relation metadata and internal values: a successful
conversion is not proof that an entire production catalog is exportable.
Preserve every source until coverage and a native restore have succeeded.

The tool deliberately does not read live RocksDB files, change the engine's
tuple representation, write into an existing Cozo database, copy identity
seeds, or format any disk. Packed cells are the recovery representation,
not yet the canonical live store. In the production design, each committed
cell needs a schema-bearing blob; a typed query projection must be recoverable
from those blobs and kept consistent with them atomically. Ordinary RocksDB
compression must be disabled only when opening a validated new store, not by
editing the currently active database. Btrfs block-level chunking remains
the separate underlying sparse device layer. The physical chunker may skip
compression of already-compressed data.

## Migration gates

1. Keep old storage online during compliance vectorization. New main and
   subsidiary pools remain empty until converted data has verified.
2. On the subsidiary first, validate an isolated native Cozo export,
   pack/unpack and native restoration, including empty relations, typed
   values, missing/corrupt frames and persistence across reopen. Test
   filesystem placement only after conversion. No changes to existing
   subsidiary identity or old pools.
3. Before Incus cutover, establish complete inventory and export coverage,
   including schemas and actual native types and independent recovery for
   both selected identities (Malkovich and Gnoppix), their sleds and read-only
   seeds. Filesystem objects without Cozo cells require a separate recovery
   representation. Btrfs subvolume transport is not logical cell conversion.
4. Wait for completion of vectorization and a quiesced, confirmed maintenance
   window before processing live Incus state. Verify the newly populated
   destination and independent restore; retain originals for rollback.

Do not infer production compatibility from a round-trip on a synthetic
portable archive alone.


## Validation procedure

Build and run the codec tests with:
`cargo test --locked -p op-cozo-store --bin cozo-cell-blobs -- --test-threads=1`.
Build the executable with
`cargo build --locked -p op-cozo-store --bin cozo-cell-blobs`.

For the native integration test, provide a private temporary directory on
ordinary ext4 using TMPDIR, the absolute compiled binary path via
OP_CELL_BLOB_TEST_BIN, and an isolated writable scratch directory on
the verified subsidiary destination via OP_CELL_BLOB_TEST_DEST.
Run:

```sh
cargo test --locked -p op-plugins --lib cozo_cell_blob_subsidiary_roundtrip -- --ignored --test-threads=1
```

The test creates no live identity or instance, exports native Cozo relations
into staging, converts and verifies the blob before placing it on the
new pool, reads it back, restores on staging and compares the native
schema and values after reopening. The disposable scratch directory is
removed before success. This proves portable logical recovery and
placement, not canonical live cell storage or whole-pool migration.
