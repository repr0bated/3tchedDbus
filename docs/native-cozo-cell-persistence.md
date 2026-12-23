# Native pre-write logical cell persistence

## Verified predecessor and scope

The historical `odbus-verified` checkout (dev 01037038) includes
`be411329`: CBLK self-describing physical block envelopes, and `op-blob`:
sealed per-plugin object schemas. Neither is an interceptor for native Cozo
row writes. The pinned Cozo 0.7.6 uses ordered keys and a MessagePack tuple
of non-key values; direct query, import and update paths bypass per-cell
recovery. The portable cell converter and the single Btrfs transport blob
are independent, tested artifacts, not live persistence.

## Opt-in format, not an in-place upgrade

The isolated candidate vendors the pinned MPL-2.0 Cozo source and adds a
new explicitly versioned RocksDB mode. Native manifest version 4 plus
the internal Cozo storage marker 1 identify the new logical format.
Legacy manifest 3/storage marker 0 remain unchanged. Old stores cannot
be silently converted by opening them as the new mode; legacy first
requires export and verified restore into a new store. Existing v4
stores are automatically detected by the Rust `CozoGraphShuttle` opener.
The new store opens the exact no-RocksDB-compression private profile;
SST, bottommost, every level, blob files and WAL do not compress. The
filesystem/device CBLK layer remains separate.

The primary relation write boundary creates a framed `CELLBL02` blob for
**each key and non-key value** before the row is written. Each frame has
complete native column schema metadata and digest, relation and column
identity, row key, lossless tagged native value, length and integrity
digest. The payload (only) is Zstd-compressed. Row storage packs
independently described frames under a single native ordered key; the
same Cozo transaction publishes all the cells, so there is no partial
row publication or separate authoritative store. Ordered keys and
secondary/advanced indexes are query projections; rebuildable internal
indexes may retain their native encoding. The primary read path
reassembles and verifies the cells before returning typed Cozo values.
Temporary relations retain native representation. Link/schema existence
does not establish legal compliance.

## Acceptance and cutover gates

- Native tests must exercise put/insert/import/update/replace/remove,
  key-only and typed values including 64-bit integers, Bytes, null,
  lists, vectors, ordinary index lookup, persistence across reopen,
  version refusal and raw recovery-envelope evidence in RocksDB.
- Integrity tests must reject damaged/truncated/out-of-order/incompatible
  cell frames without treating a corrupt candidate as a new record. A
  standalone frame inspector/recovery path should recover row/column,
  native schema and value without a separate catalog.
- Empty relations and complete relation index/trigger/access metadata
  must still be exported and accounted for; a frame alone cannot prove
  complete catalog coverage. Native custom types or defaults unsupported
  by the portable archive need explicit coverage before migration.
- Existing Cozo databases, including the separate compliance service's
  Node engine, are not changed by an un-deployed Rust source patch.
- No migration of live identities before the compliance vectorization
  finishes and the maintenance window is confirmed. Independently verify
  logical restore and query equivalence, and Btrfs/LXD/Incus file
  readback. Retain original source roots for rollback. Static readonly
  filesystem seeds need one schema-bearing stream blob per subvolume,
  not extra transport chunk records.


The raw SQLite backup/restore/import entrypoints are explicitly rejected for
the cell-blob format: they copy untyped storage bytes and could bypass cell
encoding. Use the typed relation archive and restore workflow instead.
Logical assertions compare decoded tagged values rather than newly encoded
bytes so adding derived indexes does not invalidate unchanged data.

The native frame inspection API and `cozo-cell-blobs inspect-native FRAME`
recover an independent verified frame with human-readable column names,
declared types and key/default attributes, exact native relation metadata,
the row key and the tagged cell value. A scanner must never infer current
state solely from frames in stale WAL/SST records; native transaction/sequence
metadata and validated restore determine which revisions are current.

## Verified candidate results (December 23, 2026)

- Native persistent typed write/read, key-only relation, import, update,
  index, ensure after schema change, replace, insert, remove, raw-backup
  refusal and version gates passed.
- Independent inspection recovered the committed key, payload and schema
  from a raw RocksDB file; corrupted and truncated frames were rejected.
- On the verified new subsidiary ublk/Btrfs disk, the native v4 store
  was created in an isolated scratch directory, written, closed,
  reopened, and independently recovered. Scratch was removed afterward.
  The original pool and LXD instance inventory were not modified.
- Full crate regression on unchanged legacy baseline (secure umask 077):
  157 passed, 2 existing failures. Candidate: 158 passed, same 2 failures
  (desktop credential genesis fixture and UI gallery promotion count).
  No additional failure was introduced. The old run under default umask
  002 also failed an ownership/permission fixture; matching secure umask
  resolved it. This is not a workspace-wide passing claim.

Vendored Cozo 0.7.6 matches the prior crates.io package from the local
Cargo registry (prior package checksum
3a0e07500b27e8f77ebcb6eac4c9a76a173f960da42e843fd13cd8f74178e3f8).
The MPL-2.0 license and original Cargo manifest are retained.
