# cozo-ublk

> (no description in Cargo.toml)

| | |
|---|---|
| Path | `crates/cozo-ublk` |
| Package | `cozo-ublk` |
| Workspace member | yes |
| Source lines | 947 |
| Entry | `crates/cozo-ublk/src/main.rs` |

## Crate documentation

From the `//!` comments in `main.rs`:

Foreground ublk target backed by the op-cozo-store block store.

Serves one registered device (default `pool-default-persist`) as
`/dev/ublkb<UBLK_DEV_ID>`: 4 KiB logical blocks, 64 KiB chunks.

- Several hardware queues (`OP_UBLK_QUEUES`, default 4, 1..=8), each on
  its own thread, share one chunk cache with per-chunk (striped) locks, so
  requests on different chunks run in parallel and a partial-chunk
  read-modify-write never races another request on the same chunk.
- Each queue drains every request that one io_uring wakeup delivered,
  applies them in order against the cache, and, if any of them is a FLUSH
  or FUA write, commits the whole dirty set in ONE store write batch with
  ONE generation (synced) before completing the batch.
- The cache is a bounded write-back cache of decoded chunks
  (`OP_UBLK_CACHE_MB`, default 256). The device advertises a volatile
  write cache, so only FLUSH/FUA promise durability, which they get.

Never open or mount `/dev/ublkbN` from this process: that deadlocks the
queue. The runit service mounts it.

Environment:
  OP_UBLK_COZO_DB_PATH  store path (default /var/lib/op-dbus/ublk-cozo)
  UBLK_DEVICE           registered device id (default pool-default-persist)
  UBLK_DEV_ID           ublk device number (default 1)
  OP_UBLK_QUEUES        hardware queues, 1..=8 (default 4)
  OP_UBLK_QUEUE_DEPTH   tags per queue, 16..=256 (default 64)
  OP_UBLK_CACHE_MB      chunk cache size in MiB, 16..=8192 (default 256)
  OP_UBLK_DEBUG         1 = per-request debug lines (buffered, one write
                        per io_uring batch)

## Binaries

- `cblk-recover`
- `cozo-ublk`

## Top-level modules (1)

`cache`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/cozo-ublk/src/bin/cblk-recover.rs`: Offline recovery for CBLK-wrapped ublk chunks.
- `crates/cozo-ublk/src/cache.rs`: Bounded write-back cache of decoded 64 KiB chunks. Public: STRIPES `usize`, struct `ChunkCache`.
- `crates/cozo-ublk/src/main.rs`: Foreground ublk target backed by the op-cozo-store block store.

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`cozo_ublk` rustdoc](../api/cozo_ublk/index.html).
The link works only after that build; `cargo doc` is not run by default.

