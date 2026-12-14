# Audit chain

Sources: `crates/op-grpc-bridge/src/{runtime_checkpoint,runtime_sled_ledger,core_snowball_ledger,event_chain_access}.rs`;
crate pages [op-execution-tracker](../crates/op-execution-tracker.md),
[op-snowball](../crates/op-snowball.md),
[op-state-store](../crates/op-state-store.md); `AGENTS.md` (snowball as a
session ledger, owner 2026-11-02).

Every call that passes the door ends in a receipt, and receipts are appended to
a hash-chained ledger.

## Receipts

`op-execution-tracker` tracks each call from admission to completion and
materializes the receipt proof. The tracker's `ReceiptCompleted` commit and the
sled ledger append are a single action:

```text
runtime_checkpoint.rs  checkpoint_record
  -> runtime_sled_ledger::append_from_tracker   (the sole writer)
```

There is no second path (enforced by `tracker_hub_tests.rs`). Personal-mode
calls, personal namespaces and soul writes are filtered out before the append.

A 3tchedFS caller reads the receipt back from the `call` file after `fsync`.

## The bridge ledger

`core_snowball_ledger.rs` writes the bridge's keccak-chained `LedgerRecord`
JSON lines, fsynced, at `<sled>/snowball/bridge-ledger`. The sled's `ledger/`
directory is written by the host bridge only and is mounted read-only inside
the identity at `/agent/user`.

## Snowball

Owner, 2026-11-02: a snowball appends the session ledger. It does not take
snapshots and it does not roll back through a snapshot set. Vectorization runs
once at the end of the session.

Current source still exposes `create_snapshot`, `list_snapshots`,
`get_snapshot` and `rollback` on the snowball plugin. `AGENTS.md` says that
surface is not the owner's model. `op-snowball` uses ordinary directories, not
a btrfs subvolume.

## Public record

`op-state-store` has the binary `op-public-record`, which builds and verifies a
public record with a hash-chain entry. It replaces the older
`ui/scripts/record.ts` in the subsidiary repository.

## Event chain

MutationEngine records changes in the Event Chain, read through
`event_chain_access.rs`.

## Related

- [OSCAL sub-ids](schema-and-blobs.md#sub-identifiers) name what each receipt
  is about.
- The Kiroween hash-anchor work (`keccak.ts`, `EtchedAnchor`) lived in another
  repository and is unproven; see [unconfirmed](../unconfirmed.md).
