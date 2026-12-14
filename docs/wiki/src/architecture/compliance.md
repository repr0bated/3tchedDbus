# Compliance

Sources: `crates/op-grpc-bridge/src/compliance_http.rs`; runit
`deploy/runit/compliance-cozo/run`; root document `vectorize-compliance-corpus.md`;
crate pages [op-compliance](../crates/op-compliance.md) and
[op-oscal-subid](../crates/op-oscal-subid.md).

## OSCAL sub-identifiers

Every operation and artifact has a readable sub-id from the
`op-oscal-subid` taxonomy and a stable uuid with compliance mappings in
metadata. See [Schema and sealed blobs](schema-and-blobs.md#sub-identifiers).
The `oscal_subid_registry` plugin owns the taxonomy at runtime, and the
cognitive plugin publishes an `oscal_subids` operation.

## The compliance server

- `op-grpc-bridge` serves `/compliance` as static files and proxies
  `/compliance/api/*` to `CC_COZO_UPSTREAM`, default
  `http://127.0.0.1:8787` (`compliance_http.rs`).
- That upstream is the runit service `compliance-cozo`: a TypeScript app
  (`tsx`) at `/srv/git/compliance-datasets-provenance`, state in
  `/var/lib/compliance-cozo`, port 8787.
- Other compliance runit entries: `op-compliance-static`, and the enabled
  `op-compliance-wireguard`.
- The `op-compliance` crate is small ("The Law Firm").

## The compliance corpus and vectors

From `vectorize-compliance-corpus.md`:

| Item | Value |
| --- | --- |
| Runner | `/srv/git/compliance/vectorize_compliance.py` (outside this repo) |
| Models | `voyage-context-4`, then `voyage-4-large`, `voyage-4`, `voyage-4-lite` |
| Token cap | 199M per model |
| Qdrant collection | `oscal_subid_compliance_corpus`, cosine, 1024 dimensions |
| Qdrant endpoint | gRPC `127.0.0.1:6334` |
| Cozo store | RocksDB at `/srv/git/compliance/cozo` |
| Journal | `/srv/git/compliance/journal.jsonl` |

**Unconfirmed here:** project notes from 2026-12-13 say all 489 documents were
on chunk format v3 and ready to embed, and that the Qdrant change `5ff2b72`
was live. Those were not re-checked for this book, and `5ff2b72` is not a
3tchedDbus commit.
