# Requirements — vector dump and chain links

Spec `vector-dump-chain-links`, source `.kiro/specs/vector-dump-chain-links/` (design.md, requirements.md, tasks.md).

## Design sections

- Overview
- How the current path actually works (observed, load-bearing)
- [A] The dump — timing first, then live vectors
- [B] Send to the replica — two streams into one writable chain root
- [C] On receive — ingest and chain relation in one pass
- [D] What stays exactly as it is
- Error handling
- Verification strategy

## Tasks: 0 of 13 done

Open tasks (first line of each, up to 20):

- 1.1 Snapshot `timing` first on the live filesystem
- 1.2 Snapshot the live `vectors` next, capturing the as-is set
- 2.1 Send the timing snapshot first, into a new chain root
- 2.2 Send the vector snapshot second, into that same new chain root
- 2.3 Keep the send parents after both sends succeed
- 3.1 Open the parent of the hook path, then fire `ingest_received`
- 3.2 Write the chain Cozo relation in the same pass
- 3.3 Record exactly the declared link set from the carried timing record; exclude `session_genesis`
- 4.1 Test the dump order and the standalone vector stream
- 4.2 Test a new chain root per dump and the second-transfer hook
- 4.3 Test a vector file missing from the vector snapshot while its timing record is present
- 4.4 Test the link set, the timing-record source, and the excluded genesis
- 4.5 Verify the unchanged paths and run the gate

