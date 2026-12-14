# Requirements — ZeroClaw schema-materialized surface

Spec `zeroclaw-schema-materialized-surface`, source `.kiro/specs/zeroclaw-schema-materialized-surface/` (design.md, requirements.md, tasks.md).

## Design sections

- Overview
- How the live surface actually works (observed, load-bearing)
- [A] The `zeroclaw` directory — the materialized form
- [B] Blob seal
- Host proof (R4)
- [C] Blast survey → removal (surveyed here; removed after the host proof)
- [D] Container, guest systemd unit, guest socket — sequence note only
- Error handling
- Verification strategy

## Tasks: 0 of 13 done

Open tasks (first line of each, up to 20):

- 1.1 Read the authoritative schema from `/usr/bin/zeroclaw` at runtime
- 1.2 Build the schema redistributor (scaffolding, not a plugin generator)
- 2.1 Populate the `zeroclaw` object from the schema via the existing builder
- 2.2 Wire the `call` to exec the installed binary
- 2.3 Error paths for the call
- 3.1 Seal the tree's schema into the blob (build-before-seal direction)
- 3.2 Confirm `plugins/zeroclaw` in the host mount is the binary's schema
- 3.3 Perform one gated `call` through the host mount
- 3.4 Record the host proof
- 4.1 Resolve the blast survey against the proven tree
- 4.2 Remove the mimic surface (only after 3.4 exists)
- 4.3 Resolve the review rows
- 4.4 Verify after removal

