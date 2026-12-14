# `subsidiary-activity-grouping`: all subsidiary activity grouped per subsidiary container

Spec `subsidiary-activity-grouping`, source `.kiro/specs/subsidiary-activity-grouping/` (design.md, requirements.md, tasks.md).

**Status:** OWNER-AUTHORIZED IMPLEMENTATION, INCOMPLETE. Current owner corrections above define the full-backend subsidiary namespace. Historical revisions below are context only where they do not conflict. No end-to-end isolation, grant materialization or deployment is claimed from this document.

## Introduction

A **subsidiary** is one child identity running in exactly one LXD container
on antix1. This feature makes every piece of activity that belongs to a
subsidiary attributable to it, queryable as a group, provable to the holder of
a receipt, and movable or removable as a unit, without adding any new
authority to the control plane.

Owner decisions this spec encodes:

1. One subsidiary = one container (LXD on antix1).
2. The container reaches the backend only through FUSE call files; container
   networking is deferred and is not needed by anything in this spec.
3. Storage: each subsidiary has its own Cozo/RocksDB on its own host ext4
   volume; RocksDB directories on that volume are bind-mounted into the
   container. Cozo defines the boundary: the host can snapshot, move or revoke a
   subsidiary's Cozo as a unit. Ownership follows the unprivileged container's
   idmap.
4. One shared main ledger stays the only authority. Each subsidiary has a
   derived chain with the id `<subsidiaryname>::mainchain` (e.g.
   `acme::mainchain`).
5. Each subsidiary chain is vectorized into its own Qdrant collection
   (voyage-4, 1024 dimensions, cosine), not a shared collection partitioned by
   payload.
6. Cozo edges for subsidiary activity are written to both the main ledger
   Cozo and the subsidiary's own Cozo DB; the main ledger is authoritative and
   the subsidiary copy is a rebuildable replica.
7. Only hashes go on-chain. The on-chain anchor (owner's EtchedAnchor contract)
   anchors hash-chain heads. A receipt is verifiable only by its holder; the
   local hash protects the IP.
8. Each subsidiary's schemas are pre-generated; the backend performs no routing
   and no introspection of the container.
9. The service/hire contract is the owner's; this spec only fixes the interface
   fields grouping needs (the subsidiary id and link in receipts, and the anchor
   payload).

In scope: a stable subsidiary id and name bound to container identity; the
`<subsidiaryname>::mainchain` chain id; tagging every
chain event, receipt, grant use, ticket, execution record and audit record;
a per-subsidiary chain head for anchoring; per-subsidiary grant scope; a
per-subsidiary FUSE view; the per-subsidiary Cozo DB lifecycle; dual-written

## Requirements (18)

- Requirement 1 — Stable subsidiary id bound to container identity
- Requirement 2 — Tag every activity record
- Requirement 3 — One shared main ledger, one derived `<name>::mainchain` chain per subsidiary
- Requirement 4 — Hash-only anchoring and holder-only receipt proofs
- Requirement 5 — Per-subsidiary grant scope
- Requirement 6 — Per-subsidiary FUSE view
- Requirement 7 — One Cozo DB per subsidiary on host ext4
- Requirement 8 — Rollups and receipt export
- Requirement 9 — One Qdrant collection per subsidiary chain
- Requirement 10 — Teardown and retention
- Requirement 11 — Clean integration with 3tched
- Requirement 12 — Cozo edges dual-written; main ledger authoritative
- Requirement 13 — Chain edges written in the same pass as the Qdrant upsert
- Requirement 14 — Topology graph per subsidiary
- Requirement 15 — Full inventory in the topology graph
- Requirement 16 — Owner and domain of every inventory node
- Requirement 17 — Drift against the sealed release
- Requirement 18 — Allowed resources per subsidiary (consumables only)

## Design sections

- Overview
- Grounding: what exists today (Found)
- Key decision: chain topology (Req 3) — owner-confirmed
- Components and Interfaces
- Data Models (summary)
- Error Handling
- Security
- Testing Strategy
- Open Questions (for Jeremy)

## Tasks: 0 of 30 done

Open tasks (first line of each, up to 20):

- 1. Tag types and hashing in `op-state-store`
- 2. Names, chain ids and the link chain in `op-state-store/src/subsidiary_chain.rs` (pure, no IO)
- 3. `SubsidiaryReceiptRef` (with `chain_id`) on `MethodExecutionReceipt` and `MethodReceiptRecovery` (optional, omitted when absent), with tests that existing receipts serialize ...
- 4. Execution tracker fields: optional `executor_subsidiary_id` / `requestor_subsidiary_id` on `ExecutionContext` and `DelegationAttribution`; tests for old JSON still parsing ...
- 5. Offline verifier bin `op-subsidiary-verify` (receipt + proof + anchor payload → ok/fail, no network), with a golden test
- 6. Registry relations in `op-cozo-store` (main ledger Cozo): `subsidiary`, `subsidiary_by_name`, `subsidiary_by_principal`, `subsidiary_by_instance`, `subsidiary_link`, ...
- 7. Subsidiary replica store in `op-cozo-store`: open a subsidiary's own Cozo DB with `new_persistent_private`, relations `subsidiary_link`, `subsidiary_anchor`, ...
- 8. Bridge resolution, tagging and main edges in `PersistentCore` (owner approval required)
- 9. Replica dual-write and reconciliation in the bridge (owner approval required)
- 10. Capability ceiling check for subsidiary callers in bridge admission, and refusal of protected tasks for subsidiary principals in `task_elevation`; tests that the check only ...
- 11. `subsidiary` sealed plugin skeleton in `op-plugins/src/state_plugins/subsidiary.rs`
- 12. Lifecycle methods: `register` (name validation, chain id, own Cozo DB, Qdrant collection `pending`/`ready`), `rebind_container`, `checkpoint`, `prepare_anchor`, ...
- 13. Storage lifecycle methods: `provision_storage` (volume with `cozo/`, `tenant/`, `host/`), `attach`, `detach`, `snapshot`, `export_bundle`, `revoke` as `lxd.update_instance` ...
- 14. Read methods: `get_identity`, `get_head`, `list_activity`, `rollup`, `rollup_parent`, `export_receipts`, `prove_receipt`, `verify`, all answered from the main ledger Cozo, ...
- 15. Door tagging and ceiling in `op-mcp-door`: optional `subsidiary_id` on `AuditRecord`; principal map and ceiling file readers (mtime-cached like `DurableGrants`); refusal in ...
- 16. Revocation of grants and tickets: revoke every ephemeral grant and unconsumed ticket for the principal and write a removal grant-delta proposal; tests that no grant ...
- 17. Per-subsidiary Qdrant collections in `op-cognitive/src/chain_vectors.rs`
- 18. Footprint metadata key `subsidiary_id` in `event_to_footprint` and routing in `chain_vector_projector.rs` (inert until both are linked; Open Question 10)
- 19. Retirement and destruction: `retire` (stopped container, both devices detached, replica `current`, collection `read_only`), `destroy_data` after retention (volume and ...
- 20. FUSE terminal receipt carries optional `subsidiary` (shared FUSE contract; owner approval and Open Question 14); door `terminal_receipt` test that the extra key is accepted

