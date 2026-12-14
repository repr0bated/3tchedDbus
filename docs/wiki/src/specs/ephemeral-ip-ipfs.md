# Requirements — Ephemeral IP addresses over the 3tchedFS IPFS exchange

Spec `ephemeral-ip-ipfs`, source `.kiro/specs/ephemeral-ip-ipfs/` (design.md, requirements.md, tasks.md).

**Status:** SPECIFICATION ONLY. Owner request of 2026-11-18 ("give ephemeral ip addresses a shot with ipfs, it is built into the fusefs, spec only"). This document authorizes no implementation, seal, reseal, activation, grant change, network change, or service restart. Nothing on the live host changes.

## Introduction

Spec id: `ephemeral-ip-ipfs`
Spec home: `/srv/git/odbus-verified/.kiro/specs/ephemeral-ip-ipfs/`
Tracks: `WISHLIST.md` OD-127 (ephemeral egress addresses for identity
containers). This spec picks OD-127 option (3), IPFS/libp2p identity, as the
publication and naming layer, and keeps options (1) and (2) as the address
sources underneath it.

Related specs, which this one does not override:
`.kiro/specs/standalone-network/` (one OVS bridge, addresses on the bridge,
container has no IP, no second tunnel),
`.kiro/specs/3tchedfs-threetchedfs/` and
`.kiro/specs/3tched-fs-mount-consolidation/` (mount names, surfaces, call
files), `.kiro/specs/identity-bound-fuse-application-migration/` (identity on
the mount). The bridge-over-FUSE work in progress (Muse, `op-grpc-bridge`) is
a dependency, not a deliverable of this spec.

Naming is deliberate and is not changed here: `3tched` / `3tched_fs` is our
code surface; `threetched` / `threetched_fs` / `THREETCHED_*` is the
ZeroClaw-derived binary surface. This feature belongs to the `3tched` surface.

## Requirements (9)

- Requirement 1: Leases are file I/O on the identity's mount
- Requirement 2: The owner is the mount identity
- Requirement 3: Allocation
- Requirement 4: Lease lifetime and expiry
- Requirement 5: Publication and resolution through the private swarm
- Requirement 6: Host network fit without nested tunnels
- Requirement 7: Egress is bound to the lease
- Requirement 8: Bridge-over-FUSE compatibility
- Requirement 9: Observability and audit

## Design sections

- Overview
- Architecture
- Components and Interfaces
- Data Models
- Error Handling
- Testing Strategy
- Interaction with bridge-over-FUSE
- Out of scope
- Open questions

## Tasks: 0 of 13 done

Open tasks (first line of each, up to 20):

- 0.1 Answer the open questions in `design.md`
- 1. Define the sealed lease plugin schema
- 2. Project the plugin on the `3tched` surface only
- 3. Lease logic, in memory, no address applied
- 4. Bridge backend registration, after bridge-over-FUSE lands
- 5. Phase 1 tests (only on owner request)
- 6. Lease table as a 3tchedFS view chain
- 7. Publish and resolve with the existing exchange
- 8. Phase 2 tests (only on owner request)
- 9. Address source, per owner answer to Q1
- 10. ct-egress honours leases (or the owner's chosen egress, Q3)
- 11. Phase 3 tests (only on owner request)
- 12. Seal, release, and enable

