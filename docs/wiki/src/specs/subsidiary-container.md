# `subsidiary-container`: the Subsidiary container contract

Spec `subsidiary-container`, source `.kiro/specs/subsidiary-container/` (design.md, requirements.md, tasks.md).

## Introduction

The Subsidiary is a child identity container that runs as its own Web3
instance. Its contract has three parts:

1. **Network**: one NIC, an OVN logical switch port on an edge/egress
   logical network with its own internet egress (OVN gateway router + SNAT).
   OVN ACLs deny all traffic to backend addresses and ports. There is **no**
   network path from the container to the backend — not to `ovsbr0`, the
   10.x backend addresses, the door, the bridge, EMQX, or the host's public
   address.
2. **Backend channel**: the **only** channel to the backend is a FUSE mount
   of the child identity's sealed call files
   (`operations/<plugin>/<method>/{call,metadata.json,input.schema.json,output.schema.json}`).
   Grants and capabilities are enforced backend-side by the existing bridge;
   the container adds no authority.
3. **Hardening**: unprivileged, no nesting, CPU/memory/process limits,
   read-only base with a writable overlay, a post-provision snapshot for
   rollback, runit with a log service for every service.

Every LXD step goes through the sealed `lxd` plugin's FUSE operations, never
raw `lxc`/`lxd`.

Out of scope: running provisioning; installing an LXD daemon or OVN; changing
the bridge, 3tchedFS / `threetched-fs`, FUSE code, `ovsbr0`, OpenFlow rules,
pools, the seed, the overlay, sealed blobs or grants; minting identities;
the Subsidiary GUI and Web3 code (in `repr0bated/subsidiary`).

## Requirements (9)

- Requirement 1 — LXD only through the sealed plugin
- Requirement 2 — OVN edge port with independent egress
- Requirement 3 — No network path to the backend
- Requirement 4 — FUSE call files are the only backend channel
- Requirement 5 — Unprivileged and confined
- Requirement 6 — Read-only base, writable overlay
- Requirement 7 — Post-provision snapshot and rollback
- Requirement 8 — runit with log services
- Requirement 9 — Verification and dry-run

## Design sections

- Overview
- Components and Interfaces
- Data Models
- Error Handling
- Security
- Testing Strategy
- Open Questions (for Jeremy)

## Tasks: 0 of 11 done

Open tasks (first line of each, up to 20):

- 1. Test harness: extend `deploy/provisioning/tests/` with a fake `plugins/lxd/operations/` tree generated from the live operation list and a forbidden `lxc`/`lxd` stub
- 2. Plan builder for `lxd.*` calls (payload validated against live `input.schema.json`, capability from live `metadata.json`, gap = stop)
- 3. Edge network and NIC plan (`opdbus-edge`, `type: ovn`, one NIC, no forwards/LBs/peers)
- 4. Backend deny ACL and its hash label
- 5. Host-firewall table `opdbus_subsidiary` rendering and check (no change to `opdbus_door`)
- 6. Backend channel device (child projection only) and forbidden-device refusal
- 7. Profile `opdbus-subsidiary` (exact key set, refuse-if-different) and limits defaults
- 8. Read-only root and overlay volume, stage-1 overlay mounts, reset via `base-empty`
- 9. Post-provision instance + overlay snapshots and rollback plan
- 10. runit service list, `down` files in the container root, `log/run` for every enabled service
- 11. `40-verify.sh` read-only checks for Req 2–8 including in-container reachability probes, and the golden dry-run file

