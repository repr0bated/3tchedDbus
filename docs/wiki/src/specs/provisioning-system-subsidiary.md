# provisioning `--system` and `--subsidiary` modes

Spec `provisioning-system-subsidiary`, source `.kiro/specs/provisioning-system-subsidiary/` (design.md, requirements.md, tasks.md).

**Status:** SPEC ONLY, NOT APPROVED FOR IMPLEMENTATION. Owner request of 2026-11-19 ("take care of provisioning script adding --system (no identity and gated tightly to the single function) and --subsidiary that (export?) incus identity container > lxd. there is a very detailed plugin for lxd"). Implementation waits until after the current build (owner, 2026-11-19).

## Introduction

`deploy/provisioning/30-provision-container.sh` provisions identity
containers today (`new`, `complete`): every container gets an identity sled
(`identity-<session>` at `/agent/user`), an IID1/SID1, `/dev/fuse`, the host
read-only plugins bus directory, the sealed catalog and the decoy trust store. This feature adds
two modes to that script:

1. `--system <function>`: a system container with **no identity** that runs
   exactly one declared function, with at most one control-plane capability,
   a locked-down instance configuration, minimal devices and no general network.
2. `--subsidiary <parent>`: a copy of an existing Incus identity container,
   exported and imported into LXD through the sealed `lxd` plugin's FUSE
   operations, bound to a **child identity** derived from (not copied from) the
   parent, with grants that are a strict subset of the parent's.

Both modes have a dry-run that prints every planned Incus/LXD call, host step
and FUSE call payload without executing anything.

Out of scope: running provisioning on any host; creating, starting, exporting
or importing real containers; changing grants (the script only proposes grant
deltas for owner approval); minting identities (the decoy mints); the bridge,
3tchedFS / `threetched-fs`, FUSE code, pools, the seed, the overlay, ZeroClaw,
`cozo-ublk`, the kernel and sealed blobs; installing an LXD daemon; resealing
capabilities; changing `provision-workspace-subscriber.sh --system`.

## Requirements (9)

- Requirement 1 — mode selection and dry-run
- Requirement 2 — `--system`: no identity
- Requirement 3 — `--system`: one declared function
- Requirement 4 — `--system`: locked-down instance
- Requirement 5 — `--system`: grant scoped to the function
- Requirement 6 — `--subsidiary`: parent preflight
- Requirement 7 — `--subsidiary`: export and import into LXD
- Requirement 8 — `--subsidiary`: child identity and grants
- Requirement 9 — tests and verification

## Design sections

- Overview
- Architecture
- Components and Interfaces
- Data Models
- Error Handling
- Security
- Testing Strategy
- Open Questions (for Jeremy)

## Tasks: 0 of 9 done

Open tasks (first line of each, up to 20):

- 1. Step runner, mode parsing and test harness
- 2. Function manifest format and validation
- 3. `--system` plan: locked-down instance with no identity
- 4. `--system` grant delta and projection gate
- 5. `--subsidiary` preflight
- 6. `--subsidiary` staging and export plan
- 7. `--subsidiary` LXD import plan
- 8. Child identity binding and grant subset
- 9. Verification and documentation

