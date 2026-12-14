# Requirements — Standalone network

Spec `standalone-network`, source `.kiro/specs/standalone-network/` (design.md, requirements.md, tasks.md).

**Status:** draft. Owner decisions of 2026-11-11. The host bridge is already deployed from this spec (`/srv/git/network`, `ovsbr0`, `eth0` enslaved, both addresses on the bridge, `10.0.0.2:8090` unbound). Decoy WireGuard, OIA1, and live WARP are not done. This revision authorizes no further deploy. Chat and the gate are not this spec; see `.kiro/specs/container-chat/` and `.kiro/specs/3tched-core/`.

## Introduction

This spec covers two jobs only: establishing identity, and transporting that
identity. `10.0.0.2:8090` is a dumb port. It accepts nothing and interprets
nothing until the bridge, or another authoritative service, attaches and
becomes the door.

The network is a separate repository that deploys on its own. The repository
exists at `/srv/git/network`. The host bridge from this spec is deployed.
Decoy WireGuard, OIA1, and live WARP are not. The copy of this spec in that
repository can predate the 2026-11-11 ownership correction; this directory
is the source.

Spec id: `standalone-network`
Spec home: `/srv/git/odbus-verified/.kiro/specs/standalone-network/`

## Requirements (4)

- Requirement 1: The network deploys alone
- Requirement 2: WireGuard establishes identity only
- Requirement 3: The decoy seals the peer proof
- Requirement 4: WARP transports the proof to the dumb port

## Design sections

- Overview
- Architecture
- Components and Interfaces
- Data model
- Error handling
- Testing strategy
- Blocked

## Tasks: 2 of 6 done

Open tasks (first line of each, up to 20):

- 2. Encode the decoy WireGuard boundary
- 3. Mint one OIA1 proof per admitted peer key
- 4. Transport the proof to the dumb port
- 5. Prove the network comes up with nothing attached

