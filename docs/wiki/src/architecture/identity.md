# Identity

Sources: `AGENTS.md` (network map 2026-11-27, identity invariants);
`crates/op-identity/src/{sealed_id,session_genesis,issued_identity,oracle_assertion}.rs`;
`crates/op-grpc-bridge/src/{interceptor,oracle_assertion}.rs`; the Library page
[GhostBridge identity, sled and snowball pipeline](../library/docs/ghostbridge-identity-sled-snowball-pipeline.md);
crate page [op-identity](../crates/op-identity.md).

## The container is the identity

- The container is the identity, and the identity is its WireGuard key
  (`op-identity`: the WireGuard public key is the identity).
- There is no mux that picks a container from ports, peer addresses or request
  bytes. The connection already carries the identity.
- Routing: look up the identifier already in the identity sled, then OpenFlow
  to that container. No route, or an inactive, unanchored or expired identity,
  goes nowhere. There is no `NORMAL` fallback.
- The browser is never authenticated again after the identity is established.

## Credentials

| Name | Format | Made by | What it is |
| --- | --- | --- | --- |
| Session genesis | blake3 value, minted once | identity subsystem (`session_genesis.rs`), subid `mut.service.session-genesis.mint@v1` | The root of a session. |
| SID1 / SealedId | `sid1:<base64url>`, SHA-256 trailer | identity subsystem (`sealed_id.rs`) | The sealed session identity for a key. Replaced the pre-2026-09-01 `OIB1`. |
| OIA1 | Ed25519-signed oracle assertion | the decoy (Oracle), the sole WireGuard termination | The decoy's signed peer proof. |
| IID1 | decoy-issued identity (`issued_identity.rs`) | the decoy | An identity the decoy issues. |

Clients forward the credential they were given in the transport's identity
metadata. They never mint or rebuild it from genesis, trace or key headers.
SID1 is distinct from an `OPBLOB01` plugin blob and is not in the plugin
catalog.

Per `AGENTS.md` (owner decision 2026-09-25): the decoy mints the sealed
identity; the `:8090` interceptor anchors the session and writes the identity
metadata. The bridge's own client and MutationEngine are the wrong place for
injection. On 2026-09-25 the source did not yet match (the interceptor still
minted genesis when no session existed, and the decoy minted only OIA1). This
book did not re-check that. A request header `x-ghostbridge-genesis` appears in
the GhostBridge pipeline documents.

## The identity sled

- The `identity_sled` plugin keeps identity state durable in Cozo with an SHM
  projection.
- Each identity's sled is a pool volume `identity-<session>`, mounted
  read-only at `/agent/user` inside the identity. Its `ledger/` is written by
  the host bridge only (see [Audit chain](audit-chain.md)).
- Personal memory for an identity lives at `identity-<session>/memory/cozo`
  (commit `97f68942`).
- Personal-mode calls are filtered out of the sled and its vectors.

## Identity storage lifecycle

Owner correction, 2026-10-05: Cozo owns identity-to-leaf assignment. One
immutable seed is shared read-only; each identity keeps its own writable leaf.
Only the external host provisioner adds a new blank leaf, once, at creation.
Login, start, stop, logout, restart and recovery never add or remove btrfs
members. See [Storage](storage.md).

## Identity modes on 3tchedFS

The mount declares `host_session`, `guest_kernel`, `container_bound` or
`unbound`. Read the mode for each view independently. See [3tchedFS](3tchedfs.md).

## The perspective key

The owner's name for the container's signing key, bound to its WireGuard key,
is the **perspective key**: an Ed25519 key derived from the same secret as the
WireGuard key (owner, 2026-12-18). See [Perspective](perspective.md); it is not
in code yet.
