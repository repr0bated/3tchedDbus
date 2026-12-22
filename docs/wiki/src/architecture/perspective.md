# Perspective

"Perspective" means two related things. This page keeps them apart.

## 1. The perspective key (owner's term)

The owner named the container's signing key the **perspective key**
(2026-12-09). It is bound to the container's WireGuard key and signs what the
identity says. The name was chosen so the key is not confused with speech; it
is never called a voice key.

**Owner decision (2026-12-18).** The perspective key is an Ed25519 signing key
derived from the same secret as the container's WireGuard key, with a fixed,
domain-separated KDF context. The WireGuard key itself is X25519, which is for
key exchange, so it is not used to sign directly. The Ed25519 public key is
recorded with the identity so signed ledger entries (agents' sealed reports and
tool calls) can be verified.

**In code (2026-12-22).** `crates/op-identity/src/perspective.rs` derives it
(Blake3 KDF, context `op-identity perspective-key v1`) and defines the
Decoy-signed binding `PKB1` that ties it to the WireGuard key. It is derived
once, never at runtime:

- The control-plane chatbot's identity is the Decoy's WireGuard server key
  (`deploy/provisioning/30-provision-container.sh new-control-plane`,
  `op-chatbot-wireguard-pubkey`). The Decoy runs
  `op-decoy-issuer issue-perspective` once; the host installs the pair into the
  identity volume with `deploy/provisioning/32-install-perspective.sh`.
- A user identity's key is derived from a BIP39 seed held only on the user's
  own device (`crates/op-identity/src/recovery.rs`), so its perspective key is
  derived there. That path is not built yet.

The host bridge signs each Snowball seal with the sealing identity's key, and
`snowball.list_seals` reports each entry as verified, unsigned or invalid. The
key sits in the identity volume on antix1, so host root can read it.

## 2. Perspective TLS in 3tchedDbus

In the code, Perspective is the host's wildcard TLS identity and the UI domain.

- `crates/op-network/src/browser_label.rs` sets `DEFAULT_UI_DOMAIN` to
  `perspective.3tched.com`.
- The runit service `op-perspective-tls-projector` publishes the host
  Perspective wildcard TLS identity into idmapped runtime directories. Its
  selection authority is the container's 3tchedFS mount,
  `/run/mounts/by-container/<name>/3tchedFS`.
- The runit service `perspective-cert-renew` renews that certificate.

Both services are listed under `deploy/runit/`. Whether they were running was
not checked for this page. See [antix1](../operations/antix1.md).
