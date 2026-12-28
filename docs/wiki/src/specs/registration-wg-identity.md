# Private Registration and WireGuard Identity Issuance V1

Spec `registration-wg-identity`, source `.kiro/specs/registration-wg-identity/` (design.md, HANDOFF.md, requirements.md, tasks.md).

## Introduction

Replace email-linked registration and the upstream generation, custody and authorization of a WireGuard (WG) identity with a privacy-preserving, crypto-agile issuance flow. The container remains the identity; the WG public key remains its sole required public identity. Once minted, the existing SealedId/SID1, principal, session, genesis, signed issuer envelope, sled, grants, capability, transport and container provisioning workflows MUST continue to function using their existing contracts. This is an issuance-boundary delta, not a new identity system.

**Owner clarification (2026-12-24): ordinary WireGuard client remains the login method. Deliver its derived login configuration via a protected, expiring one-time download link instead of email.** The server-held identity root stays encrypted; the distinct derived X25519 peer key and PSK are login-purpose credentials mapped to the original WG public identity by the Decoy. No custom VPN client or separate personal identity.

**Owner clarification (2026-12-24): there are no existing registered users or registration data to migrate.** V1 is fresh registration only. There is no backfill, legacy-user data conversion, existing-user key transfer, or customer recovery migration. Preserve already working internal identities and sealed-identity consumers; source compatibility is not a data migration.

The design separates **identity** (stable WG public key), **authentication** (one derived WireGuard login peer key and PSK), **signing** (one derived signing/perspective key), and **authorization** (current grants and account state). Directory participation and identity recovery are opt-in. Being able to deterministically derive keys does not imply that a user can recover them, or that payment, suspension, or a temporary grant changes their identity.

##### Source baseline and seam

These are source observations, not a live runtime audit:

- `crates/op-identity/src/registration.rs`: `generate_wireguard_keypair` generates X25519 keys as base64 strings; `generate_magic_link_token` is legacy. `crates/op-web/src/users.rs` and `wireguard.rs` call these. `crates/op-grpc-bridge/proto/registration.proto` still declares email/magic-link/status/config methods, including email-bearing responses. Retire or deny the legacy registration path rather than leave a bypass.
- `crates/op-identity/src/identity_vault.rs`: the existing read-only non-custodial vault's record includes `user_email`; it is **not** the required encrypted root store. `session.rs` still reads it. `recovery.rs` includes local mnemonic-based generation/recovery; it is not the default registration contract for the new design.
- `crates/op-identity/src/bin/op-decoy-issuer.rs`: `issue_identity` recognizes a terminated WG public key, assembles `IssueRequest` (public key, catalog hash, sealed NextDNS, schema version, time), and calls `IssuedIdentity::issue`. This is a real seam to preserve. The decoy issuer, not a client or a separate registry, remains the authority for minting and binding.
- `crates/op-identity/src/issued_identity.rs`: calls existing `derive_principal_id`, `derive_session_id`, and `session_genesis::mint_genesis`, constructs `SealedId`, signs the existing IID1 envelope. `sealed_id.rs` encodes the stable SID1 format, including optional NextDNS. Its SHA-256 integrity trailer is not an authentication signature.
- `crates/op-grpc-bridge/src/identity_receiver.rs` verifies the exact committed identity; `interceptor.rs` anchors the verified session and inserts metadata. It also contains a first-arrival fallback minting path. The new registration path must not accidentally enable an unauthorized fallback. Source authority vs. live behavior must be confirmed before implementation.
- `crates/op-identity/src/perspective.rs` already implements an Ed25519 perspective key from a fixed BLAKE3 context and the WG secret, a Decoy-signed PKB1 binding, and PKS1/PKP1 signatures. `issue_perspective` creates a one-time key and binding in an identity volume. **This is distinct from SID1.** Signing-key rotation or new PQ signature formats cannot be silently substituted into fixed-width Ed25519 verifiers or historical receipts. Reuse this implementation seam; assess only the smallest required binding/signature compatibility change.

##### Scope boundary

    Email-free registration -> authorized server key creation/custody
        -> proof / login and signing-key binding -> existing issuer inputs
        -> existing IID1 / SID1 / principal / session / genesis / sled
        -> existing identity admission and provisioning
        -> existing desktop/browser/FUSE/SHM, capabilities, audit and CMS

The new secret state and authorization decision precede the minting boundary; there must not be a second identity authority. Do not expose root material to the plugin catalog, vector collections, transport metadata, guest FUSE views, logs or application code. No additional user-visible identity, no compulsory hardware device, mnemonic, email, directory, or RAM-only requirement.

## Requirements (9)

- Requirement 1 — Email-free, privately authorized registration
- Requirement 2 — Encrypted server-side root custody
- Requirement 3 — Two independently rotatable deterministic derivatives
- Requirement 4 — Credential binding, login and authorized signing
- Requirement 5 — Unchanged downstream sealed identity contract
- Requirement 6 — Authorization lifecycle independent of identity
- Requirement 7 — Directory opt-in; optional recovery, not guaranteed
- Requirement 8 — Post-quantum security and honest trust boundary
- Requirement 9 — Compatibility and failure isolation (fresh registration)

## Design sections

- 1. Overview and exact boundary
- 2. Components and source ownership
- 3. Cryptography and versioned records
- 4. Registration and authorization transactions
- 5. Directory, recovery and portability
- 6. Security / errors and compatibility evidence
- 7. Verification strategy and command boundaries
- Review gate

## Tasks: 1 of 5 done

Open tasks (first line of each, up to 20):

- 2. Integrate actual authorized enrollment and persisted current generation/binding into existing decoy issuer.
- 3. Integrate independently rotatable signing/perspective and login proof lifecycle.
- 4. Integrate independent current eligibility and time-limited grants plus optional directory recovery.
- 5. Write compatibility and negative-case tests at issuer, receiver and client boundary; preserve fixtures for SID1, principal/genesis, perspective, and both desktop/browser modes.

