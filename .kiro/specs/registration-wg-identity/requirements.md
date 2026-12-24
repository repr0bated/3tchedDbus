# Requirements Document — Private Registration and WireGuard Identity Issuance V1

**Status: owner approved the independent-entropy direction on 2026-12-24; design review pending.** No implementation, schema reseal, migration, build, deployment or live identity mutation is authorized by this document. Baseline: antix1 `/srv/git/3tchedDbus`, dev revision `246965d83b239bcb9d46569d4393866bd20c3570`, reviewed 2026-12-24.

## Introduction

Replace email-linked registration and the upstream generation, custody and authorization of a WireGuard (WG) identity with a privacy-preserving, crypto-agile issuance flow. The container remains the identity; the WG public key remains its sole required public identity. Once minted, the existing SealedId/SID1, principal, session, genesis, signed issuer envelope, sled, grants, capability, transport and container provisioning workflows MUST continue to function using their existing contracts. This is an issuance-boundary delta, not a new identity system.

**Owner clarification (2026-12-24): ordinary WireGuard client remains the login method. Deliver its derived login configuration via a protected, expiring one-time download link instead of email.** The server-held identity root stays encrypted; the distinct derived X25519 peer key and PSK are login-purpose credentials mapped to the original WG public identity by the Decoy. No custom VPN client or separate personal identity.

**Owner clarification (2026-12-24): there are no existing registered users or registration data to migrate.** V1 is fresh registration only. There is no backfill, legacy-user data conversion, existing-user key transfer, or customer recovery migration. Preserve already working internal identities and sealed-identity consumers; source compatibility is not a data migration.

The design separates **identity** (stable WG public key), **authentication** (one derived WireGuard login peer key and PSK), **signing** (one derived signing/perspective key), and **authorization** (current grants and account state). Directory participation and identity recovery are opt-in. Being able to deterministically derive keys does not imply that a user can recover them, or that payment, suspension, or a temporary grant changes their identity.

### Source baseline and seam

These are source observations, not a live runtime audit:

- `crates/op-identity/src/registration.rs`: `generate_wireguard_keypair` generates X25519 keys as base64 strings; `generate_magic_link_token` is legacy. `crates/op-web/src/users.rs` and `wireguard.rs` call these. `crates/op-grpc-bridge/proto/registration.proto` still declares email/magic-link/status/config methods, including email-bearing responses. Retire or deny the legacy registration path rather than leave a bypass.
- `crates/op-identity/src/identity_vault.rs`: the existing read-only non-custodial vault's record includes `user_email`; it is **not** the required encrypted root store. `session.rs` still reads it. `recovery.rs` includes local mnemonic-based generation/recovery; it is not the default registration contract for the new design.
- `crates/op-identity/src/bin/op-decoy-issuer.rs`: `issue_identity` recognizes a terminated WG public key, assembles `IssueRequest` (public key, catalog hash, sealed NextDNS, schema version, time), and calls `IssuedIdentity::issue`. This is a real seam to preserve. The decoy issuer, not a client or a separate registry, remains the authority for minting and binding.
- `crates/op-identity/src/issued_identity.rs`: calls existing `derive_principal_id`, `derive_session_id`, and `session_genesis::mint_genesis`, constructs `SealedId`, signs the existing IID1 envelope. `sealed_id.rs` encodes the stable SID1 format, including optional NextDNS. Its SHA-256 integrity trailer is not an authentication signature.
- `crates/op-grpc-bridge/src/identity_receiver.rs` verifies the exact committed identity; `interceptor.rs` anchors the verified session and inserts metadata. It also contains a first-arrival fallback minting path. The new registration path must not accidentally enable an unauthorized fallback. Source authority vs. live behavior must be confirmed before implementation.
- `crates/op-identity/src/perspective.rs` already implements an Ed25519 perspective key from a fixed BLAKE3 context and the WG secret, a Decoy-signed PKB1 binding, and PKS1/PKP1 signatures. `issue_perspective` creates a one-time key and binding in an identity volume. **This is distinct from SID1.** Signing-key rotation or new PQ signature formats cannot be silently substituted into fixed-width Ed25519 verifiers or historical receipts. Reuse this implementation seam; assess only the smallest required binding/signature compatibility change.

### Scope boundary

    Email-free registration -> authorized server key creation/custody
        -> proof / login and signing-key binding -> existing issuer inputs
        -> existing IID1 / SID1 / principal / session / genesis / sled
        -> existing identity admission and provisioning
        -> existing desktop/browser/FUSE/SHM, capabilities, audit and CMS

The new secret state and authorization decision precede the minting boundary; there must not be a second identity authority. Do not expose root material to the plugin catalog, vector collections, transport metadata, guest FUSE views, logs or application code. No additional user-visible identity, no compulsory hardware device, mnemonic, email, directory, or RAM-only requirement.

## Requirements

### Requirement 1 — Email-free, privately authorized registration

**User Story:** As a person establishing a 3tched identity, I want to register without supplying identifying information so that my WG identity and container can exist without a personal profile.

#### Acceptance Criteria

1. WHEN a valid new registration is authorized by the existing ingress/issuer policy THEN the system SHALL create one WG keypair using a vetted cryptographic RNG and return only authorized public identity/registration results, never the root private key.
2. WHEN registration is attempted THEN no email, email hash, magic-link address, personal identity, directory record, or personal recovery identifier SHALL be necessary or collected by default; the no-email rule applies even to the directory.
3. WHEN the caller first registers or retries a pending registration THEN the issuer SHALL authenticate the permitted bootstrap request and bind it to exactly one pending or committed identity; replay, unauthorized requests and failed transactions SHALL create no extra identities, seats, grants or containers. A caller-provided key, hostname, header, session ID, or username SHALL NOT be sufficient by itself.
4. WHEN legacy email-based registration or broad user/config listing routes are reachable THEN those routes SHALL be removed from the authorized new path or fail closed; they SHALL NOT remain alternative ways to mint identities, obtain private keys or discover other users. Existing identity-owned state remains reachable through its authorized contract.
5. WHEN the same public key is already enrolled THEN registration SHALL resolve only an authenticated eligible existing record or reject; it SHALL NOT overwrite, remint or clone the identity.
6. WHEN registration succeeds THEN its typed method result SHALL contain only fields appropriate to the operation and permission. No generic ACK-only methods, untyped JSON command execution or duplicate state authority.

### Requirement 2 — Encrypted server-side root custody

**User Story:** As an identity owner, I want the actual WG private root to stay on the server, encrypted, and never be handed to a browser or external client as plaintext.

#### Acceptance Criteria

1. WHEN a WG private root is generated THEN it SHALL be stored in an authenticated encrypted server-side store, bound to its canonical public key and version using approved AEAD, independent server-held wrapping-key protection and unique/authenticated nonce handling. Plaintext lifetime, memory handling and crash behavior SHALL be minimized without mandating RAM-only storage or an HSM.
2. WHEN the identity service loads the root THEN it SHALL authenticate the envelope and rederive/verify the public key; wrong keys, malformed, truncated, copied-to-other-identity, or rolled-back records SHALL fail closed.
3. WHEN performing operation, backup, logging, errors, config generation or credential issuance THEN the system SHALL NOT expose WG private material, KDF seeds, wrapping keys, unsealed secret records to external clients, ordinary schema state, receipts, Qdrant, SHM publications or diagnostics. Secret types SHALL not be printable through default debug formatting. The derived client login key and PSK may be delivered only in the authorized protected WireGuard configuration download.
4. WHEN encrypted portability is later authorized THEN it SHALL move a versioned authenticated encrypted bundle to a trusted destination, never plaintext root export. Ordinary server-only custody remains the default.
5. IF the secret store or key service is unavailable THEN admission and derivation that require it SHALL fail closed. No temporary unencrypted file, hard-coded key, emergency bypass or silent replacement.

### Requirement 3 — Two independently rotatable deterministic derivatives

**User Story:** As an identity holder, I want one login key and one signing key derived from the WG secret, with independent rotation, so that credentials can be replaced without replacing the container identity.

#### Acceptance Criteria

1. WHEN a valid root and key-purpose/generation are supplied internally THEN the service SHALL derive the corresponding key deterministically using a vetted cryptographic KDF, canonical input bytes, explicit purpose and version domain separation and an unambiguous generation encoding. Design shall select the standard primitive and exact byte encoding before implementation; HKDF-SHA-256 with independent 64-bit counters is a concrete candidate.
2. WHEN a key is rotated THEN only that purpose's active generation SHALL change; the other derivative, WG public key, principal, session ID, immutable genesis and historical SID1 shall remain unchanged.
3. WHEN a previously issued generation is revoked THEN it SHALL no longer authenticate current requests or authorize new signatures; valid historical signatures SHALL remain distinguishable and verifiable against their original public bindings and time/evidence, not be invalidated simply by rotating the active key.
4. WHEN rotating or restoring THEN generation and authenticated public binding updates SHALL be atomic and monotonic, reject exhaustion rather than wrap and prevent stale records or concurrent writers from reactivating revoked generations. Restoration from an older snapshot without a trusted current generation/floor SHALL fail closed.
5. IF one derived private key is compromised THEN it SHALL NOT reveal the root or sibling under the chosen primitive's assumptions. IF the WG root is compromised THEN the exclusive-WG-secret baseline SHALL be treated as compromised for all deterministically WG-derived generations. No assertion of absolute non-spoofability or infinite mathematical keys.
6. WHEN a new signing generation is issued THEN it SHALL reuse the existing perspective/binding boundary where compatible. Historical PKB1/PKS1/PKP1 verifiers and operation receipts must remain functional; if a versioned signing proof is essential, require a separately approved compatibility design, not a SID1 format change.

### Requirement 4 — Credential binding, login and authorized signing

**User Story:** As a verifier, I want cryptographic evidence that a login/signing key belongs to the enrolled WG identity, not merely a caller's assertion.

#### Acceptance Criteria

1. WHEN a key is minted or rotated THEN the existing trusted issuer SHALL bind its public key, purpose, algorithm version, generation and stable WG identity in an authenticated, canonical record; derived public keys and free-form request parameters alone SHALL NOT establish identity authority.
2. WHEN verifying login THEN use the existing Decoy's kernel-verified WireGuard peer with the current derived login public key and configured PSK, resolve the active authenticated peer-to-root binding, and hand the stable root public key to existing issuer functions. Deny absent, mismatched, revoked or stale bindings. Preserve short-lived OIA1 and existing route lease/session checks. No custom signature challenge is required for ordinary WireGuard-client login.
3. WHEN a server-held signing service acts for a requester THEN the service SHALL first validate caller/session authority and exact granted operation; no arbitrary signing oracle, trust in an unsigned identity header, implicit administrator permission or authorization by possession of the server's key.
4. WHEN signing application/ledger data THEN the existing authoritative input framing/evidence semantics SHALL remain intact. Signing is bounded to approved purposes and canonical data; legacy receipts remain independently verifiable. No private root material belongs in a credential or receipt.
5. WHEN a remote client connects THEN it SHALL authenticate through the approved login/transport proof, without obtaining the server-held root. The ordinary WireGuard peer uses the login-purpose X25519 private derivative and separate PSK subcomponent, supplied via a one-time config link, not the server-held WG identity root. It never becomes a separate principal.

### Requirement 5 — Unchanged downstream sealed identity contract

**User Story:** As the platform operator, I want registration to change without rewriting the functioning sealed identity, grants, container or client machinery.

#### Acceptance Criteria

1. WHEN issuing an approved new identity THEN the existing `IssueRequest` boundary SHALL receive the canonical 32-byte X25519 public key encoded as before, catalog hash, NextDNS context, schema version and authorized time/arrival data. Use the current decoy issuer; do not create a new principal authority.
2. WHEN minting or recovering the sealed identity THEN the existing `derive_principal_id`, `derive_session_id`, `mint_genesis`, `SealedId::seal/open`, and IID1 signature/verification contract SHALL retain their semantics. The stable principal remains the grant/audit anchor; genesis remains the immutable arrival anchor, not a grant key. Existing SID1 golden fixtures, including optional NextDNS, shall match byte-for-byte for identical claims.
3. WHEN an enrolled identity is used after key rotation, suspension, directory change or approved recovery THEN its canonical public key, principal, session, genesis, existing container/sled association and historical authored SID1 bytes SHALL remain intact. Legitimate subsequent issuance shall use existing expiry/arrival rules; never recompute an existing genesis.
4. WHEN an authorized identity reaches the existing receiver/interceptor, publication, FUSE or desktop/browser context THEN it SHALL be admitted and routed exactly through existing identity scope and capability enforcement. No application-visible change to SID1 encoding, `sid1:` inline format, identity metadata, identity sled schema, grants/ledger keys, or required container identifiers. Any unavoidable downstream change shall be explicitly isolated and approved; do not claim compatibility until the existing gates pass.
5. WHEN an unauthorized, expired, mismatched or suspended identity presents an otherwise well-formed SID1/IID1/OIA1 THEN existing ingress and current authorization checks SHALL deny it. Do not allow missing or malformed sleds to cause automatic minting. Check both the decoy issuer and first-arrival fallback.
6. WHEN rotating authentication or signing credentials THEN do not add new claims to SID1, reconstruct SID1 from headers, cache sealed state, make another catalog or weaken its committed exact-match verification.
7. WHEN native desktop and streamed browser use the same identity THEN the existing separate client contexts must remain usable, with their mounts and capabilities unchanged; no duplicate identity/container to accommodate registration.

### Requirement 6 — Authorization lifecycle independent of identity

**User Story:** As an operator, I want to suspend access, deny unpaid account service, grant temporary access, and restore eligibility without rewriting the public identity or history.

#### Acceptance Criteria

1. WHEN an authorized administrator or policy executor changes account eligibility THEN the system SHALL record a typed, traceable, pseudonymous authorization transition separately from the cryptographic identity; it SHALL NOT rotate the WG root, delete the container or rewrite historical SID1/genesis.
2. WHILE a principal is suspended, unpaid/ineligible, or a relevant temporary grant is expired THEN new login, protected service operations and ongoing authorized streams shall deny or terminate according to exact policy at their enforcement points, even if a credential is cryptographically valid. Never implement this by relying exclusively on key rotation, SID1 expiry or public-key revocation.
3. WHEN temporary access is granted THEN it SHALL have a bounded scope, subject, purpose, time and independently revocable grant; it shall confer no implicit access beyond the existing capability system. A temporary guest must not acquire root or permanent directory recovery.
4. WHEN eligibility is restored THEN the existing identity and approved grants SHALL become usable only after current authorization/credential checks; do not restore stale sessions/permissions or bypass previous independent revocations.
5. WHEN account state depends on billing or outside services THEN the identity service SHALL keep only necessary pseudonymous entitlement state; no persistent WG-to-person or payer mapping without explicit directory opt-in. Existing authorization, audit and ownership boundaries apply.

### Requirement 7 — Directory opt-in; optional recovery, not guaranteed

**User Story:** As a user, I want to decide whether to associate personal or organizational information or enable recovery, without requiring everyone to identify themselves.

#### Acceptance Criteria

1. WHILE directory participation is not opted in THEN the server SHALL NOT persist any association between the WG identity and real-world identifying information, directly or through joinable hashes, aliases, profile tables, telemetry, audit logs, identity metadata, backups, or vectors. Necessary pseudonymous system information is allowed but not identity-linked personal information.
2. WHEN the user explicitly opts in THEN a separately authorized directory may map the WG identity to chosen username, identity and organizational structure with only approved attributes. No email shall be collected or stored. Directory data shall not be inserted into sealed identity or grant keys.
3. IF recovery is offered THEN it SHALL be enabled only as a documented opt-in directory service with a separately verified recovery process, bounded scope and reauthorization. Directory participation alone is not proof of ownership; mere username, identification or a public key shall not permit recovery.
4. WHEN directory consent is withdrawn THEN remove the personal association from active state and ensure retention/deletion handling for backups/logs without erasing the pseudonymous audit chain or destroying the WG identity. Disclose residual retention limitations before approval.
5. IF the root is unavailable or unrecoverably destroyed THEN rotating or deterministically deriving a derivative SHALL NOT promise recovery of the same identity. Recovery of the same identity requires the original root to remain available through an authorized encrypted recovery path; root compromise is a separate event.
6. WHEN no recovery service is enabled THEN communicate that no personal recovery relationship or guaranteed recovery exists. Recovery must not be an implicit condition of registration or a mandatory hardware-key/seed/passphrase requirement.

### Requirement 8 — Post-quantum security and honest trust boundary

**User Story:** As the system architect, I want the identity scheme to support migration in light of current cryptographic research without misrepresenting native WireGuard or changing the sole public identifier.

#### Acceptance Criteria

1. IF the exclusive WG private root is the only secret THEN the design SHALL explicitly document that recovery of the WG scalar permits reproduction of all solely derived keys even if ML-DSA is used. Do not equate stronger downstream primitives with PQ protection of an exposed trust root.
2. WHEN issuing new identities THEN use the owner-approved independent protected random secret and pre-established PQ trust anchor to protect the two derived purposes while retaining the same WG public identity. The new secret is not a user identifier or additional mandatory user credential. Use a reviewed deterministic derivation, standardized ML-DSA (FIPS 204) for signing or other explicitly approved standardized signature suite, authenticated pre-compromise binding and enforceable no-downgrade policy.
3. WHEN supporting a hybrid proof THEN require every mandated component rather than accepting classical-only fallback; algorithm/version, purpose and generation must be authenticated. A compromised classical enrollment key must not alone authorize a PQ rebind. No existing fixed-format SID1 bytes are changed to carry these proofs.
4. WHEN network confidentiality or authenticated key establishment is assessed THEN distinguish the native WG X25519 protocol from an independently authenticated ML-KEM (FIPS 203) PSK augmentation. The cited WG integration draft is not a finalized transport standard. Any transport upgrade is separately scoped and shall not be implied by the signing/identity change.
5. WHEN considering the December 2026 cryptographic announcements THEN use them to justify crypto-agility and migration, not assert a demonstrated practical break of Curve25519. No novel cryptography, unaudited custom algorithms, or unsupported security claims.
6. WHEN storing encrypted identity state THEN distinguish protection against offline compromise of encrypted files from live-server or wrapping-key compromise. A secure PQ binding, migration, and encrypted backup/transfer policy are independent decisions.

### Requirement 9 — Compatibility and failure isolation (fresh registration)

**User Story:** As the operator, I want a bounded upgrade that preserves existing identities and avoids another platform-wide rewrite.

#### Acceptance Criteria

1. WHEN preparing implementation THEN inspect the old registration/vault and local recovery code paths, current perspective issuance, decoy bindings and source/live issuer boundaries. Retire or deny incompatible legacy registration interfaces; no legacy user/data inventory, conversion or backfill is required. Do not inspect or print real private keys, SID1, genesis or personal record contents.
2. WHEN implementing fresh user registration THEN generate the WG root directly within the authorized encrypted server key service; do not import or convert any legacy user credential. Existing internal identities and their authored seals SHALL NOT be recreated, silently rekeyed, deleted or migrated as part of this work.
3. WHEN provisioning a new registration THEN stage all required private state, public bindings and entitlement status, persist/reconcile through the existing authorized path, and fail without minting duplicate or incomplete sealed identities. Roll back safely without resurrecting a revoked credential; preserve existing identity source and authoritative sled.
4. WHEN a compatibility gate fails THEN stop before changing sealed formats, established grants, ledger, plugin catalog or client consumers. Produce an exact, minimal incompatibility proposal for the owner.
5. WHEN implementation is later authorized THEN write focused unit/integration fixtures for deterministic derivation, generation isolation, replay/mismatch, privacy redaction, opt-in recovery, access lifecycle, rollback, existing SID1/IID1/PKB1 fixtures, and same desktop/browser principal. Owner's current test/Clippy policy applies: no automatic heavy Cargo checks; run only when expressly requested and idle. This spec is not evidence of passing tests.

## Design approval questions

1. **PQ trust root (approved 2026-12-24):** Mix an independent 256-bit server-side random secret into the derivation; WG stays the sole public identity. Retain exclusive-WG security limitation in the threat model.
2. **Signing compatibility:** Can the rotated signing derivative continue using the existing perspective Ed25519/PKB1 path, retaining historical bindings, with versioned PQ proofs only at the authorization/signing boundary? A wider signature-format migration requires explicit approval; SID1/genesis/principal are not to change.
3. **Registration bootstrap and directory recovery:** Use the existing authorized issuer/transport boundary; deliver the login config by one-time download, not email. Separately verified opt-in recovery remains optional. Neither an additional personal identity nor email is required; no recovery workflow is guaranteed.

## Out of Scope

- Legacy customer/user records and data migration, backfill, old-key conversion, or modifying current internal identities. Owner confirmed no registered users or registration data exist.
- Redesigning SID1, IID1, OIA1, principal/session derivation, genesis, identity sled, hash-chain or general grants/capability contracts.
- Replacing container identities, mounts, Btrfs transport, UI rendering, desktop/browser separation, Cozo/Qdrant storage, plugin schema infrastructure or threetched.
- Claims that PQ migration is achieved solely by an Ed25519, KDF or PQ algorithm swap; an unapproved change to WireGuard's actual protocol.
- Creating production implementations, editing actual account state, running a scan, building or deploying anything as part of requirements review.

## Primary security references for the design phase

- NIST FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
- HKDF RFC 5869: https://www.rfc-editor.org/rfc/rfc5869
- WireGuard upstream limitations: https://www.wireguard.com/known-limitations/
- WG PQ integration proposal (draft only): https://datatracker.ietf.org/doc/html/draft-liu-iotops-pqc-wireguard-01
- NIST December research statement: https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security

## Review gate

Requirements first. Obtain owner approval of this document and the open decisions before creating the Kiro design. Only after design approval prepare tasks; do not implement from this document alone. Use Rust-first, typed input/output, existing D-Bus/plugin/MutationEngine authority and sealed state. Follow the current local `AGENTS.md` and preserve unrelated work.
