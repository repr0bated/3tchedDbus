# Design — Private Registration and WireGuard Identity Issuance V1

Status: design proposed for owner review. Requirements: [requirements.md](requirements.md). Owner decisions: fresh registrations only; independent encrypted server-side entropy approved 2026-12-24; publicly visible identity remains WireGuard only; no changes to SID1, principal, genesis, container/sled packaging or existing identity consumers unless a separately approved compatibility exception is unavoidable.

## 1. Overview and exact boundary

The registration operation authorizes a fresh principal and creates the WG root and independent secret inside the existing identity issuer's restricted service. A two-purpose derivation service produces active login and signing material. The new proof and binding authorize the **existing** decoy minting path; `IssuedIdentity::issue` still receives the same `IssueRequest` and produces its existing IID1-wrapped SID1. Existing admission, verified principal/session and container provisioning continue as before.

The existing signing/perspective interface uses Ed25519 fixed-width PKB1/PKS1/PKP1 records. New PQ proofs and current key authorization are an upstream, versioned credential layer, not a change to the SID1 wire schema. We will preserve existing perspective signatures and historical bindings; new application signing proof may use a separately versioned format only where the existing signing interface explicitly supports it. If verifier changes are needed, they are isolated to signature verification, not identity packaging or all clients.

```mermaid
flowchart LR
  B[Authorized registration bootstrap] --> P[Identity owner: pending transaction]
  P --> V[Encrypted root and two generations]
  V --> C[Login proof and public key binding]
  C --> A[Current authorization decision]
  A --> I[Existing decoy issuer: IssueRequest]
  I --> S[Existing IID1 / SID1 / principal / genesis]
  S --> G[Existing identity sled / verified ingress / grants]
  G --> D[Existing container / native and browser views]
  V --> W[Existing perspective signer / binding]
  W --> H[Historical receipt verification]
  A -. optional consent .-> R[Directory and separately verified recovery]
```

## 2. Components and source ownership

| Existing surface | Design change |
|---|---|
| `op-identity/src/registration.rs` | Fresh, authorized registration orchestration; generate WG secret and independent entropy with OS CSPRNG. Never return WG private key as String. Retire magic-link generation from this path. |
| `op-identity/src/identity_vault.rs` | Keep legacy read path out of new enrollment; replace the email-bearing registration record for fresh users with a restricted encrypted key store owned by issuer. No separate public registry or personal data. |
| `op-identity/src/perspective.rs` | Keep current PKB1/PKS1/PKP1 decoding and historical signature verification. Create generation-specific Ed25519 component using the new derivation for fresh users; issue/renew through trusted Decoy binding. Do not change legacy derivation context for existing internal identities. |
| `op-identity/src/bin/op-decoy-issuer.rs` | Gate external issuance on committed enrollment, caller proof and exact current authorization; forward existing IssueRequest with canonical public key only. Keep already authorized internal issuer paths scoped, not an external bypass. |
| `op-identity/src/{issued_identity,sealed_id,session_genesis,session}.rs` | Preserve existing public formats and stable derivations. Do not rekey, recompute genesis or change identity metadata/transport claims. |
| `op-grpc-bridge/src/{grpc_server,interceptor,identity_receiver,human_principal_registry}.rs` | Retire email magic-link compatibility routes and their unauthenticated interceptor exception; only canonical typed enrollment/proof actions admitted. Continue to verify committed exact SID1 claims. A minimal current authorization check at ingress and effect boundary is permitted only when needed to prevent a valid but revoked session from bypassing the login gate. |
| `op-plugins/src/state_plugins/{users,human_principal,identity_sled}.rs` and existing capability/MutationEngine path | Reuse existing authority and ownership. Keep public typed result schemas minimal; no secret state fields, no generic ACK, no new identity sled, no new state authority. Separate pseudonymous account entitlement/grants and optional directory. |

The old `RegistrationService` is present in source with magic-link handlers and forwarding to `org.opdbus.RegistrationV1`, despite the crate's legacy comment. Existing magic-link handlers log email and the interceptor special-cases two methods. Source review must identify actually served routes before cutover; close every alternate registration entry, don't assume comments establish runtime reachability. Do not enable a second unconstrained endpoint. A fresh registration bootstrap is a narrowly scoped exception authorized by the established operator/issuer policy, not general caller authority.

## 3. Cryptography and versioned records

### 3.1 Root and envelope

- Random canonical WG X25519 private bytes `W[32]`, as generated and used by the existing X25519 implementation; store precisely the canonical private bytes used to derive public key `P`. Encode the public key as canonical standard base64 before passing to existing `IssueRequest`. Do not derive WG identity from email, username, salts, generation, directory or a client-chosen string.
- Independent random `R[32]` per fresh identity, owner approved. This is secret entropy, not an identifier. Generate separate random `DEK[32]` and wrap it using the host's independently provisioned `KEK[32]`. KEK lives outside the identity's encrypted data/subvolume and its backups. Its availability and provisioning must be verified; never silently generate a replacement KEK on an existing store.
- Use AES-256-GCM (existing workspace dependency) with unique 96-bit nonces for each encryption under a given key. **Each record rewrite generates a new DEK;** wrapping uses a KEK nonce uniqueness mechanism durable across crashes and cloned servers (or an approved AES key-wrap primitive instead of GCM wrapping if available). Never reuse a nonce under one key. AAD is canonical binary magic/version + raw `P` + record type + revision. Authenticate all encrypted fields; reject unknown versions, corruption, cross-principal record moves and failed public-key recomputation.
- Encrypted record logically contains `version, W, R, login_generation:u64, signing_generation:u64, record_revision:u64, suite_policy, key-binding references`. Outside encryption, only public locator, envelope version, nonce/wrapped DEK/ciphertext and minimum pseudonymous store metadata. Don't serialize secret-bearing structs with Debug or into plugin schema, Cozo/Qdrant vectors, logs, credentials, receipts, FUSE, or browser output. Use zeroizing secret buffers when possible; no RAM-only requirement.

### 3.2 Independent deterministic derivations

For V1 new identities, RFC 5869 HKDF-SHA-256:

```text
PRK = HKDF-Extract(salt = R[32], IKM = W[32])
info = ASCII("3tched/identity/kdf/v1") || 0x00
       || purpose:u8 || component:u8 || generation:u64be || P[32]
purpose = 0x01 login, 0x02 signing
component = 0x01 Ed25519, 0x02 ML-DSA-65
seed = HKDF-Expand(PRK, info, 32)
```

Each logical purpose has one generation and optionally two algorithm components, not extra user identities or separate rotation counters. For the new hybrid policy, both component keys are required in the new proof. Instantiate Ed25519 from the 32-byte seed through `ed25519-dalek`; instantiate ML-DSA-65 with standardized deterministic seed-based key generation through a maintained, reviewed FIPS-204 implementation. Do not send private seeds to a general signer or allow arbitrary KDF purposes/algorithm tags. Overflow fails closed. The independent salt is secret, so a WG scalar alone is insufficient to derive new credentials under the security assumptions; if both secrets or the live key service are compromised, this no longer holds. HKDF is not a proof-of-possession protocol.

Use approved patched dependencies. Existing lockfile already contains `aes-gcm 0.10.3`, `hkdf 0.12.4`, `sha2`, `zeroize 1.9.0`, X25519 and Ed25519. ML-DSA is not present in the lockfile; dependency approval/review and a locked version compatible with the workspace Rust toolchain are required. RustCrypto's published ML-DSA malformed-signature advisory affects <=0.1.0-rc.3 (patched >=0.1.0-rc.4); select a current supported audited/reviewed release and reference vectors, not the affected range. [Maintainer advisory](https://github.com/RustCrypto/signatures/security/advisories/GHSA-5x2r-hc65-25f9). Do not claim FIPS validation merely by choosing a FIPS algorithm.

### 3.3 Versioned binding and challenge

A typed binding owned by the existing issuer contains canonical `P, purpose, generation, suite, Ed public key, PQ public key, issuer key identifier, issuance timestamp, policy revision`. The existing PKB1 Ed25519 component remains a compatibility binding at the perspective boundary; PQ trust is a separately versioned authenticated proof. Anchor PQ public bindings through a trusted issuer/registry control path **before** classical compromise, and require the trusted PQ binding on every new-user verification. A compromised classical issuer signature or bare WG public key must not authorize changing that anchor. Reject unknown suite, invalid lengths, duplicate fields, stale generation and noncanonical encoding; no silent fallback to Ed25519-only when hybrid is required.

Login proof signs an unambiguously length-prefixed tuple of protocol domain, issuer/verifier identifier, fresh 32-byte CSPRNG challenge, pending or current session channel binding, WG public key, login generation, expiry and suite. Verify both required components against the committed public binding; consume the challenge atomically and reject expiration/replay. Verification must be bound to the actual authorized transport session, not caller-supplied identity headers.

**Client possession:** root W and R stay server-side. The login derivative is an authentication credential. To prove possession, an authorized client needs control of the login credential, not merely an identity claim. Provision it only in an authenticated encrypted enrollment response to a client-controlled key established in that same bootstrap session; import into the client's protected credential store, not a URL, logs, normal output or raw private-key field. For PQ security of the credential-delivery channel, require authenticated PQ-capable transport/wrapping using reviewed standardized implementation; a classical-only envelope is not claimed PQ-safe. The wrapping credential is transport establishment, not a second personal identity. If a client cannot import this credential securely, stop and surface unsupported client rather than implement a signing oracle that signs on behalf of an unauthenticated caller. This clarification does not authorize plaintext export of any key.

For data signing, the signing derivative stays within its authorized identity/container or issuer signer boundary; maintain existing canonical PKS1/PKP1 payload framing and Ed25519 interoperability. The native fixed-width receipt verifier cannot validate ML-DSA without an approved compatible extension. If a new signature needs PQ evidence, require both components in a versioned proof over the same canonical, purpose-separated payload and historical binding. Old signatures keep their original proof and verification path; do not claim historical classical signatures become PQ secure. No SID1 field change; no new ledger format without specific sign-off.

## 4. Registration and authorization transactions

Typed input/output contracts below express intended semantics, not invented existing D-Bus signatures. Implement only through the existing canonical registration/issuer and capability path; Rust types and schema source are authoritative.

| Operation | Input | Output / guard |
|---|---|---|
| Begin fresh registration | Authorized bootstrap proof, client wrapping public credential, opaque idempotency challenge | Pending transaction reference + bounded expiry; no identity grants until commit. |
| Issue/confirm | Pending ref, proof tied to request and transport | Canonical public identity, public binding and encrypted login credential. Atomically commit the encrypted root/derivatives and recognize the eligible WG endpoint. Call existing IssueRequest once. |
| Login | Public identity, challenge and composite proof | Authorized existing session/credential attachment through issuer/transport; no root export and no new principal. |
| Rotate login / signing | Authenticated existing authorization, purpose, expected generation | New generation and authenticated binding; independent of sibling and SID1. Login credential re-delivery requires already authenticated eligible session or verified opted-in recovery. |
| Change eligibility/grant | Certified operator/authorized service context, target principal, exact scope/status and optional expiry | Typed authorization result and auditable pseudonymous event; no structural identity mutation. |
| Directory opt-in/out | Current identity proof and explicit consent + allowed fields | Separate optional directory record; no email. Recovery entitlement separately granted, not automatic directory ownership. |

Transaction stages (durable, idempotent): pending → secrets sealed → WG endpoint recognized and bindings committed → existing identity mint acknowledged → eligible. No duplicate issuer call on retry: reconcile with existing authoritative sled and mint receipt, reuse pre-existing authored identity if exact match; mismatches fail closed. A failed issue leaves no active login or capability, and consumes or expires the pending challenge. No independent duplicate SID1 or genesis generator.

Commit operations use the existing mutation owner where it applies; secret storage is an issuer-private transaction component, not a new schema-visible state store. Pair atomic encrypted record writes with current generation/floor in existing authoritative admission state or a restricted append-only issuer journal covering only key generations. Durability requires file sync, atomic rename and parent-directory sync, explicit single-writer/CAS generation updates, authenticated journal head and reconciliation with the canonical current generation. A snapshot containing both an old envelope and old floor cannot independently prove freshness; check against a trustworthy newer authority or fail closed. Do not claim filesystem atomicity solves rollback. No privacy data in audit journal.

Eligibility states: pending, active, suspended, unpaid/ineligible, expired temporary grant; derive effective access from the existing authorized per-operation state. Suspension/revocation must terminate or deny new operations/streams and protected effects at existing gates, including cached connections. The stable principal, session identity and genesis remain unchanged. Do not rotate root for payment or store customer/person/payer linkage by default. Check current authorization even for valid SID1, not only when issuing a new one.

## 5. Directory, recovery and portability

Registration completely independent of directory. Default no email, no personal attributes, no persistent joinable identifiers; logs and metadata are subject to same rule. Explicit directory opt-in may associate selected username, identity and organizational structure only. Use a separate scoped directory record; consent can be withdrawn without deleting pseudonymous history. A verified opt-in recovery process may establish a new login generation for the existing root if available, not recreate a missing root or prove directory name is sufficient. Independent eligibility and recovery controls; preserve suspension. No recovery promise for non-opt-in accounts. New user population has no legacy migration or backfill.

Portability optional: encrypted authenticated bundle contains W, R, key generations, authenticated binding and current authority/floor; rewrap to approved destination using trusted PQ-capable delivery, maintain exclusivity and prevent old snapshot restoration. No plaintext root transfer, no automatic rollback of generations. No work on existing internal identities, Btrfs, seed or container volumes is included in this design.

## 6. Security / errors and compatibility evidence

| Case | Required result |
|---|---|
| Unauthenticated registration, expired bootstrap or duplicate/replayed step | Deny, no new identity or side effects; never fall through to magic link or unverified genesis mint. |
| Root envelope wrong, key unavailable, nonce/serialization/generation invalid | Fail closed without replacement or secret dump. |
| Wrong login purpose/key, wrong verifier, stale or replayed challenge | No valid session and no protected effects. |
| Current login/sign credential revoked, entitlement suspended/expired | Reject at actual use, including active stream revocation; no change to sealed payload. |
| Caller requests arbitrary signature | Reject based on exact caller, operation, payload and grant. |
| Legacy internal identity | Existing authored SID1,IID1, grants and perspective verification remain working; no new root conversion. |
| New PQ binding fails or policy cannot verify both proof components | Deny new path; no downgrade or classical-only enrollment bypass. |
| Existing downstream types cannot consume new signature proof | Preserve compatible old proof; stop before introducing incompatible format and ask for narrowly scoped signature boundary review. |

Native WG itself remains classical, not a PQ identity proof. ML-KEM augmented PSK transport requires separate independent authenticated key establishment and is deferred from wire protocol changes. No claim of absolute non-spoofability or of practical Curve25519 compromise. See FIPS 203/204 and RFC 5869 links in requirements.

## 7. Verification strategy and command boundaries

Implement targeted Rust fixtures in op-identity and current bridge tests, plus end-to-end isolated test identities using existing authentication entrypoint. Verify KDF deterministic vectors, cross-purpose/counter isolation, malformed encodings, envelope integrity/nonce uniqueness, generation rollback/CAS, no identifying metadata or secret leakage, challenge replay, PQ proof component enforcement, revocation and historical signature verification. Test identical existing SID1/IID1 claims and generator/receiver contract, independent test principal access vs denied side effects, both desktop/browser contexts using same identity without extra mounts or containers. Confirm old internal identity and legacy receipts unchanged. Add proof-format conformance fixtures from standards, not self-authored acceptance alone.

Proposed commands after implementation and owner authorization: `cargo test --locked -p op-identity`, focused `cargo test --locked -p op-grpc-bridge <test_name>`, existing `scripts/check-workspace.sh verify` when specifically requested. Current project policy: one Cargo process only, cap resources, no automatic fmt/check/test/Clippy during active work. Build/deploy via the existing dev release flow only after the implementation is authorized and no live mutation until prerequisites are met. A docs commit requires no build or deploy.

## Review gate

Approve this design (especially wrapped client login credential delivery, the new hybrid proof and unchanged SID1/issuer boundary) before Kiro task generation and implementation. Scope does not include legacy data migration. No implementation, cryptographic library selection finalization, container changes or deployment performed.
