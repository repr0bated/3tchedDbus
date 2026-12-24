# Implementation Plan — private registration and WG identity

Owner approved implementation 2026-12-24. No migration. First credential-core issuer build passed (f4831dc9); integration source prepared, retry blocked by Golden layout lock. See HANDOFF.md. Preserve all established packaging and existing internal identities.

- [x] 1. Implement native cryptographic credential core and restricted issuer preparation.
  - HKDF from canonical WG root and independent entropy, X25519/PSK login and Ed25519/ML-DSA signing, AES-256-GCM envelope with AES-KW, independent generations and current revision check.
  - Add private issuer preparation to create authenticated encrypted root and derived WireGuard login peer and PSK, with protected config download; do not issue an eligible identity until real admission.
  - Requirements: 1.1, 2.1–2.5, 3.1–3.5, 4.1–4.3, 8.1–8.6.
- [ ] 2. Integrate actual authorized enrollment and persisted current generation/binding into existing decoy issuer.
  - Source now uses existing WireGuard owner and typed registration gate; validate kernel-proven login peer and bound transport; reconcile pending transaction and current authoritative state; pass canonical public key to existing IssueRequest. No raw root export.
  - Legacy op-web magic-link and email registration mounts removed in integration source; verify ingress and build before release. Coordinate current binding/ticket transfer between actual Decoy and TLS door without root export.
  - Requirements: 1.1–1.6, 4.1–4.5, 5.1–5.7, 9.1–9.5.
- [ ] 3. Integrate independently rotatable signing/perspective and login proof lifecycle.
  - Persist atomic generation/floor, active bindings, historical signing verification and challenge use; no new SID1 fields. Require current login peer and PSK at network admission and hybrid signing proofs where supported.
  - Requirements: 3.1–3.6, 4.1–4.5, 5.1–5.7, 8.1–8.6.
- [ ] 4. Integrate independent current eligibility and time-limited grants plus optional directory recovery.
  - Use committed principal/grant ownership and private directory opt-in; no email or personal linkage by default. Keep suspension effective at ingress and execution.
  - Requirements: 6.1–6.5, 7.1–7.6.
- [ ] 5. Write compatibility and negative-case tests at issuer, receiver and client boundary; preserve fixtures for SID1, principal/genesis, perspective, and both desktop/browser modes.
  - Execute focused checks only at owner-authorized idle time; build/deploy only complete implementation within owner's policy.
  - Requirements: 5.1–5.7, 9.1–9.5.
