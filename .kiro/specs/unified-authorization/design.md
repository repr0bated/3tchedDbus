# Design — Unified authorization — V1

**Status: proposed for design review.** [Requirements](requirements.md) accepted; [module order](capability-map.md) unchanged. This design does not approve a role, grant, account mapping, policy migration or release. “Current” refers to source at `aaffb418f3`, not a running installation. New types, operations and policy choices below are proposals.

## Overview and trust boundaries

One sealed declaration says what an operation requires. The bridge checks who is calling, what they may do now and, only where required, who explicitly confirmed this exact request. Authentication, a desktop, a mount, a password and a second person's consent cannot supply a missing grant.

```mermaid
flowchart TD
  B[Browser shell with or without XFCE] --> D[Same-origin mounted UI door]
  D --> F[3tchedFS and plugin bus]
  U[Other callers including tools and ordinary FUSE] --> F
  F --> R[Runtime.call: one admission policy]
  S[Manifest-pinned method policy] --> R
  G[Ready grant generation] --> R
  I[Identity and resource owners] --> R
  R --> T[Tracker Running / call_owned]
  T -->|confirmation only| A[Personal PAM and private consent state]
  T --> E[Final admission under effect owner]
  A -->|evidence, not a grant| E
  E --> N[Native effect or grant publication]
  N --> C[Terminal receipt and filtered tracker ledger]
```

The arrows show dependencies, not an automatic execution path from consent. Both confirmation and execution are tracked calls. No backend runs outside the existing `Running` boundary. Each operation terminates or reports an unknown outcome; waiting for another person never holds a tracker slot, native lock or browser connection. Paths below are relative to `crates/op-grpc-bridge/src/` unless qualified.

## 1. [schema-policy](requirements.md#1-schema-policy)

**Current.** `crates/op-state-store/src/plugin_schema.rs` has `MethodDecl.required_capability`, `CapabilityDecl.description` and `SchemaPurpose.{subid,subsidiary}`. Its migration resolver also tolerates legacy and derived names. In `crates/op-plugins/src/state_plugins/elevation.rs`, `protected_actions()` advertises router aliases while `protected_action()` recognizes only two `json_render` calls. `config_area` is not enforcement. `threetched.rs::schema_from_capture` uses exact captured command bytes and marks CLI commands as mutations, including reads; side effect alone cannot classify them.

**Proposed contract.** Extend the owning `MethodDecl` with an explicit access mode (public or exact declared capability), purpose reference and readable purpose, interaction class, and protection (`ordinary`, personal PAM, or two-human ROOT) with stable action ID, target/scope extraction and required participant capabilities. Keep `required_capability` as the sole exact capability value; reject inconsistent modes, undeclared IDs, missing descriptions, unsupported selectors or incomplete policy. Public means explicitly grant-free, not identity-free. Declare grant/revoke eligibility on `CapabilityDecl`, default neither. Subsidiary purpose, descriptions, classifications, semantic evidence and reflection never grant rights. No effect-time fallback to inferred `read`/`invoke`, aliases or caller claims.

Use the canonical map key, not the transport name or an underscore rewrite. The offline candidate's `initial-root-hashes.json` method inputs confirm these spellings; it is **not** release authority. Proposed coverage for review:

| Owner and exact method keys | Treatment |
|---|---|
| `threetched`: `config.set`, `config.patch`, `config.init`, `config.migrate` | Protect shared configuration writes, initialization and migration. Resolve the actual write set before either the property or CLI branch. |
| `threetched`: `config.get`, `config.list`, `config.docs`, `config.schema` | Preserve exact access checks; do not infer a write from CLI metadata. |
| `json_render`: `promote_candidate`, `retire_catalog_entry` | Retain distinct protected catalog actions. |
| `elevation`: `list_protected_actions`, `authorize_task`, `inspect_grants`, `change_grant` | Derived list, private confirmation, private administration read and private edit respectively. No recursive step-up on confirmation itself. |

For `config.set` use the validated positional path, not a guessed `path` property. For patches resolve every operation, parent replacement and source/destination against the pinned command contract. Cover `agents.control_plane`, provider profiles under `providers.models`, ancestors and whole-document replacement. Bind the complete resolved action set and strongest requirement or deny ambiguous/mixed input. No silent exemption for alternate spelling, extra options, opaque file input or the fast path. Explicitly classify other potential writers (`config.generate`, `models.set`, `agents.*`, `providers.*`, `onboard.*`) from actual semantics before enabling them; these families are review labels, not wildcard matchers. Unresolved writes are blocked. Do not equate every protected action with ROOT.

Generate `list_protected_actions`, UI descriptions and effect checks from the same manifest-pinned declarations and selector evaluator. Remove hand-maintained defaults/match lists, including `config_set`, `config_patch`, `PatchConfig`, `config_init` and `config_migrate`. Validate both directions: every listed case resolves and enforces; every possible protected branch is listed with its conditions. Version changed contracts; `sealed_schema_reader.rs` and `method_contract_admission.rs` must check the seal, full declaration and compiled compatibility. Update generated evidence, not handwritten per-plugin protos.

## 2. [grant-materialization](requirements.md#2-grant-materialization)

`grant_store.rs`, `bin/op-grants-materializer.rs`, `admission.rs` and `grant_document.rs` remain the publication and read boundary. The source is `/etc/opdbus/capability-grants.json`; `/dev/shm/opdbus/capability-grants.json` is its byte-identical projection. Current readers bound and validate the projection and open `/run/opdbus/runit-ready/opdbus-grants` twice. A plain `ready` marker cannot prove the same generation across replacement or detect a source-only edit before reconciliation.

- Retain the source **directory** lock across renames. All sanctioned writers, including generation tools, withdraw readiness before replacement; failure to withdraw aborts the write. Validate complete protected regular files, owner, mode, size and document shape. Atomic replace, sync file and directory, publish identical bytes, verify readback, then publish readiness last.
- Proposed `GrantSnapshot` adds a publication revision to the existing BLAKE3 byte generation. Bind readiness to both. Advance revision on change or recovery, not routine unchanged refresh; never reuse it on A→B→A. Under a shared lock, check source/projection equality and marker before/after; under the writer lock use the same check without relocking. Missing, unsafe, mismatched or uncertain state denies; never authorize from stale bytes. Source comparison detects drift, not an alternative grant source.
- Resolve direct grants, named group inheritance and exact-principal `ResourceGrant` rows from that one validated snapshot. Check target, binding revision and `[not_before, expires_at)` at effect time. A group is not a caller or a resource owner. Generation of `$ROOT` capabilities is not membership assignment or an approval mechanism.

## 3. [runtime-authorization](requirements.md#3-runtime-authorization)

**Current.** `runtime.rs::call` and `call_owned` already centralize tracking, queue checks, canonical arguments and native dispatch. `runtime_identity.rs::authorize_protected` consumes a session-scoped ticket before dispatch. `direct_user_action()` excludes several indirect contexts but does not prove a browser. `container_ui_door.rs` checks origin for private elevation methods, yet the special mounted decision context is attached for proposal decisions, not general elevation calls.

**Proposed single gate.** `admission.rs` evaluates `VerifiedCaller + pinned method + validated canonical arguments + resolved resource + current GrantSnapshot + optional internal browser proof` into deny, confirmation required, or an operation-local permit. Use the same evaluator on entry, after queueing and immediately before the first irreversible effect (`FinalAdmission` pattern). Keep existing owner-specific restrictions, stopped-container limits and resource checks as additional denials. Re-evaluate child tools independently. No parallel policy in clients, interceptors, D-Bus, generated routes, workflows, property writes or FUSE. No inherited approval on nested, chat, agent, delegated, checkpoint-resumed or replayed calls. Dot owns MCP; no MCP changes or trust in tool filtering.

**Proof of interaction.** Extend the `MountedCall::Decision` pattern, not the proposal decision itself. The same-origin UI door sends the private request over its own mounted browser descriptor. `runtime_plugin_bus.rs` gets the live duplex from that sender; `runtime_fuse.rs::decision_carrier` checks route lease, identity, stream and endpoint. Attach a non-serializable `ApprovalProof` for the newly allocated operation, principal, current login, carrier and purpose. Check correlation at entry, after awaits and at acceptance. Require delivery of the exact review revision on this carrier for a confirmation or spend. Inspect/change grants also require direct browser proof. A plain `/call` file, mount ownership, PID, copied UUID, header, generated UI event or another process cannot substitute. Strip proof on nested calls. Enforce in the runtime even when ingress bypasses the UI door.

`ui_decision.rs::DecisionCarrier` is connection-local: `end()` clears deliveries. Use it as proof of *this gesture only*. Do not extend its lifetime, copy `UiProposalDecisionRecord` into consent, or interpret accepting a proposal as approval to execute. The bridge owns a separate bounded request table (§4).

## 4. [protected-approval](requirements.md#4-protected-approval)

### Human and account authority

`crates/op-identity/src/session.rs` derives both principal and session IDs from a WireGuard key. `runtime_identity_human.rs` registers keys; `human_principal_registry.rs` supports revocation lookup. Two keys, aliases, accounts, tabs or sessions do **not** establish two people. `task_elevation.rs` currently verifies `root`, uses an in-memory failure map and scopes tickets to login and container start. No independent-person or personal PAM mapping is established by these records.

**Proposed prerequisite, not an existing mapping:** the identity owner maintains a private, versioned enrollment alongside the human registry: `PersonBinding(person_id, principal_id, instance_id, account_ref, authority_epoch, status)` and `AccountBinding(account_ref, PAM realm, canonical name, numeric UID, revision, enabled)`. An independently verified enrollment assigns one stable person ID across that person's keys. Enforce unique active principal mapping and one personal account per person, never shared across people. Only the identity provisioning owner can enroll, revoke or rebind, not the grant editor or the applicant. Changes advance a non-reusable security epoch. Without a trusted deduplication/enrollment process, disable human ROOT entirely.

At each interaction verify the live authored human sled, exact registered key/principal, instance, route and current login. Resolve the account server-side in the approved PAM realm; check canonical name↔UID round-trip and enabled personal status. Reject UID 0, root aliases, shared/service accounts, caller-selected names, ambiguous bindings and fallback. A guest UID or mapped container root is not a personal host account. Proposed realm: the existing host PAM service with explicitly provisioned non-root personal accounts; no account creation or Linux rights implied. If that realm is unavailable, deny pending owner selection, never try another stack.

### PAM and lockout

Retain `pam_auth.rs` authentication and account checks with pinned `deploy/pam/op-dbus-elevate`, no PAM login session, credential issuance or privilege switch. Require one hidden password prompt and unchanged PAM user. Reject empty, NUL or over-1,024-byte input. Keep the secret in a bounded, zeroized, non-serializable buffer from private ingress to a supervised PAM worker; no arguments in process listings, environment or logs. Proposed hard timeout: 10 seconds or remaining confirmation window, whichever is shorter. Kill and reap on cancellation/timeout; a late result cannot confirm. Recheck carrier, consent revision and authority after PAM. Missing service, lockout, mapping failure, cancellation, timeout and bad password yield the same external approval failure.

Replace split check/increment with a private durable transaction keyed by stable person across logins and keys. Serialize one attempt per person, reserve before PAM and persist completion exactly once. Count abandoned reservations as failures on recovery. On the fifth consecutive failure lock for 15 minutes from that failure; reject concurrent attempts without refreshing the deadline. Reset on verified success or completed lock period. Preserve count and lock through bridge restart; use a boot-aware deadline with trusted time recovery, deny on uncertain clock or store failure. Bound total workers and pending requests. Never hold a grant lock during PAM.

### Request, consent and redemption

Proposed typed operations in `elevation.rs` and `task_elevation.rs`: prepare an immutable request; deliver a private review; `authorize_task` confirms only the delivered revision; cancel or resume that request. The original target method executes with an internal request binding, not a client ticket argument. Grant edits use the same flow if protected. Retire the existing tuple-only consume path; no parallel legacy password method.

| Bridge-private record | Contents and limits |
|---|---|
| Request | Server ID and revision, requester principal/person, canonical plugin and method, normalized typed arguments, exact action set, target/scope and resource revisions, seal and grant revisions, required participants. Freeze resolved values before review. No mutable references, credential-bearing payload or client-selected authority. |
| Confirmation | Request revision, participant role, principal/person, current authority and account revisions, pinned instance incarnation, confirmation time. No browser handle, session credential, password or bearer token. |
| State | `Review → AwaitingSecond → Ready → Consumed` or terminal `Cancelled/Expired/Invalidated`. Single-person requests skip `AwaitingSecond`. Volatile, capacity-limited, cleared on bridge restart. Only the failure limiter survives. |

1. **Prepare.** Check actual requester rights to the target, scope and approval method before review. Display the exact operation, effects and bounds; refuse inputs that cannot be safely and unambiguously reviewed. Bind the normalized execution payload, not a caller hash. Modified scope, arguments or target require a new request. An internal proposal or suggested action supplies no confirmation.
2. **Confirm.** Each person explicitly confirms in their own live mounted interaction with their own PAM password. Serialize acceptance against carrier closure and request revision. An interrupted or unconfirmed gesture counts for nothing. For ROOT require **two total**: requester first and one independent eligible human with a distinct person, principal and personal account. Proposed eligibility: explicit sealed request/approve capabilities plus current target authority and scope for each; never pool grants. Malkovich remains sole standing `$ROOT` (OD-119); no human membership, impersonation, service approval or self-elevation. If the operation actually requires standing membership and has no reviewed per-action route, deny.
3. **Independent clocks.** First successful ROOT confirmation starts a non-extendable 180-second window. Accept the second only if its success commits strictly before the deadline. At expiry discard both and start over. On final success issue a separate server-only single-use ticket for 60 seconds from issuance. The old pending deadline no longer applies. Use elapsed time including suspend; retries, reconnects and repeated clicks never reset a deadline.
4. **Logout is not revocation.** Once committed, consent survives ordinary logout, session rotation and disconnect by either person. No simultaneous logins required. Re-read each principal's non-revoked registry record, durable person/instance binding and epoch, account status, current grants, scope and sealed policy at each transition and final admission, including for an offline approver. Do not query an expired session as a caller. Pin each container's init with a pidfd and start ticks at confirmation; retain that liveness reference independently of the connection and verify instance identity at spend. Exit, restart, reassignment, revocation, expired rights, changed security revisions or inability to distinguish logout from revocation invalidate approval. A logout that actually stops the instance is an exit. Do not treat a new login generation alone as an authority epoch.
5. **Resume and spend.** Only the original requester may redeem. On a replacement connection require fresh authenticated mounted access, the same principal, person and instance, private re-delivery of that original request and explicit resume on the new carrier. Invalidate older delivery proofs; an unrelated browser cannot claim a request by ID. No approver redemption, autonomous agent, detached process or dead-session use. No new credentials. At the final effect boundary, serialize revalidation with identity/grant changes using owner revision guards and the request lock; atomically transition `Ready → Consumed` once while `now < issued + 60s`. Recheck after queueing, before dispatch, and fence each native write. If a necessary owner cannot fence the effect, refuse it. A mismatch cannot burn someone else's ticket. Never restore a consumed ticket or retry an uncertain effect.

**Native policy only.** Remove application `check_polkit` decisions, grant action shortcuts and parallel `deploy/polkit` rule/action staging from `deploy/lib/golden/plugin-bus-stage.sh` and its receipt contract together. Preserve verified PAM installation, site-edit protection and rollback. Where a native resource itself requires polkit, respect its decision for the actual native subject; denial, timeout or unresolved challenge blocks that effect. Neither native permission nor a graphical seat grants application rights.

## 5. [grant-administration](requirements.md#5-grant-administration)

`grant_admin.rs` currently accepts either privileged group and checks delegation on addition only. Replace that with direct, browser-proven live human `$SUPERADMIN` membership **and** `elevation.read` and `elevation.authorize` for inspection and mutation. Neither `$ROOT` nor copied capabilities substitute. **Proposal for review:** fresh personal PAM for every edit, not read-only inspection. Ordinary non-ROOT edits do not require a second person. Until resolved, keep mutation disabled.

- Keep `GrantChange { generation, catalog, target, capability, grant }` with publication revision and original request correlation. Resolve canonical IDs, never display aliases. Only one direct capability changes. Reject self including linked principals, own groups, privileged and execution-agent entries and their members, unknown subjects, inherited-only removal, no-ops, membership, resource and ownership edits. Propose all group rows read-only in V1 to prevent indirect escalation; any broader group policy needs separate review.
- For both add **and** revoke require a current held capability explicitly allowed for that direction by all applicable sealed declarations. Deny missing/conflicting policy, elevation, administration, ROOT and delegation powers. An obsolete capability is not silently editable. Reject stale target/catalog or actor authority. Preserve all unrelated entries and fields.
- Under the existing writer lock re-read coherent bytes, generation, catalog, actor, target and final approval. Validate the candidate before `replace_locked`. Consume once at commit, compare the durable source generation, publish and read back readiness, exact bytes and assignment. Only then return a completed receipt with new revision and direct state.
- Distinguish rejection before effect from uncertainty after possible rename, lost response or failed readback. Record restricted operation correlation and expected before/after generations, never grant bodies. Reconcile under lock via the materializer and original receipt: matching published generation plus correlated terminal proof confirms; proven no write is a refusal; otherwise report `outcome_unknown`, refresh and block blind retry. Never infer authorship from matching state alone or overwrite a later writer.

## 6. [admin-surface](requirements.md#6-admin-surface)

`threetched.rs::grants_surface` declares `/admin/grants`, `elevation.grants` and a versioned purpose naming `inspect_grants` and `change_grant`. `vendor/3tched-ui/source.pin.json` points to `3tched.com` at `6a8f6abf`; `src/container-chat/shell/grants.ts` already parses a strict purpose and checks receipt/readback. Evolve this contract with the pinned Svelte/Vite `catalog/`, `canvas/registry/index.ts` and `shell/GrantAdmin.svelte`, not a parallel dashboard or hardcoded permissions list.

Return an authorized private `GrantView` with generation/catalog, subject, effective capabilities, direct and inherited sources, sealed purposes, affected methods, protection, resource limitations and separate `can_add`/`can_revoke` reasons. Explain remaining inheritance before removal. Show distinct confirmation and spend countdowns, refresh after conflict, and mark unknown outcomes unconfirmed. Never render optimistic success. Unknown/duplicate purpose, incompatible schema or unauthorized view fails closed. Browser-only and XFCE use the same shell and login; no desktop dependency. Credentials stay in the trusted interaction, never in generated specs, model context or persistent UI state.

## Privacy, verification and release boundaries

**Privacy.** `runtime.rs` redacts `authorize_task` for the mutation view, but `runtime_checkpoint.rs` builds argument/result digests and `runtime_sled_ledger.rs` stages results. Separate secret input before generic serialization, digesting, checkpointing or tracing. Use a typed allowlist for both successes and errors: permitted attribution, operation ID, declared method/action, outcome and coarse reason only. No raw arguments, grant documents, views, credentials, password-derived hashes, tickets, session material, account names or nested payloads in receipts, diagnostics, tracker, Snowball, vectors or personal memory. Return permitted grant details only on the private response, not durable audit copies. Preserve `ReceiptCompleted → append_from_tracker` as sole ledger writer and `chat_mode_policy` exclusions for Personal calls/turns, personal namespaces, soul writes and one-shot no-memory rendering. Evaluate exclusions before stripping context. No extra audit path.

**Focused verification after separate authorization:**

| Requirements | Evidence required |
|---|---|
| 1, 3 | Compare pinned inventory, compiled policy, list and enforcement for every protected branch, including dotted router keys, parent/patch writes, alternate dispatch and invalid aliases. Exercise direct FUSE, copied sender, tool, nested and stale carrier denials before effects. |
| 2, 5 | Inject source/projection drift, marker swaps, ABA, concurrent writes, revocation during queueing, rename/sync failures and lost replies. Check effective inheritance, protected targets, asymmetric revoke policy and exact readback. |
| 3, 4 | Distinct keys for one person, shared/UID-zero accounts, missing mapping, cancellation, timeout, parallel fifth failure and restart lockout. Verify non-overlapping confirmations, interrupted gestures, offline revocation, restarted container, replacement-carrier resume and wrong-process denial. Controlled clock just before/at/after 180 and 60 seconds; one winner under concurrent spend. |
| 3, 6 | Compare browser-only and XFCE views; verify unsupported purpose, inherited removal and unknown receipt. Inspect all audit sinks for sentinel secrets, grants and derived digests; preserve private ledger exclusions. |

**Review and deployment blockers.** Decide enrollment authority and PAM realm, explicit human ROOT-eligible actions/participants, router selector coverage, group scope, directional delegation and whether every ordinary edit requires PAM. No human ROOT path until independent enrollment, offline revocation and restart checks are authoritative. Current `elevation` and `threetched` field-contract drift blocks sealing; refresh classifications against the actual candidate, not an older graph. Require compatible schema, bridge, UI pins and policy installation/rollback receipts together; do not relax seal checks, deploy an older root-password fallback or touch Dot's MCP work. This document authorizes no tests, spending, builds or deployment.
