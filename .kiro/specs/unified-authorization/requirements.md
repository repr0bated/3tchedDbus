# Requirements — Unified authorization — V1

**Status:** Requirements for review. [Phase 0 map](capability-map.md) approved. No implementation or deployment authority.

## Objective

A human signs in once and gets the same access in a browser alone or through XFCE. The bridge decides whether an operation is allowed. An administrator can explain why, change a direct assignment and see the result without a new login. PAM verifies knowledge of the credential, not human presence; it never creates permission.

Assumptions: retain existing identity, session, grant and catalog authorities. This complements [Browser Desktop](../browser-desktop/requirements.md) and [Identity Chat Interface](../identity-chat-interface/requirements.md); neither a desktop session nor a chat turn proves approval.

## Requirements and success criteria

### 1. schema-policy

**User story:** As a plugin author, I want one declaration of what a method requires so clients and enforcement cannot drift apart.

**Acceptance criteria**

1. WHEN a method is published THEN its sealed plugin schema SHALL identify its access requirements, human-readable purpose and any protected action, distinguishing explicit public access from missing policy.
2. IF a declaration is missing, ambiguous or inconsistent with the active seal THEN the bridge SHALL deny the affected operation rather than infer authority from a name or fallback list.
3. WHEN discovery, field classifications, semantic subtypes or generated descriptions are available THEN the system SHALL treat them as descriptive only; none SHALL grant access or waive protection.

### 2. grant-materialization

**User story:** As an operator, I want every consumer to use the same current assignments so a revoked grant cannot survive in a stale copy.

**Acceptance criteria**

1. WHEN a valid grant document is published THEN the existing materializer SHALL expose `/dev/shm/opdbus/capability-grants.json` byte-identical to `/etc/opdbus/capability-grants.json` and report readiness only for that generation.
2. IF either copy is missing, invalid, unreadable or different, or publication is interrupted THEN consumers SHALL reject grant-dependent access until a coherent publication is ready. A previously valid copy SHALL NOT suffice.
3. WHEN publication changes THEN readers SHALL observe a complete current generation or denial, never a partial document or a union of old and new permissions.

### 3. runtime-authorization

**User story:** As a signed-in user, I want consistent decisions without a second desktop login so I can work from either interface.

**Acceptance criteria**

1. WHEN the same signed-in human requests an ordinary action with the same scope in browser-only mode or XFCE THEN the bridge SHALL apply the same policy without another login or a graphical-seat requirement.
2. WHEN a request arrives directly, through a nested call or via a tool THEN the bridge SHALL check the live principal, session and resource binding against current direct and inherited grants and the active sealed method policy before any effect. A parent allow SHALL NOT authorize a child operation.
3. IF identity, scope, seal or grants cannot be verified or required access was revoked THEN the bridge SHALL deny before execution, including on an already-open connection and after a suspended request resumes.
4. WHEN a decision completes THEN Snowball SHALL preserve existing personal-mode and private ledger exclusions. WHERE auditing is permitted THEN Snowball SHALL record only the permitted audit context, operation, outcome and safe reason category. Audit records, including errors, SHALL exclude credentials, tickets, sealed identity material, raw arguments and grant documents. This redaction applies to audit records, not authorized grant read responses.

### 4. protected-approval

**User story:** As a human approving a sensitive operation, I want my confirmation to cover only the request I reviewed.

**Acceptance criteria**

1. WHEN an otherwise authorized protected request needs confirmation THEN the bridge SHALL require a direct, live human action and fresh PAM verification in either interface. IF the caller is a service, chat, nested, delegated, checkpointed or replayed request THEN it SHALL NOT obtain an approval.
2. IF PAM fails, times out, is unavailable or the user cancels THEN the bridge SHALL issue no ticket and execute no protected effect.
3. WHEN approval succeeds THEN the ticket SHALL expire 60 seconds after issuance and SHALL be valid only for the same principal, login, container instance, protected action, plugin, method and exact arguments. A mismatch SHALL NOT execute the operation or spend another request's approval.
4. WHEN the matching operation is admitted THEN the bridge SHALL consume the ticket once before the effect, even across concurrent attempts. IF the deadline has been reached, identity changed, the container restarted, access was revoked or the policy no longer permits the request THEN it SHALL reject the ticket without execution.
5. WHERE a native Linux resource requires polkit THEN the system SHALL respect that native check without maintaining parallel application rules. Native approval SHALL NOT replace bridge authorization or PAM; a required native check that fails or remains unresolved SHALL block the effect.

### 5. grant-administration

**User story:** As a ROOT or SUPERADMIN human, I want to change a specific direct grant without accidentally changing membership or escalating privileges.

**Acceptance criteria**

1. WHEN grants are inspected or changed THEN the bridge SHALL require a direct live human with current `$ROOT` or `$SUPERADMIN` membership and the required elevation read and authorization capabilities. Role or capability alone SHALL NOT suffice.
2. WHEN an eligible administrator delegates access THEN the bridge SHALL accept only a declared, delegable capability the actor holds for an existing editable subject. A change SHALL affect only the selected direct assignment, preserving memberships, inherited access, resource bindings and unrelated entries.
3. IF an edit targets the actor, their own groups, privileged or execution-agent subjects, or attempts to delegate administrative authority THEN the bridge SHALL reject it without mutation.
4. IF the displayed generation is stale or the actor loses authority before commit THEN the bridge SHALL reject the edit and require refresh. IF publication fails THEN it SHALL NOT report success or authorize from divergent copies.
5. WHEN an edit succeeds THEN subsequent decisions SHALL use the published generation without a new login and distinguish removal of a direct assignment from loss of all effective access.

### 6. admin-surface

**User story:** As an administrator, I want to see what access permits and where it comes from so I can predict the effect of an edit.

**Acceptance criteria**

1. WHEN an authorized administrator selects a subject THEN both interfaces SHALL use the existing Svelte/Vite json-render catalog and registry to render the admin surface by purpose declared in the sealed plugin schema. The surface SHALL show affected methods, protection, direct grants, inherited sources and effective access without implying that a grant guarantees execution.
2. WHEN removal leaves an inherited permission THEN the interface SHALL explain why access remains before confirmation and show the authoritative result after publication.
3. IF a subject is read-only, the viewer is unauthorized or a change conflicts or fails THEN the interface SHALL prevent unsupported edits, show only permitted information and never present an optimistic change as committed.

## Commands

Manual references from the repository root for later authorized verification, not Phase 0 execution:

```sh
scripts/branch-policy.sh
sudo -n sv status opdbus-grants op-grpc-bridge
sudo -n cmp /etc/opdbus/capability-grants.json /dev/shm/opdbus/capability-grants.json
sudo -n sh deploy/runit/op-grpc-bridge/check
```

## Project structure

`crates/op-plugins/src/state_plugins/` owns declarations. `crates/op-grpc-bridge/src/` owns admission, grant publication, task elevation and grant administration, with colocated Rust tests. `deploy/runit/` owns service checks. The browser and XFCE are consumers, not policy sources. This Kiro directory owns the V1 scope.

## Code style

Use existing Rust `snake_case` names and explicit failure conditions. Example from `grant_admin.rs`:

```rust
fn privileged(group: &str) -> bool {
    matches!(group, "$ROOT" | "$SUPERADMIN")
}
```

## Testing strategy

For later verification, use Rust unit cases for malformed policy, inheritance, deadlines and replay; integration cases for interrupted publication, concurrent edits and revocation between approval and execution. Compare the same allowed and denied operations in browser-only and XFCE sessions. Check that denials produce no effect and Snowball contains no sensitive inputs.

## Boundaries

- **Always:** Keep one application authority, fail closed and preserve existing seal and publication checks.
- **Ask first:** Changes to identity, grant format, protected-action scope or native host policy require owner approval.
- **Never:** Duplicate application authorization in polkit, clients or generated metadata. Dot owns MCP; no MCP changes here.

## Deferred scope

- Membership and resource-binding administration remain with their current owners; V1 edits direct assignments only.
- Bulk delegation and long-lived approvals are excluded to keep each change explicit and reviewable.

## Open question

Should every grant edit require fresh PAM step-up in addition to direct administrator admission? Resolve before enabling mutation; this document does not authorize a bypass.
