# Requirements — Unified authorization — V1

**Status:** Requirements for review. [Phase 0 map](capability-map.md) approved. No implementation or deployment authority.

## Objective

A human signs in once and gets the same access in a browser alone or through XFCE. The bridge decides whether an operation is allowed. An administrator can explain why, change a direct assignment and see the result without a new login. PAM verifies knowledge of each participant's own password, not human presence; it never creates permission.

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

1. WHEN each participant confirms THEN that person SHALL be logged in and verified in their own live mounted-browser interaction, explicitly confirm the action and verify their own password through PAM against the account mapped to their verified human identity. The bridge SHALL reject caller-selected usernames, root or shared credentials and fallback authentication.
2. IF a mapping is absent or ambiguous, PAM fails, times out or is unavailable, or anyone cancels THEN the bridge SHALL issue no ticket and execute no effect. Services, agents, chat, nested, delegated, checkpointed and replayed requests SHALL NOT supply a human confirmation.
3. WHEN a human requests ROOT authority THEN the bridge SHALL require two distinct authorized humans total: the requester and one independent approver. Both SHALL explicitly confirm the same exact action, target, scope, plugin, method and arguments under separate verified identities. Another tab, account or login of the same person SHALL NOT count. IF independence or either participant's current authority cannot be established THEN the bridge SHALL deny.
4. WHEN a participant confirms THEN the bridge SHALL bind that consent to the verified participant, original requester principal and exact immutable request. The participants' logins need not overlap. An interaction interrupted before confirmation SHALL NOT count. After confirming, either participant, including the requester, MAY log out or disconnect without losing consent or extending either deadline.
   - WHEN the first human successfully confirms a ROOT request THEN the bridge SHALL start a non-extendable 180-second pending window. The second human SHALL complete confirmation strictly before that deadline. IF the deadline is reached first THEN the bridge SHALL discard both confirmations, issue no ticket and require both humans to start again.
   - WHEN all required confirmations succeed THEN the bridge SHALL issue a separate single-use ticket expiring 60 seconds after issuance, consumable only once for the original request before its effect, even under concurrent attempts. Consent SHALL NOT revive a dead session, issue login credentials or transfer authority.
   - IF manual redemption is needed THEN only the verified requester in a live mounted browser SHALL be able to resume the original request, re-authenticating after logout. No approver, agent, unrelated browser or arbitrary process SHALL redeem it. A mismatched request SHALL NOT execute or spend the ticket.
5. WHILE approval is pending and through execution the bridge SHALL recheck each participant's identity and current authority, including distinctness for ROOT, not continuous login. IF identity or required authority is revoked or unverifiable, a participant's container or the bridge restarts, the applicable deadline is reached or policy no longer permits the action THEN the bridge SHALL invalidate pending confirmations and outstanding approval before execution. Ordinary logout alone is not revocation.
6. WHILE OD-119 applies, Malkovich SHALL remain the sole standing `$ROOT`. Two confirmations SHALL NOT mint a role, grant membership, enable self-elevation or bypass current grants. IF no authorized human ROOT path exists THEN the bridge SHALL deny the request.
7. WHERE a native Linux resource requires polkit THEN the system SHALL respect that native check without maintaining parallel application rules. Native approval SHALL NOT replace bridge authorization or PAM; a required native check that fails or remains unresolved SHALL block the effect.

### 5. grant-administration

**User story:** As a SUPERADMIN human, I want to change a specific direct grant without accidentally changing membership or escalating privileges.

**Acceptance criteria**

1. WHEN grants are inspected or changed THEN the bridge SHALL require a direct live `$SUPERADMIN` human with the required elevation read and authorization capabilities. Standing `$ROOT` is not a human administration channel. The two-human requirement applies to exercising ROOT authority, not ordinary non-ROOT edits.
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

For later verification, cover malformed policy, inheritance, interrupted publication and concurrent edits. Compare browser-only and XFCE outcomes. Reject missing mappings, supplied usernames, root or shared passwords, one-person ROOT attempts across logins, agent approval, changed scope and redemption by an approver, agent, arbitrary process or unrelated browser. Denials must leave no effect or membership change and Snowball must contain no sensitive inputs.

Count no interrupted, incomplete confirmation. Accept non-overlapping logins, either participant disconnecting or logging out after confirmation, and the re-authenticated requester resuming only the original request. Verify neither clock resets. Reject dead-session use, actual revocation of either person's authority before execution, restart and concurrent replay.

For otherwise valid requests, accept the second confirmation just before 180 seconds from the first success; reject at or after 180 seconds, including after retries, and require two fresh confirmations. Independently accept a first spend just before 60 seconds from ticket issuance, even past the original pending deadline; reject at or after 60 seconds and reject all replays.

## Boundaries

- **Always:** Keep one application authority, fail closed and preserve existing seal and publication checks.
- **Ask first:** Changes to identity, grant format, protected-action scope or native host policy require owner approval.
- **Never:** Duplicate application authorization in polkit, clients or generated metadata. Dot owns MCP; no MCP changes here.

## Deferred scope

- Membership and resource-binding administration remain with their current owners; V1 edits direct assignments only.
- Bulk delegation and long-lived approvals are excluded to keep each change explicit and reviewable.

## Open questions

- Should human ROOT requests use per-action approval only? This proposal does not authorize temporary ROOT membership. Unsupported paths remain denied.
- Which ordinary non-ROOT grant edits, if any, require fresh PAM verification beyond direct administrator admission? Resolve before enabling mutation; no bypass is authorized.
