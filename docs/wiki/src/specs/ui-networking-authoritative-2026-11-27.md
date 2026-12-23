# Requirements — `ui-networking-authoritative-2026-11-27`

Spec `ui-networking-authoritative-2026-11-27`, source `.kiro/specs/ui-networking-authoritative-2026-11-27/` (PROVENANCE.md, design.md, requirements.md, tasks.md).

**Status:** **AUTHORITATIVE**, owner direction recorded 2026-11-27.

## Introduction

This spec is the authority for browser delivery to an identity container. It supersedes the proposed `identity-aware-mux`, `browser-door-dispatch`, `openflow-browser-route`, and `browser-lungs-handoff` delivery designs where they disagree with this document.

## Design sections

- The model
- Technology and component ownership
- Trust boundaries and threat model
- D1. Public contract: keep `:8080`
- D2. The SNI label carries the session_id
- D3. Lungs is the identity delivery channel
- D4. Localhost stays literally in the data path
- D5. Schema and calls remain first-person
- D6. Why there is no container network route
- D7. Lifecycle and failure behavior
- D8. Deployment boundary
- Implementation conventions
- Verification strategy
- Commands and approval gates
- Rollout and rollback

## Tasks: 4 of 9 done

Open tasks (first line of each, up to 20):

- **Task 4 — Replace dynamic browser selection with one raw `:8080` ingress**
- **Task 5 — Push browser fds over the identity's lungs D-Bus connection**
- **Task 6 — Replace the framed container browser relay with a local raw splice**
- **Task 8 — Complete focused coverage, then perform the owner-approved live proof**
- **Task 9 — Remove the superseded browser delivery only after live proof**

