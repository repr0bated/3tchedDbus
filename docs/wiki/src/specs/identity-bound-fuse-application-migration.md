# Requirements — Identity-bound FUSE Application Migration

Spec `identity-bound-fuse-application-migration`, source `.kiro/specs/identity-bound-fuse-application-migration/` (design.md, requirements.md, tasks.md).

**Status:** SPECIFICATION ONLY. This document authorizes no implementation, identity/grant/key change, mutating operation, build, test, reseal, deploy, or service restart. Revision 2 addressed the architecture correction + 9 findings; revision 3 removed recovery/correlation scope (NG10); revision 4 renamed the spec and applied six review fixes plus three small corrections; revision 5 sequences clean-cutover removal and build before deployment, with acceptance tests and verification deferred until after deployment and explicit owner request.

## Introduction

Spec id: `identity-bound-fuse-application-migration`
Backend repo: `/srv/git/odbus-verified` (this repo)
UI repo: `/srv/git/3tched.com` (github.com/repr0bated/3tched.com; not in this repo)

Related prior specs/signals: `docs/specs/od-100-model-selection/*` (model selection),
OD-90 (chat_response / canvas), OD-46/OD-47 (mode isolation is not yet an execution
boundary). This spec depends on OD-100 selection and extends OD-90's canvas commit into
a full generate→commit→render→act workflow.

Revision history: rev 2 incorporated the owner architecture correction (the threetched
seal→type→D-Bus→FUSE→binary-execution mechanism is ESTABLISHED, not missing) and nine
findings; rev 3 removed recovery scope (NG10); rev 4 renamed the spec and applied six
review fixes (R13 positive-root-execution, R8/responder input delivery, ingress routing,
FUSE handle-lifecycle R20/T19, T17 definition) plus three corrections (R18 heading,
WebSocket generation label, T0 stale ref); rev 5 requires the clean cutover in the
pre-deployment build and defers all acceptance tests/verification until after deployment and
explicit owner request (R19.6). See `design.md §0` for the revision log; the
finding→requirement/design/task map is at the end of this file (§7).

---

## Design sections

- 1. Preload manifest (corrected — finding 9)
- 2. Current architecture (as-is, with evidence)
- 3. Proposed architecture (to-be)
- 4. Cutover, obsolete-path removal, dependency graph (R17/R19)
- 6. Design self-check (agent-self-evaluation)

