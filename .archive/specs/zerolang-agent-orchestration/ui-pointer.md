# Capability map — Zerolang agent orchestration — V1 (UI pointer)

**Status:** proposed. Phase 0. No implementation authority.

This file is a pointer. The canonical map is:

`/srv/git/3tchedDbus/.kiro/specs/zerolang-agent-orchestration/capability-map.md`

This document is not a requirements spec. Module specs wait for owner approval of the canonical map. Do not write `requirements.md`, `design.md`, `tasks.md`, or code from this pointer.

## Spec homes

| Repo | Path | Owns |
|---|---|---|
| 3tchedDbus | `/srv/git/3tchedDbus/.kiro/specs/zerolang-agent-orchestration/` | Canonical map. `agent-identity`, `zerolang-runtime`, `agent-orchestration`. |
| 3tched.com | `/srv/git/3tched.com/.kiro/specs/zerolang-agent-orchestration/` | This pointer. `orchestration-ui` only. |

Same module ids as the canonical map.

## Modules (same ids)

| Module id | Responsibility | Depends on |
|---|---|---|
| `agent-identity` | Backend. See canonical map. Includes the unapproved proposal that V1 MAY pre-provision a bounded pool of unused agent identities (default proposed size 10), consume a ready identity on the hot path, and replace the used slot in the identity subsystem. Clients and this UI never mint. | — |
| `zerolang-runtime` | Backend. See canonical map. Admits zerolang as sealed operations attributed to the calling agent's identity. Candidate bytes execute only in a disposable, network-free guest with no credentials and no agent mounts. The byte sandbox is part of this module, not a fifth module and not an identity. | `agent-identity` |
| `agent-orchestration` | Backend. See canonical map. | `agent-identity` |
| `orchestration-ui` | 3tched.com surfaces to observe agents, identities, and runs. Svelte/json-render only. No credential minting. Observes agent identity and run receipts. Never hosts or sandboxes candidate bytes. | `agent-orchestration`, `agent-identity` |

Build order: `agent-identity` → `zerolang-runtime`, `agent-orchestration` → `orchestration-ui`

This repo owns only `orchestration-ui`. Chat today posts a conversation UUID to `/api/chat`; the browser must not send identity headers or mint credentials. The UI does not mint, lease, or refill the proposed identity pool.

Same split as the canonical map: the UI observes agent identity and run receipts. It never hosts or sandboxes candidate bytes. The agent's subsidiary-style container is the identity vessel, not the untrusted-byte sandbox. Candidate-byte execution belongs to backend `zerolang-runtime` in a disposable, network-free guest. If identity = container, a proposed pool of 10 still means 10 identity containers; that does not put candidate bytes in those containers, and it does not put them in the UI.

The 2026-12-27 owner remark about queueing 10 agent identities is a proposal, not an approved decision. Pool consume/replace, the one-shot vs lease vs cold-start fork, size 10, and the implication of 10 pre-provisioned agent containers if identity = container, live on the canonical map as assumptions and open questions.

Read the canonical map for zerolang scope, existing-spec relationships (including `agent-orchestration-center` R2.6), the identity-pool proposal, the identity-vessel vs byte-sandbox boundary, assumptions, open questions, and V1 out of scope. Status remains proposed / Phase 0 / no implementation authority. Owner approval of the canonical map is still required before any module spec.
