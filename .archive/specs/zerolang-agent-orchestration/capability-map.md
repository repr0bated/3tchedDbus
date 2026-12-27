# Capability map — Zerolang agent orchestration — V1

**Status:** proposed. Phase 0. No implementation authority.

This document is a capability map only. It is not a requirements spec, a design, a task list, or authorization to implement, seal, grant, provision, restart, or change live identity. Module specs wait for owner approval of this map. Until that approval, do not write `requirements.md`, `design.md`, `tasks.md`, or code for these modules.

## Spec homes

| Repo | Path | Owns |
|---|---|---|
| 3tchedDbus (Malkovich control plane) | `/srv/git/3tchedDbus/.kiro/specs/zerolang-agent-orchestration/` | Canonical map. Modules `agent-identity`, `zerolang-runtime`, `agent-orchestration`. |
| 3tched.com (UI) | `/srv/git/3tched.com/.kiro/specs/zerolang-agent-orchestration/` | Pointer to this map. Module `orchestration-ui` only. Same module ids. |

After approval, each module spec is named by its module id and stays in the repo that owns that module. This map remains the index.

## Why Phase 0

The request bundles four independently testable capabilities: give each orchestrated agent a real identity; admit zerolang as sealed operations under that identity; coordinate agent work attributed to those identities; and observe agents, identities, and runs in the UI. Each can be specified and verified on its own. Getting the boundaries wrong is expensive; this map is the review gate.

## What zerolang is

Zerolang is Vercel Labs’ machine-code toolchain: [https://github.com/vercel-labs/zerolang](https://github.com/vercel-labs/zerolang) and [https://zerolang.ai](https://zerolang.ai). Agents author hex bytes. The `zero` CLI verifies and runs those bytes. Installed binary: `/home/jeremy/.zerolang/bin/zero`, version 0.18.2. Official skills installed: `zerolang`, `zerolang-apps`, `zerolang-xplat`.

Zerolang is a toolchain. It is not a programming language, and it is not an orchestrator. This initiative uses zerolang as an admitted execution surface for agents. Coordination of agents stays with the existing Workflows and Workstacks.

Verified runtime facts this map must not contradict:

- [https://zerolang.ai/docs/runtime](https://zerolang.ai/docs/runtime): "A zerolang executable invoked directly on a desktop or server runs with the caller's normal OS privileges and is not sandboxed." `guest-exec` is the evaluation/testing boundary: namespaces including `NEWNET`, empty root / Landlock, seccomp-bpf, W^X, ptrace.
- [https://github.com/vercel-labs/zerolang](https://github.com/vercel-labs/zerolang) README Safety: run untrusted candidates only inside a disposable, network-free guest with external limits, and never expose credentials, production data, or host infrastructure to them.
- `/srv/git/3tchedDbus/.kiro/specs/subsidiary-container/requirements.md` owner correction 2026-11-23: a subsidiary is provisioned with guest root and both `3tchedFS` and `threetchedFS`. It has the full sealed backend method/capability set, including execution and mutations, within its own space.

A subsidiary-style agent identity container therefore holds credentials, identity secrets, and both mounts. It is not a disposable, network-free guest. Candidate bytes must not run there.

The stale graph-era `zero` skill (`zero.graph` / `.0`) is not current zerolang. ZeroClaw / `threetched` is a different product. Never patch `threetched`.

## Current identity and chat (facts this map must not contradict)

The container is the identity. Orchestrated agents today have catalog labels (`agent_type`, `recipe_id`, `execution_role_id`) and no credentials. Recipes are credential-free.

Chat today: 3tched.com posts a conversation UUID to `/api/chat` → `chat_sdk.Turn` → ZeroClaw gateway as the container identity. The browser must not send identity headers or mint credentials. UI is Svelte / json-render.

Control plane is Malkovich. Calls go through identity-bound FUSE. `3tchedFS` and `threetched` stay separate mounts. D-Bus / plugin schema is the only backend control plane. No second orchestrator, no `ToolLoopAgent` as a parallel tool loop, no new MCP except the existing per-identity ZeroClaw exception.

## Modules

| Module id | Responsibility | Depends on |
|---|---|---|
| `agent-identity` | Give each orchestrated agent a real identity distinct from catalog labels, without copying the user's or container's SID1/OIA1. Preserve decoy mint, sled, FUSE, grants. V1 MAY pre-provision a bounded pool of unused agent identities so an agent call can consume a ready identity instead of minting/provisioning on the hot path. Default proposed size: 10. After consume, replace the used slot so the pool returns to the target size. Replacement is identity-subsystem work, never client minting. | — |
| `zerolang-runtime` | Admit zerolang author/verify/test/run as sealed operations. Attribute admission, grants, tracker, and receipts to the calling agent's identity. Execute candidate bytes only in a disposable, network-free guest that has no credentials, no SID1/OIA1, no agent identity secrets, and neither `3tchedFS` nor `threetched` mounts. Never run candidate bytes inside the agent identity container, and never invoke a packed zerolang executable directly in that container or on the host. Use installed `zero` 0.18.2. Isolated guest execution remains mandatory. The byte sandbox is part of this module, not a separate identity. | `agent-identity` |
| `agent-orchestration` | Coordinate agents for work. Each run is attributed to that agent's identity. Extend existing Workflows/Workstacks/recipes; do not add a second scheduler. | `agent-identity` |
| `orchestration-ui` | 3tched.com surfaces to observe agents, identities, and runs. Svelte/json-render only. No credential minting. | `agent-orchestration`, `agent-identity` |

Build order: `agent-identity` → `zerolang-runtime`, `agent-orchestration` → `orchestration-ui`

`zerolang-runtime` and `agent-orchestration` may be specified in parallel after `agent-identity`. `orchestration-ui` waits on both remaining backend modules because it observes identities and runs.

Interfaces live at module boundaries. The contract between modules belongs in the provider module’s spec after this map is approved.

## Relationship to existing specs

Extend these specs. Do not duplicate them.

| Existing spec | Status (as recorded) | Relationship |
|---|---|---|
| `agent-orchestration-center` | In progress. Owner-authorized orchestration implementation, 2026-11-19. | Extend Workflows, Workstacks, recipes, execution roles, Runtime admission, receipts, and tracker. Do not start a second scheduler or a second agent catalog. |
| `zeroclaw-gateway-chat` | Accepted. | Chat still reaches providers through the ZeroClaw / `threetched` gateway as the container identity. Keep the existing per-identity MCP exception. Do not add another MCP. |
| `container-chat` | Draft. | Container chat and the rule that the container is the identity stay. This initiative adds agent identities for orchestrated agents; it does not replace the user’s container identity for chat. |
| `unified-authorization` | Phase 0 map approved; requirements for review. | Preserve sealed capabilities, grants, and bridge authorization. Agent identity does not invent a parallel policy. |
| `registration-wg-identity` | Owner approved independent-entropy direction; design review pending. | Preserve decoy mint, SID1/OIA1 issuance, sled, and WireGuard identity contracts. Agent identities must not copy the user’s or container’s SID1/OIA1. |
| `subsidiary-container` | Owner-authorized implementation, incomplete. | Default vehicle for an agent identity, unless the owner chooses otherwise. A subsidiary has guest root, both `3tchedFS` and `threetchedFS`, and the full sealed backend method/capability set, including execution and mutations, within its own space. That vessel is the identity. It is not the untrusted-byte sandbox. See assumptions and the map-level isolation boundary. |

### Supersede clauses (explicit; not a silent rewrite)

`agent-orchestration-center` is in progress. This map does not rewrite that spec in place.

Current `agent-orchestration-center` terms and R2.6:

- **Agent definition/persona:** reusable behavior, knowledge, examples and declared capability needs; **not an identity or container**.
- **R2.6:** WHEN two personas use the same authorized execution role, THE center SHALL permit reuse of the existing executor/container; it SHALL NOT require a new identity or container per persona or run.

The owner now requires **each agent to have an identity**. That is a new requirement. After this map is approved, module specs for `agent-identity` and `agent-orchestration` must state, in those specs:

1. Catalog labels (`agent_type`, `recipe_id`, `execution_role_id`) and credential-free recipes remain labels and data. They are not identities.
2. A persona remains reusable behavior. A persona is still not an identity.
3. Each **orchestrated agent** that runs work receives a real identity, distinct from those labels, and distinct from the user’s or container’s SID1/OIA1.
4. R2.6’s “SHALL NOT require a new identity or container per persona or run” is superseded **for orchestrated agents** by the new per-agent identity requirement. Reuse of one executor identity across personas is no longer the V1 rule for this initiative.
5. `agent-orchestration-center` itself is updated only by an owner-approved delta after this map, not by editing R2.6 as if it had always said the new rule.

Until that delta is approved, `agent-orchestration-center` remains the in-progress orchestration spec, and this map remains proposed.

## Proposed identity pool (owner interjection, 2026-12-27; not approved)

Owner proposal: “maybe queue up 10 agent identities to consume and replace used ones to speed up the agent calling?”

This is a proposal, not an approved decision. It does not authorize minting, provisioning, or a pool implementation.

If the owner later confirms a pool, V1 MAY pre-provision a bounded pool of unused agent identities so an agent call can consume a ready identity instead of minting or provisioning on the hot path. Default proposed size: **10**. After a slot is consumed, replace that used slot so the pool returns to the target size. Replacement is identity-subsystem work. Clients, recipes, the browser, and the UI never mint.

How a pooled identity is used after consume is an open design fork. See open question 11. Do not treat one-shot consume, lease-and-return, or stable-identity-plus-cold-start as settled.

If identity = container, a pool of 10 still means 10 identity containers. That does not put candidate bytes in those containers. Pooled identity containers remain identity vessels with their own mounts and secrets. Candidate bytes still execute only in the disposable, network-free guest owned by `zerolang-runtime`.

## Map-level boundary: identity vessel vs byte sandbox

Closed at map level. This is not an unresolved fork.

The agent's own subsidiary-style container is the identity vessel. It is not the untrusted-byte sandbox. A subsidiary is provisioned with guest root and both `3tchedFS` and `threetchedFS`, and it has the full sealed backend method/capability set, including execution and mutations, within its own space. Direct invocation of a packed zerolang executable is not sandboxed. Untrusted candidates run only inside a disposable, network-free guest with no credentials, no SID1/OIA1, no agent identity secrets, and neither agent mount.

Never run candidate bytes inside the agent identity container. Never invoke a packed zerolang executable directly in that container or on the host. The disposable guest is not an identity and is not a substitute for agent identity. The byte sandbox stays inside `zerolang-runtime`. Do not add a fifth module for it.

Remaining open detail, if any: whether the disposable guest is `guest-exec`/emulator launched from a sealed method, or another equally isolated guest. Host-unsandboxed execution and execution inside the identity container stay forbidden either way. See open question 7.

## Assumptions

Correct these before module specs if they are wrong.

1. Each agent identity is a subsidiary-style container identity unless the owner chooses otherwise, because the container is the identity.
2. Agent identities are minted through the existing decoy / registration path. Callers, recipes, the browser, and the UI do not mint credentials.
3. An agent identity is not a copy of the user’s SID1/OIA1 and not a copy of the parent container’s SID1/OIA1.
4. Existing sled, identity-bound FUSE, grants, tracker, and receipt rules apply to agent identities the same way they apply to other container identities.
5. Helper job containers, if still used, remain job-only and are not identities and never receive identity secrets. An agent identity is not a helper job container.
6. Admission, authorization, and receipts for zerolang work are attributed to the calling agent's identity.
7. Candidate bytes execute only in a disposable, network-free guest with no credentials and no agent mounts. The agent identity container is not that guest.
8. Workflows and Workstacks remain the two native coordination systems. This initiative attributes their agent runs to agent identities; it does not add a third scheduler.
9. Chat continues to post a conversation UUID to `/api/chat`. The browser still does not send identity headers or mint credentials.
10. 3tched.com owns observation UI only. Backend control stays on Malkovich through D-Bus / plugin schema and identity-bound FUSE.
11. `3tchedFS` and `threetched` stay separate. `threetched` is never patched.
12. Pre-provisioning, if confirmed, exists to hide mint/provision latency. It does not share the user's or container's SID1/OIA1.
13. A consumed identity remains attributable: receipts name that agent identity, the requestor, and the run.
14. Pool size 10 is a proposal pending owner confirmation.
15. If identity = container, a pool of 10 implies 10 pre-provisioned agent containers unless the owner chooses a lighter identity class. That does not put candidate bytes in those containers.

## Open questions that block module specs

These must be answered, or explicitly deferred by the owner, before module `requirements.md` files are written.

1. **Identity vehicle.** Confirm that each agent identity is a subsidiary-style container, or name the alternative the owner chooses. “The container is the identity” makes a non-container identity a spec-blocking choice.
2. **Cardinality and lifetime.** Is there one identity per agent definition, per concurrent run, or per durable agent instance? When is an agent identity created, reused, suspended, and retired? This interacts with the proposed identity pool (question 11).
3. **Parent and grants.** Which container is the parent of an agent identity? Which grants may an agent identity hold, and who approves them? How does this interact with `unified-authorization`?
4. **R2.6 delta.** Confirm the supersede wording above, and whether `agent-orchestration-center` is patched by a delta spec or only referenced until that workstream’s owner accepts the change.
5. **Execution role vs agent identity.** After each agent has an identity, what remains of `execution_role_id`? Does the agent identity become the executor, or does a role still bind a separate executor?
6. **Zerolang admission surface.** Which sealed plugin owns `zero` author/verify/test/run? Confirm that `zero mcp` is out of V1 because MCP stays retired except the existing per-identity ZeroClaw exception.
7. **Disposable guest mechanism.** Closed at map level: the agent's own subsidiary-style container is the identity vessel, not the untrusted-byte sandbox. Remaining open detail: whether the disposable guest is `guest-exec`/emulator launched from a sealed method, or another equally isolated guest. Host-unsandboxed execution and execution inside the identity container stay forbidden either way.
8. **`zero` 0.18.2 placement.** Where does installed `zero` 0.18.2 run for author/verify/test admission, given that candidate-byte execution is only in the disposable guest and never in the agent identity container or unsandboxed on the host?
9. **UI ownership split.** Confirm 3tched.com implements only `orchestration-ui`, and that `agent-orchestration-center`’s “user owns the KiroWeen UI” split still holds for this initiative.
10. **Chat attribution.** When chat submits work, which identity is the requestor, which identity is the orchestrated agent, and how does the UI show both without the browser sending identity headers?
11. **Identity pool design fork.** Owner proposal, not approved: queue unused agent identities, consume one on an agent call, replace the used slot. Default proposed size 10. Which of these is V1?
    - Pool identities are one-shot per run (consume, retire, mint replacement), OR
    - Pool identities are leased and returned after the run, OR
    - Each agent/recipe keeps a stable identity and the pool only covers first-time/cold starts.
    Also confirm whether the pool exists at all, and whether size 10 stands.

## Out of scope for V1

- Writing module requirements, design, or tasks before the owner approves this map.
- Implementing, sealing, granting, provisioning, restarting, or mutating live identity.
- Treating zerolang as a programming language or as the orchestrator.
- Using the stale graph-era `zero` skill (`zero.graph` / `.0`).
- Patching ZeroClaw / `threetched`.
- A second orchestrator, a second scheduler, or `ToolLoopAgent` as a parallel tool loop.
- New MCP, except the existing per-identity ZeroClaw exception already accepted in `zeroclaw-gateway-chat`.
- Browser identity headers, browser-minted credentials, or UI credential minting.
- Copying the user’s or container’s SID1/OIA1 onto an agent.
- Host-unsandboxed execution of untrusted zerolang bytes.
- Running candidate zerolang bytes in the agent identity container.
- Invoking a packed zerolang executable directly in the agent identity container or on the host.
- Giving the byte sandbox credentials, agent mounts, or network.
- Treating the disposable guest as an identity or as a substitute for agent identity.
- Adding a fifth module for the byte sandbox. The sandbox is part of `zerolang-runtime`.
- Replacing `3tchedFS` or merging it with `threetched`.
- A new backend control plane besides D-Bus / plugin schema.
- Silent rewrite of in-progress `agent-orchestration-center` R2.6 or of “persona is not an identity.”
- React / JSX / Next.js UI, or any renderer other than Svelte / json-render for `orchestration-ui`.
- Zerolang hot-loop replacement inside host C/Rust services, wasm browser execution, and `zero mcp` as a product surface.
- Unless the owner confirms otherwise: unbounded identity pools, sharing one pooled identity across concurrent runs, and copying user credentials into the pool.
- Treating the 2026-12-27 pool proposal, size 10, or any of the three pool design forks as an approved requirement.

## Gate

The owner reviews module boundaries, dependency direction, build order, the R2.6 supersede clause, the identity-pool proposal, the identity-vessel vs byte-sandbox boundary, and the open questions. After approval, write module specs in build order. This map grants no implementation authority. Owner approval of this map is still required before any module spec.
