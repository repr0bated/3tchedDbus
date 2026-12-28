# Old Orchestration Features, Carried by Zerolang — V1

Status: approved by the owner on 2026-12-28. Built so far: the cut-off for a failing agent, its floor and its facts (part of OF1).

Annex to [requirements A11](requirements.md). The owner asked on 2026-12-28: "make sure that the orchestration includes all of the old code features" and "try to integrate old features with zerolang".

## The rule

Every old feature is split into the part that **decides** and the part that **does or protects**.

- What decides goes into a Zerolang routine: an agent's step, the lead choice, or the chatbot's plan. There it is measured and improves. The old fixed number becomes the first version's value.
- What does or protects stays in the host: text, calls, grants, limits, records.
- No old scheduler, pool or registry comes back beside the agents. The buffers and actions of design §1.5 stay as they are; the host fills more rows in the facts table.

Read from source on 2026-12-28. "Deleted" means removed in `88c8f033`, 2026-09-19.

## Features that become decisions

| Old feature, and where | What Zerolang decides | What the host gives and guards |
|---|---|---|
| **Ways of working together:** in turn, side by side, first good answer wins, pipeline, voting with a threshold, all must agree (`coordinator.rs`, deleted) | Which way suits this request, whom to ask, when enough answers are in | Facts: replies as typed codes, votes, cost. Asks stay within the shared limits. A vote or agreement is never a permission |
| **Cut-off for a failing agent:** open after 5 failures, try again after 60 s (`grpc_pool.rs`) | Whether to ask it, wait, or ask another; when to try it again | Facts: failures in a row, seconds since the last (`FACT_FLAG_MEASURED`). Floor: at 5 it rests 60 s, then gets one trial request at a time until one succeeds (`StepProgress::takes_requests`) |
| **Retry:** 3 tries, growing delay from 100 ms, per-error advice (`grpc_pool.rs`, `error.rs`) | Whether and when to try again, by `wait` | Facts: error code, whether it may be repeated, tries so far. Never offered when the outcome is unknown |
| **Health checks:** healthy, degraded, unhealthy, unknown (`grpc_pool.rs`, `dbus_orchestrator.rs`, deleted) | What to do about a degraded agent or role container | Facts from results already recorded. Nothing polls; no results means unknown |
| **At most 10 requests at once for one agent, batches** (`grpc_pool.rs`) | What to send together and what to hold back | Free slots in the facts; the limits of R6.2 |
| **Agents ready before they are needed:** rust, backend, thinking, memory, context (`run_on_connection`) | What to `study` ahead, from what sessions usually ask for | An agent is a record, so nothing has to be started. Only its notes and pieces are made ready |
| **Order of importance:** high, normal, low; best agent for a capability; prefer, exclude (`agent_registry.rs`, `capability_resolver.rs` in `op-cache`) | The lead and the order, by the lead choice | The host drops excluded and unfit ones. Prefer and importance are row values |
| **Which way to run a request:** direct, workstack, with a skill, several agents, workflow (`executor.rs`, `orchestrated_executor.rs`, deleted; threshold of 2 agents in `op-cache/orchestrator.rs`) | Answer, `call`, `ask`, or `run` | The actions of §1.5 |
| **Phases, dependencies, continue on failure** (`workstack_executor.rs`) | Which ready phase goes next; whether to go on after a failure | Dependencies checked by the host; a phase that needs a failed one is not offered |
| **Branches:** go to a step on success or failure; conditions (`workflows.rs`, deleted; `op-workflows`) | Which offered branch to take | Conditions evaluated on typed results. An unknown condition is an error, not a yes |
| **Undo on failure** (`workstack_executor.rs`) | Whether to propose the undo | A new, separately admitted operation. Never automatic, and never after an unknown outcome |
| **Skills:** seven of them, with importance (`skills.rs`) | Which to use for this request, by handle | Their text becomes seed pieces. See the rules below |
| **Rules a skill carries:** argument required or forbidden, before, after, at most n times, ask first (`skills.rs`) | How to keep within them | Checked by the host on every action, whatever the step chose |
| **Learning sequences:** 3 uses in 24 h, 2 to 10 agents (`pattern_tracker.rs`, `workflow_tracker.rs`) | When a sequence is worth keeping, and proposes it by `improve` | Counts in the facts. It becomes a step version or a workflow draft through the gate, and gains no rights |
| **Kept results of steps, with an expiry** (`workflow_cache.rs`, `workstack_cache.rs`, `op-workflows`) | Whether a kept result is good enough or the read is done again | Offered only for reads, under R1.6, and never of sealed state |
| **Requests started by events** (`agent_runs.rs`, not linked): an event, an allowed list of actions, 64 waiting, 2 at once | Whether an event is worth work now, later or not at all | A native event or timer becomes a message (R6.7). The allowed list becomes the operations offered. The nightly design review is one of these |
| **Step-by-step thinking** (`sequential_thinking.rs`) | How many `think` steps, and when to stop | One typed question for each |
| **Test first: red, green, refactor; five-part code review** (`tdd_orchestrator.rs`, `code_review_orchestrator.rs`) | The order, and when to go round again | Kept as workflow seeds. Tests run only when the owner's policy allows |
| **Memory: short-lived, lasting, shared, tags, forget** (`memory.rs`) and **saved context** (`context_manager.rs`) | What to fetch and what to propose keeping | The existing memory methods, in the caller's scope. Forgetting is only for the user to ask |
| **Catching a claim that nothing backs** (`anti_hallucination.rs`, deleted) | Ask again, call the operation, or say it was not done | The host marks an answer that claims an effect without a receipt. No list of forbidden words |

## Features that stay in the host

| Old feature | Now |
|---|---|
| Verified scope, cross-owner control, events for progress | R3, R5, R11 |
| Variables and filling them in, typed context | Typed bindings between nodes, R13, R15 |
| Error codes with their meaning | One set of codes, sent to the step as numbers. The old list is the starting set |
| Workflow history | The core ledger, R4 |
| Parent and trace links, counts, success rate, time | The tracker, R5; also facts for the step |
| Agents made from markdown files | Seed pieces and composing from the component, A3, R8 |
| Input checks, path rules, resource limits, risk levels (`security/`) | Admission, the role's grants and the job container. A profile can narrow, never widen |
| Plan of a command before it runs (`execution_plan.rs`) | Delegation, R2 |
| Keeping one pipeline on one processor group (NUMA, `workflow_executor.rs`) | Host placement only. A step cannot see or choose processors |
| Agent limits, restart rules | Role containers and leases; an agent has no process to restart |

## Not brought back

| Old feature | Why |
|---|---|
| Guessing the intent from word patterns and running a tool directly (`intent_executor.rs`) | Ran effects on a guess. Jev and the lead choice do this now |
| The model-to-tool loop with direct tool access (`tool_orchestrator.rs`) | Went around admission |
| Ports 50051 to 50060, one process for each agent, D-Bus start and stop of agents | Agents are records in role containers |
| The switched-off `mem0` wrapper | Python, and replaced by the memory methods |
| The SQLite files behind the old caches and trackers | Cozo only |

## Rules for the new facts

1. Every new fact is a number, code or handle. A fact the host does not have is marked unknown; it is never sent as zero.
2. A host floor holds whatever the step says. Improvement can make a decision stricter than the floor, never looser.
3. The first version gives the old value wherever one existed, so the old behaviour is where learning starts.
4. A skill's text goes to the model as quoted expertise. Its input and output changes are applied by the host only where the sealed schema allows the value.
5. Every row above has at least one case in the public or hidden tests, so a new version cannot lose a feature unnoticed.

## Build order

| Task | What | With |
|---|---|---|
| OF1 | Error codes, failures in a row, health and free slots as facts; the floor for failing agents | TA5, TA6 |
| OF2 | Ways of working together, phases, branches and retries in the first step version | TA6 |
| OF3 | Skills and their rules; the test-first and review workflows as seeds | TA4, T1, T2 |
| OF4 | Sequences, kept results, notes made ready ahead | TA7 |
| OF5 | Events and timers as messages; the nightly design review moves to it | TA5, A10 |
| OF6 | Remove each old file once its row has a case and no caller is left | after OF1 to OF5 |

## Success criteria

1. Every row has code, a case and a named place, or stands under "Not brought back".
2. An agent that fails five times in a row gets no more than one trial request at a time.
3. No operation with an unknown outcome is repeated by any version.
4. With the first version in use, a request handled the old way gives the same order of work.
5. No old scheduler, pool or registry is linked beside the agent controller.
