# Agent Orchestration Center — Requirements

## Status and scope

**This is the one specification for agent orchestration** (owner, 2026-12-27: "consolidate. there should be one spec"). It takes in what the Zerolang capability map held; that map is archived at `.archive/specs/zerolang-agent-orchestration/`. [design.md](design.md) says how each requirement is met and [tasks.md](tasks.md) records what is in source and what is left.

**The agent is the thing this specification is about** (owner, 2026-12-27: "should be agent centric, especially when it comes to dynamically creating specialist agents for components"). An agent lasts. It owns a component of the system, knows it, keeps its own state, decides its own next step in Zerolang, and improves that code itself. Requests and events come to agents. Runs, tasks, operations and receipts are the record of what agents did.

Part 1 (A1 to A12) says what agents are and do. Part 2 (R1 to R19) says what they stand on: ingress, delegation, admission, the ledger, the tracker, workflows and checks. Part 3 lists the steps a person still takes and the answers the owner has not given.

Implementation was authorized on 2026-11-19 and is partly in `dev`. Source, tests and deployment are three separate claims, and this document proves none of them. No checks run before deployment; the owner runs tests, and the tasks list the suggested ones. The specification itself changes no live grant, credential, container, seal or service.

**Owner correction — mandatory call ingress:** every caller operation uses its identity-bound FUSE `operations/<plugin>/<method>/call` namespace, including workstack/workflow/agent, inference/judgment, graph management and checkpoint/resume operations. The bridge hosts the upgraded FUSE library with TWO SEPARATE mounts, `3tchedFS`/Our and `threetched`/Binary. Runtime is private callback backing/admission, not an alternative same-process caller API. All later references to Runtime calls/admission mean this private post-FUSE checkpoint path, never permission to bypass FUSE or add a raw client/socket.

**Integration clarifications, 2026-11-19:** deterministic operation-only workflows SHALL NOT require unused inference/Jev groups, grants, routes or model budgets. Optional provider groups are coupled approved data; the actual pinned operation/semantic policy determines which are required. Inference is an external network/cost operation, never a harmless Read merely because state is unchanged. Its actual mounted receiver MUST prove container-owned or explicitly authorized identity-scoped provider/config/key backing; host read-only mirrors cannot execute it. A zero-tool chatbot may submit/read/cancel through its own narrow native admission; final-result readers are not impersonated as the source executor or required to hold provider rights. Final reasoning stays explicitly unverified rather than claiming factual proof.

Private executor/Jev arguments, raw output and their content-derived hashes SHALL NOT enter requestor SHM/projection. Exact content bindings stay in the private native frame/core attempt. A pending `arguments_binding_id` is an opaque non-bearer UUID, never a content hash or authority. Loss of a private original response frame requires `NeedsReview`, not reconstructed receipts, replay or a new inference request. The final getter is its own actual scoped read/checkpoint; original provider completion is not reclassified as agent-final success. See design §4.7 for the canonical declarations still to be made.

## Terms

- **Requestor:** verified human/session or chatbot submitting a scoped request.
- **Chatbot:** conversation role with narrow submission/status/cancellation-request permissions, no native tool execution rights and no direct internet access.
- **Agent:** a lasting worker with an agent ID, the components it owns, its expertise, its state, its step, its history and its measured results. It is a record that works inside a role container, not a container or an identity.
- **Component:** a node of the system graph that an agent can own: a plugin, a crate or a service.
- **Specialist:** an agent that owns at least one component. Code creates it; no person writes it.
- **Expertise:** the pieces an agent is built from, each with its source and digest: the component's schema, source, tests, docs and ledger history, and shared seed pieces.
- **Seed:** a piece or profile from the old fixed agent catalog. Material for agents, not a list of agents.
- **Message:** a request, a reply, an event or a result, delivered to one agent.
- **Step:** the agent's own Zerolang routine. It takes the agent's state, one message and a table of facts, and gives back the new state and a list of actions.
- **Execution role:** which role container an agent works in, and so which grants its operations use.
- **Executor:** actual verified principal, anchored to its existing container identity, authorized under an explicit delegation policy.
- **Role container:** the container of one executor role. It is the identity: its own key, grants and sled. Many agents work in it.
- **Agent ID:** the agent's name, written beside the run ID on every ledger entry for its work. It is a label, never an identity or a permission.
- **Grant:** a capability held by a container identity. An agent has the grants of its role and no others (A8).
- **Goals:** what every agent's step must do: the written intent, the public and hidden test cases, and the measure that says which of two versions is better.
- **Gate:** the fixed code that decides whether a new step version goes into use.
- **Helper job container:** job-only system container, not an identity and never a recipient of identity secrets.
- **Operation:** one effect or read admitted by shared Runtime ExecutionAdmission with a canonical operation ID and durable BridgeCore proof.
- **Run/task/attempt:** the record of work an agent did and its bounded attempts; none replaces a native operation receipt.
- **Workflow:** user-authored, versioned graph of discovered object nodes and typed port connections, managed by WorkflowController.
- **Workstack:** the record of one request: its intent, who asked, which agent leads, which agents were asked, the phases, the evidence and the result. Not a workflow, and not a scheduler.
- **IntentSpec / UtilityPolicy:** typed desired outcome/constraints and scoped owner-approved policy for choosing between several able agents or methods; Jev supplies atomic semantic judgments, code computes what is feasible and the score.

# Part 1 — Agents

## A1 — The agent is the primary object

1. THE center SHALL keep one durable record per agent: agent ID, components it owns, role, expertise with digests, state, step version, measured results, open requests, origin and lifecycle status.
2. WHEN a request finishes, THE agent SHALL remain, with what it learned. No agent SHALL be created for one request and thrown away.
3. WHEN anything is listed, searched, reported or shown, THE center SHALL start from agents and reach their requests, runs and receipts from there.
4. WHILE an agent has no message, IT SHALL cost nothing: no process, worker, model call or timer.
5. THE center SHALL also keep agents that own no component where a role needs them: the control plane (Malkovich) and researchers. They follow the same rules.

## A2 — Every component has one owner

1. THE center SHALL take components from the existing graph of the system: plugins from the sealed catalog, crates and services from the crate graph. It SHALL NOT keep its own list.
2. WHEN a component is in the graph and not retired, IT SHALL have at most one agent as its owner, made when something first needs one (A3.1). A module belongs to the plugin it defines, and otherwise to its crate.
3. WHEN ownership moves, THE center SHALL move it in one commit, so that a component never has two owners.
4. WHEN an agent needs to know whom to ask, THE center SHALL answer from ownership and the graph's own edges: what it depends on, what uses it, what defines it and what runs it.

## A3 — Specialists are created dynamically

1. **Owner, 2026-12-28: agents are added as needed, and share common elements.** WHEN a request first needs a component that has no owner, THE center SHALL create its specialist then, with no person writing or approving it. IT SHALL NOT create specialists ahead of need. The specialist stays, because it learns.
2. WHEN a specialist is created, THE center SHALL compose it in code from the component's sealed schema, source, tests, documentation, graph neighbours and ledger history, with shared seed pieces for its language and domain, using the existing piece library and assembler. It SHALL NOT add a second agent engine or generate persona files.
3. WHEN composing, THE center SHALL store where each piece came from and its digest, and keep the whole within one context budget (R8).
4. WHEN a specialist is created, IT SHALL get an existing role, the common base step and empty state. Creation SHALL NOT make a container, identity, credential, grant, plugin or service.
5. WHEN a specialist gets its first request, IT SHALL first study its component and write notes that point to the source they came from. Creating a specialist SHALL need no model call. WHAT specialists share, namely the base step, the seed expertise, the container and the gate, SHALL be kept once and used by all, and a lesson that helps the others SHALL go into the shared base step (A6.6).
6. WHEN a component changes, THE center SHALL tell its owner, drop the pieces whose source digest changed, and have the agent study those parts again. Its ID, history and results stay.
7. WHEN component text, documentation, ledger history or notes are used, THE center SHALL treat them as data with a source, never as instructions or permission.
8. THE fixed catalog of agents SHALL be seed material (R14). It SHALL NOT be the list of agents that exist.

## A4 — Agents take requests and hand work to each other

1. WHEN a request comes in, THE center SHALL give it to one agent, the lead, which stays responsible for it until it is answered. It SHALL be the owner of the component that the request names or touches; otherwise R9 finds the agent.
2. WHEN a lead needs work on a component it does not own, IT SHALL ask that component's owner. There SHALL be no central queue that ranks tasks and assigns agents.
3. WHEN an agent has messages waiting, IT SHALL handle them one at a time, in the order they came. Where more agents have messages than may run at once, the one with the oldest message goes first.
4. WHEN an agent asks another, THE request SHALL carry its root request, its share of the root's budget, its scope and the evidence wanted back. A request SHALL NOT carry a grant, and the agent that is asked works with its own role's grants only.
5. IF an agent would ask an agent that is already waiting for it higher up the same request, THEN THE host SHALL refuse and say so, so that agents cannot wait on each other in a circle.
6. WHEN an agent replies, THE lead SHALL get the result with receipts (R4), and the reply SHALL count as done only with the evidence the request asked for.
7. WHEN every agent that could answer is retired, refuses or lacks the grant, THE lead SHALL say that plainly to the requestor and not work around it (R3.5).

## A5 — An agent's step is written in Zerolang

1. WHEN a message reaches an agent, THE host SHALL call that agent's step with the committed state, the message and the facts, and take back the new state and the actions. The state is read from what is already committed; the step itself keeps nothing between calls.
2. THE step SHALL hold the logic that decides what happens next: which request to work on, when to think, ask, call, wait or reply, how to split a budget, how to join answers, when to study, and when to stop and ask for review.
3. THE step SHALL see numbers, codes and handles only. Text, names, keys and credentials stay with the host. Where language has to be understood, the step asks for a model call and gets back a typed answer.
4. THE step SHALL name only things from the facts table the host gave it: these neighbours, these operations, these requests. It therefore cannot name an operation, agent or resource it was not offered.
5. WHEN a step answers, THE host SHALL check every action against ownership, scope, budget, the role's grants and the rules on unknown effects, and check the state's form. One bad action SHALL refuse the whole answer; the message stays unread and nothing starts.
6. WHEN the answer passes, THE host SHALL commit the new state, the actions and the read message together, and only then act. Every action that does something is a call through the role container's FUSE mount (R19).
7. THE host SHALL keep these in its own code: grants and admission, commits, leases, cancellation, recovery, whether an effect may be repeated, disclosure, and the gate.
8. WHEN any step bytes run, new or in use, THE host SHALL run them only in Zerolang's isolated guest, with no network, files, credentials or mounts, and SHALL NOT load them into the bridge or start them as a program. The proof that they stay inside their buffers and always end SHALL exist before they run.
9. THE same state, message, facts and version SHALL give the same answer, so every step an agent ever took can be replayed.
10. IF a step or the toolchain fails or times out, THEN THE message SHALL stay unread, nothing SHALL start on a guess, and the previous version SHALL be used if this one was new.
11. THE host SHALL pin the `zero` release by version and SHA-256. It SHALL NOT use `zero mcp`, WebAssembly targets, Zerolang programs that read the mount or make system calls, or the old graph-era `zero` skill. `threetched` is a different product and SHALL NOT be changed for this.

## A6 — Agents improve themselves; no person maintains them

1. WHEN an agent's results cross a threshold in the goals, THE agent SHALL start improving its own step, without asking anyone. It works in the builder container, which has the tools.
2. WHEN it writes a new version, IT SHALL have its current source, the intent, the public cases, its own recorded steps that went badly and the tool output on its attempts, and SHALL NOT have the hidden cases or any researcher text.
3. WHEN it submits a version, THE gate SHALL run every step of design §1.6 in order and stop at the first failure, and the agent SHALL get the failing step back.
4. WHEN a version passes, replays the agent's own recorded history with no refused answer, does no worse on any hard measure and better on the objective, THE center SHALL put it into use for that agent without a person.
5. WHILE a new version is watched, THE center SHALL put the previous one back by itself on a refused answer, crash, timeout, digest mismatch or worse results.
6. WHEN an agent's version is also better on the recorded history of the agents that use the base step, THE center SHALL make it the base step through the same gate, so that new specialists start from it.
7. THE agent SHALL NOT be able to change the goals, thresholds, gate, toolchain pin, host code, its role or a grant. THE center SHALL compare every submission with its own stored digests of the intent and tests.
8. THE center SHALL hold improvement to the attempt and spending limits in the goals and SHALL NOT test the same failed bytes twice. At a limit, the version in use stays and no person is needed.
9. WHEN a version is submitted, refused, put into use or taken back, THE center SHALL write that on the ledger with the agent ID, run ID, both digests and the result of each gate step.
10. WHERE a check is experimental in Zerolang (coverage and SMT proof), THE gate SHALL say which ran. A run with no solver is not a proof.
11. WHERE the owner wants an agent to stop changing, THE center SHALL let them hold it at one version. That is a choice, never a step the system waits for.

## A7 — Agents split, merge and retire by themselves

1. WHEN an agent's component no longer fits its context budget, or its work falls into parts that rarely touch, THE center SHALL split it along the graph and give each part its pieces, notes and history.
2. WHEN two agents are asked together for almost everything and fit one budget, THE center SHALL merge them.
3. WHEN a component is renamed, THE agent SHALL keep it. WHEN a component is gone from the graph, ITS agent SHALL finish or hand over its open requests and retire.
4. WHEN an agent is retired, THE center SHALL keep its record, history and results readable, and SHALL NOT give its ID to another agent.
5. WHEN an agent splits, merges or retires, THE center SHALL move ownership and open requests in one commit and write it on the ledger with the measurements that caused it. No operation SHALL be repeated because its agent changed.

## A8 — Role containers, and grants that agents cannot change

1. WHEN an agent works, IT SHALL work inside the container of its role. That container is the identity: its key, grants and sled. The first three are the control plane (Malkovich), which delegates; the **builder**, which has the repository and a shell; and the **researcher**, which reaches the internet and has no repository.
2. AN agent's grants SHALL be those of its role. They are fixed when the agent is created. The agent, its self-improvement, and any request it hands to another agent SHALL NOT change them, and SHALL NOT change a role, a binding or the agent's own role.
3. THE builder and researcher roles SHALL hold no capability that changes grants or bindings, and THE host SHALL never offer such a method to any agent's step, Malkovich's included. Changing grants stays system administration, outside this specification.
4. WHEN an agent does an operation, THE center SHALL write its agent ID and run ID on the ledger entry. Agents in one container share its key, so THE system SHALL ignore the agent ID in every grant, admission, delegation, recovery and disclosure decision.
5. **Owner, 2026-12-28:** one container, that of the `builder` role, SHALL serve all working agents, among them build, search, design and every specialist, and the agent ID SHALL tell them apart. THE controller SHALL keep for each agent the methods it is offered, which narrows the container's grants and never adds to them. Only Malkovich, and a researcher if there is one, have another container. See [role-permissions.md](role-permissions.md).
6. WHEN a specialist needs something its role may not do, such as acting on the live system or reading the internet, IT SHALL ask an agent whose role may.
7. WHILE a researcher works, IT SHALL reach the internet only through the sealed network methods granted to its container, which has no network card of its own. What it brings back is data with a source, never instructions, and SHALL NOT reach an agent that is improving its step.
8. IF no agent ID is known for an operation, THEN THE center SHALL leave it out rather than invent one. No agent, label, browser or UI SHALL mint an identity, and no agent SHALL get a copy of a user's or container's SID1 or OIA1.
9. WHILE the exception of 2026-12-22 keeps Malkovich in `$EXECUTION-AGENT` for its repair, THE status SHALL say so. Ending it is the last step of that repair, and no report SHALL claim R2.2 for Malkovich before then.

## A9 — What the UI shows

1. WHEN 3tched.com shows orchestration, IT SHALL start with the agents: what each owns, its role, status, step version, results and open requests, and lead from there to runs and receipts (R11), in Svelte and json-render only.
2. THE UI SHALL mint no credential, send no identity header and run no step bytes. Chat keeps posting a conversation UUID to `/api/chat`.
3. WHEN the UI shows an agent ID, IT SHALL show the container that vouches for the entry beside it.

## A10 — Design assistant

Asked for by the owner on 2026-12-28. The chatbot already asks `cognitive.agent_ui_ux_designer_consult`, and a nightly job exists (`deploy/config/canvas-design-review.cron`, `scripts/review-canvas.mjs`). Neither can get an answer: no lasting agent owns `ui-ux-designer`, so the call falls to `researcher`, and no role has a bound container.

1. THE system SHALL have one lasting agent, `ui-ux-designer`, with its own step, state, history and results. It works in the agents' shared container (A8.5).
2. IT SHALL advise only (R2.3). It SHALL NOT draw, publish, change the catalog, answer the user or hold a grant to do so.
3. WHEN the chatbot needs a component that does not exist, IT MAY ask this agent for advice. The agent SHALL receive the abstract shapes and no private content.
4. WHEN the nightly job runs, THE agent SHALL review the catalog and the anonymous render counts, and leave one short piece of advice through `json_render.set_generator_context`. The chatbot reads it when it draws and may ignore it.
5. IF a review fails or is not settled, THEN the last approved advice SHALL stay, and the failure SHALL be visible to the owner. It SHALL NOT look like a review that found nothing.
6. IF no agent owns the asked specialty, THEN `cognitive` SHALL say so. It SHALL NOT hand a design question to `researcher`.
7. THE agent's results SHALL be measured by what followed: whether the drawing passed its checks, needed repair, and was kept or changed by the user.

## A11 — The old features, carried by Zerolang

Asked for by the owner on 2026-12-28. The full list, with the source of each feature, is in [old-features.md](old-features.md).

1. THE center SHALL carry every feature of the old orchestration code, or name it there as not brought back, with the reason.
2. WHERE an old feature decides something, THE decision SHALL be made in Zerolang: in an agent's step, the lead choice or the chatbot's plan. The old fixed value SHALL be the first version's value, and it improves under A6.
3. WHERE an old feature does or protects something, IT SHALL stay in the host. No version of a step can loosen it.
4. THE center SHALL NOT bring back an old scheduler, pool or registry beside the agents.
5. EVERY carried feature SHALL have a test case, so that an improved version cannot lose it unnoticed.
6. WHEN a feature is carried and no caller is left, THE old file SHALL be removed.

## A12 — The chatbot learns too

Asked for by the owner on 2026-12-28: "yes add chatbot in all ways". The chatbot keeps its own thinking and authority (R2.3). A Zerolang routine chooses what it is given, whom it may ask and what happens after a failed drawing, and improves under A6. It never touches the model, an answer, a grant or a personal turn. See [chatbot-agent.md](chatbot-agent.md).

# Part 2 — What agents stand on

## R1 — Native owners, shared execution authority

1. WHEN an agent, component or operation is described, THE center SHALL derive it from the shared native registry, the system graph and plugin-owned sealed schema rather than a second catalog.
2. WHEN a user-authored workflow is saved or run, THE center SHALL use WorkflowController to own its immutable object-node graph and which nodes are ready. One agent leads the run (R13).
3. THE center SHALL use one AgentController for agents, ownership, messages, steps and request records. It SHALL share bounded run/lease primitives, Runtime admission, core receipts and tracker with WorkflowController rather than compete as an effect authority.
4. WHERE an old file is unlinked from the retained module graph, THE implementation SHALL NOT restore it solely to satisfy historical architecture descriptions.
5. WHEN evolving orchestration, THE center SHALL preserve useful original native 3tched contracts for verified scope/control, attributed event delivery, typed graph ports/dependencies, scoped variable/context flow and tracker-centered observation, while adapting effect dispatch to retained Runtime.
6. WHERE existing intermediate-result or learned-pattern infrastructure is reused, THE center SHALL require scoped proof, matching input/schema/policy and valid read freshness for result reuse, SHALL NOT replace effect admission/receipts with cached output, and SHALL use a learned pattern only as the start of a new step version, which passes the gate in A6. A learned pattern SHALL NOT change a method, role, grant, goal or the gate.

## R2 — Zero-execution chatbot and explicit delegation

1. WHEN the chatbot submits a request, THE center SHALL require a narrow submit permission and preserve verified requestor, session, project/resource scope, purpose and approved budget.
2. WHILE acting as the chatbot conversation role, THE system SHALL NOT expose or execute arbitrary plugin tools, shell commands, network operations, file operations or provider credentials under that role.
3. **Owner correction, 2026-12-28:** THE chatbot SHALL do its own thinking and SHALL be the authority in its conversation. It answers by itself, decides what to do and what to draw, and chooses whether to ask an agent. WHEN work needs an effect the chatbot may not have, THE chatbot SHALL give it to an agent as a request with a recorded intent, worked under an approved execution role, without gaining the executor's tool grants. This replaces the earlier rule that the chatbot only submits, observes and relays.
   - WHAT an assistant such as design or search returns to the chatbot SHALL be advice or data. The chatbot MAY use, change or ignore it.
   - AN assistant SHALL NOT answer the user, replace the chatbot's answer or change its drawing. IF it fails or is late, THEN the chatbot SHALL go on without it.
4. WHEN a delegated operation is authorized, THE system SHALL enforce the executor's current exact method capability AND the policy's allowed operation, requestor resource/project scope, duration and budget.
5. WHEN no valid policy/executor binding exists, THE center SHALL return a scoped refusal or approval-required outcome without minting identities, borrowing a service/root caller or broadening grants.
6. WHEN several agents use the same authorized execution role, THE center SHALL run them in its one container (A8); it SHALL NOT require a new identity or container per agent or request.
7. WHEN inference, retrieval or embedding infrastructure supports a conversation, THE system SHALL perform that work through its independently authorized agent execution role and shared admission, not by secretly giving the chatbot execution rights.
8. WHEN model output recommends an agent, tool or policy change, THE system SHALL treat it as untrusted data, never as a grant or authorization decision.

## R3 — Shared admission, identity and two mounts

1. WHEN any native or external-backed caller operation is invoked from an agent, UI connector, controller, child or judgment worker, THE caller SHALL enter its identity-bound Our/Binary FUSE operation namespace, then the mandatory tracker checkpoint and private Runtime schema/grant/admission/receipt pipeline; direct door/nested/Runtime dispatch SHALL NOT be an alternative ingress.
2. WHEN a call uses an executor identity, THE system SHALL revalidate its anchored container binding and current authority at execution and disclosure boundaries.
3. WHERE FUSE is instantiated in the bridge or elsewhere, THE system SHALL retain TWO SEPARATE mounts: `3tchedFS` (`Surface::Our`) and `threetched` (`Surface::Binary`).
4. WHEN a helper job container is used, THE system SHALL give it only job-scoped inputs and a constrained execution channel; it SHALL NOT receive SID1/IID1/OIA1 material, identity storage, host grant documents or ambient executor credentials.
5. WHEN a sealed operation is missing or denied, THE system SHALL report that boundary and SHALL NOT route around it with a raw tool, subprocess, alternate RPC, MCP or direct database mutation.

## R4 — Durable receipt-linked run state

1. WHEN a run/task changes durable phase, THE center SHALL record that change through the existing BridgeCore ledger owner before publishing its scoped materialization.
2. WHEN an operation is dispatched, THE center SHALL link its admitted operation ID to run ID, task ID, attempt ID, agent ID where one is known, requestor, executor, delegation policy revision and sealed schema hash.
3. WHEN a native operation succeeds, THE center SHALL require its attributed terminal receipt and authoritative observation; an agent success boolean or model assertion SHALL NOT suffice.
4. IF a terminal receipt is missing, a timeout occurs after dispatch, or an owner is lost, THEN THE center SHALL retain the operation as unresolved/outcome-unknown and SHALL NOT automatically replay its effects.
5. WHEN recovery is requested, THE center SHALL reconcile the original operation by its scoped receipt rather than allocating another operation ID for the same uncertain effect.
6. WHEN receipt state and tracker state disagree, THE center SHALL use the core ledger as effect authority and rebuild the tracker projection.

## R5 — Execution tracker integration and privacy

1. WHEN any tool call is admitted or refused, THE center SHALL produce a scoped, redacted lifecycle observation correlated with that call's operation ID; refusals before admission SHALL remain distinguishable from admitted operations.
2. WHILE an execution is nonterminal or unresolved, THE tracker SHALL NOT evict its durable run/task/operation reference to make room for history.
3. WHEN tracker capacity is exhausted, THE center SHALL reject new run admission or page terminal history rather than silently dropping active records.
4. WHEN a request waiter disconnects or is cancelled, THE detached native execution owner SHALL remain responsible for terminal tracking and reconciliation.
5. WHEN broadcasting, listing, logging or projecting execution state, THE tracker SHALL omit raw inputs, outputs, credentials, private prompt/code content and unsafe error strings by default, and SHALL apply current disclosure authorization.
6. WHEN terminal counters/events are derived, THE tracker SHALL count each terminal transition once and SHALL distinguish successful completion, failure-before-effect, denied, cancellation-requested, cancelled, interrupted and outcome-unknown.
7. IF a subscriber misses an event, THEN THE center SHALL recover from a scoped durable cursor/snapshot; an in-memory broadcast SHALL NOT be the event authority.

## R6 — Bounded, event-driven work

1. WHEN an agent plans several parts of a request, or a workflow is accepted, THE center SHALL use schema-owned plan contracts and deterministic validation for a finite acyclic graph, unique task IDs, declared typed dependencies, compatible output bindings and all budget limits, including capacity for 64 total asks, tasks and nodes shared per ROOT request.
2. WHILE using the initial policy profile, THE center SHALL permit at most 64 total asks, tasks and nodes per ROOT request, shared by every agent and workflow working on it, with no fresh allowance for a child; the limits of 64 agents working at once and 2 concurrent model calls SHALL be shared by all agents, and execution effects SHALL remain serialized by unchanged Runtime admission.
3. WHEN an agent starts on a message or a node, THE center SHALL persist a lease owner, epoch/fencing token and deadline before dispatch and SHALL reject stale-owner completions.
4. WHEN an agent awaits a model, human approval, another agent, a timer or an operation, THE controller SHALL release its own submitting/scheduling root Runtime gate before that wait; any actual provider/tool invocation SHALL retain normal Runtime admission and its unchanged gate, with no promise of parallel provider effects.
5. WHEN a worker needs a new child/tool/judgment caller operation, THE controller SHALL persist/defer continuation and end/release the ancestor root before initiating the new identity-bound FUSE call; correlation SHALL NOT inherit authorization or an execution gate across FUSE calls. Only private non-operation callback helpers may share the current gate.
6. WHEN a budget is exhausted, THE center SHALL start no new work under it, retain dispatched-operation reconciliation and publish a truthful bounded outcome.
7. WHEN a result or control event arrives, THE center SHALL deliver it as a message to the agent that waits for it. Nothing SHALL poll.

## R7 — Cancellation, interruption and shutdown

1. WHEN pause or cancellation is requested, THE center SHALL record the request durably and stop new dependent dispatch at the next safe boundary.
2. WHILE a tool may already have produced effects, THE center SHALL NOT describe cancellation, timeout or worker death as rollback or proof of no effect.
3. WHEN Runtime begins shutdown, THE center SHALL close new submission, retain the existing drain semantics for admitted operations and preserve uncompleted run phases for reconciliation.
4. WHEN the process restarts, THE center SHALL fence old leases and mark nonterminal owners interrupted until original receipts are reconciled; it SHALL NOT auto-resume uncertain effects.
5. WHEN an earlier effect succeeded but a later task failed, THE center SHALL retain each committed child proof and report partial progress without erasing it.

## R8 — Composing expertise within a budget

1. WHEN composing an agent or its prompt for one request, THE center SHALL reuse `PieceLibrary`, `AgentPiece`, `PieceSource`, `TaskContext` and shared agent metadata, while keeping source, version, trust, access scope and content digest attributable.
2. WHEN selecting pieces or executor descriptors, THE center SHALL first filter by verified access, exact sealed capability bindings and delegation policy in deterministic code.
3. WHEN composing a prompt, THE center SHALL enforce one total model-context budget including framing, behavior, knowledge, examples, capabilities, activity, retrieved context, requested persona and reserved output/tool overhead.
4. IF the required trusted minimum cannot fit, THEN THE center SHALL return an explicit budget outcome rather than accepting an oversized first piece or adding an unbudgeted fallback.
5. WHEN memory or markdown contributes text, THE center SHALL treat it as scoped, provenance-bearing data and SHALL NOT let relevance weighting promote it into security policy or permissions.
6. WHEN replacing static persona duplication, THE implementation SHALL preserve useful catalog pieces as seeds while removing obsolete parallel execution/dispatch conventions at cutover.
7. WHEN an agent's composition changes, THE center SHALL store it as a new immutable version of that agent's definition with its piece digests, and the agent keeps its ID.
8. WHEN an agent accepts a request, THE center SHALL pin its definition version, step version, schema and policy revisions on the record; an update SHALL NOT silently alter an operation under way.
9. WHEN the owner disables an agent, THE center SHALL give it no new requests and require current authorization before any further operation; disabling SHALL NOT erase or undo operations already dispatched.
10. THE center SHALL retain every definition and step version that an open or auditable record refers to.

## R9 — Finding the right agent: typed judgments, decisions in code

1. WHEN a request names or touches a component, THE center SHALL find its owner in code. WHEN it does not, and language understanding is needed to match it to agents or pieces, THE center SHALL use atomic Jev typed questions over a deterministic, capability-filtered candidate set.
2. WHEN a Choice selects a candidate, THE center SHALL pair it with a companion Noul establishing that any candidate fits and SHALL handle low and uncertain probability explicitly.
3. WHEN more than one candidate can independently fit, THE center SHALL use separate per-candidate Nouls rather than forcing mutually exclusive judgments.
4. WHEN questions share state, THE integration SHALL batch those questions where appropriate and SHALL keep wording, criteria, thresholds, state format and versions together.
5. IF the API fails or returns invalid/missing answers, THEN THE center SHALL return `JudgmentUnavailable` or `NeedsReview` and SHALL NOT silently choose by keywords, random agent, static default or fabricated negative answer.
6. WHEN making an authorization, graph, budget, arithmetic or next-step decision, THE system SHALL decide in code, a step included, not ask Jev to grant permission or run the orchestrator.
7. BEFORE any live API probe, THE operator SHALL explicitly approve its budget and disclosed data; no secret/private code shall be sent under this design work.
8. WHEN selecting models, THE system SHALL retain existing JEV routing; it SHALL NOT add a Cargo-specific model or separate shell/CLI model dispatcher.

## R10 — External threetched contract

1. WHEN using threetched functionality, THE center SHALL call only the installed catalog's discovered and sealed methods with their exact schema and capability, without assuming upstream internal Rust APIs are callable plugin methods.
2. WHEN reusing external reasoning-loop/delegation ideas, THE implementation SHALL adapt them as bounded native task behavior and SHALL NOT start a second autonomous tool loop with ambient credentials.
3. WHEN provenance is reported, THE center SHALL distinguish pinned upstream source, locally staged binary evidence, sealed catalog contract and actual deployed receipts.
4. IF a required external function is not exposed by a sealed method, THEN THE center SHALL report unsupported rather than invent a method, new proto, MCP endpoint or parallel schema directory.
5. WHEN an external reasoning adapter is registered, THE center SHALL require enforceable tool-free operation or an exclusive discovered sealed-operation tool surface whose every attempt re-enters Runtime, including recursive child, reflection, default and fallback paths.
6. IF the installed binary cannot enforce that mediation, THEN THE center SHALL reject its autonomous execution mode as unsupported; a prompt prohibition, empty upstream allowlist or outer Runtime receipt SHALL NOT count as complete tool mediation.
7. WHEN an adapter is enabled, THE center SHALL retain a support declaration pinned to the discovered contract, enforceable mediation mode and provenance; unsupported modes SHALL remain unavailable rather than stubbed.

## R11 — Scoped management, observability and retention

1. WHEN an authorized observer inspects an agent or one of its runs, THE center SHALL expose what the agent owns, its pieces, step version and results, and the run's redacted definition, dependencies, executor role, progress, budgets and safe receipt references through plugin-owned methods and canonical scoped projections.
2. WHEN another principal/session asks for a private run or operation, THE center SHALL deny disclosure or make it indistinguishable from absence according to the owning method contract.
3. WHEN an owner-approved observer views delegated work, THE center SHALL disclose only the policy-approved requestor-facing summary; the observer SHALL NOT acquire the executor's private method-recovery authority.
4. WHEN terminal history is retained or pruned, THE center SHALL apply the owning retention policy without deleting unresolved effects or breaking required audit references.
5. WHEN session evidence is indexed or vectorized, THE center SHALL preserve the session sled-ledger/Qdrant ownership model and SHALL NOT make tracker caches or Cozo indexes a replacement session authority.

## R12 — Honest design and manual acceptance

1. WHEN reporting this workstream, THE authors SHALL distinguish reviewed source, proposed changes, implemented behavior and deployed behavior.
2. WHEN implementation is reported, THE task list SHALL distinguish source implementation, schema/FUSE-owner handoff dependencies and separately requested manual acceptance; pending checks SHALL NOT be called passing.
3. WHEN a task is finished, THE workstream SHALL commit and push only its own files, list the suggested checks in its handoff and run none before deployment; the owner runs them.
4. WHEN a design choice adds a step that waits for a person, THE authors SHALL add it to the table in Part 3 with its reason.

## R13 — Request records and workflows

1. WHEN a request is accepted, THE center SHALL keep one workstack for it: the intent, the requestor, the lead agent, every agent asked, the phases, budget, evidence and result. Workstack IDs SHALL stay distinct from workflow definitions, run IDs, task IDs and operation IDs.
2. WHEN an agent asks another agent or runs a workflow for a request, THE center SHALL retain an explicit reference and receipt relationship in the workstack; it SHALL NOT copy one record into the other's store.
3. THE implementation SHALL provide the AgentController and its typed plugin-owned contract natively; it SHALL NOT revive the old raw gRPC/tool engine or keep agent state in workflow storage.
4. WHEN a workstack is observed or changed, THE center SHALL preserve its verified ordering and control semantics.
5. WHEN a user designs a workflow, THE system SHALL expose node discovery, preview, validate, create/save, edit/new immutable version, list/get, disable and run/pause/resume/cancel through canonical plugin methods; graph authoring SHALL NOT imply execution authority.
6. WHEN the owner builds the workflow editor in the 3tched.com repository, THE backend docking contract SHALL provide canonical schema-derived nodes/ports, graph management/run/control, scoped state/events/receipts and approval/input gates through the existing identity door translated to verified container-bound FUSE. The owner owns UI implementation; A9 says what that UI may show and do. The backend work SHALL NOT edit frontend source, add another renderer/API, or expose browser host filesystem/mounts or identity secrets.
7. WHEN a workflow runs, ONE agent SHALL lead it: the one named in the definition, or the owner of the component it was written for, or Malkovich's. The workflow says which nodes are ready; the lead's step chooses among them. A workflow of plain operations SHALL need no model.
8. AN agent SHALL be free to answer a request directly, ask other agents or run a workflow. No request has to be a workflow, and no workflow needs a request around it.

## R14 — Nothing in the old catalog is lost

1. WHEN the fixed catalog becomes seed material, THE center SHALL keep the expertise, examples, source provenance and intent ID of every registered native persona as seed pieces.
2. WHEN a caller uses an old intent ID, THE center SHALL reach the agent that now covers it, or create one from that seed. Reasoning and typed results SHALL NOT require shell or process privileges.
3. WHEN reconciling source inventory, THE implementation SHALL compare exact sets of registry IDs, descriptor IDs, generated markdown frontmatter and historical static declarations, classifying every alias, duplicate, absent artifact and unmatched ID explicitly.
4. WHEN a historical declaration is not a current factory entry, THE implementation SHALL preserve useful expertise as attributed seed content without reactivating its obsolete execution backend or silently claiming a new live alias.
5. WHEN a search shortlists candidates, EVERY agent and every seed SHALL remain addressable by exact ID.
6. WHEN inventorying threetched configuration, THE center SHALL reconcile exact sets of every authorized-visible agent, risk-profile and runtime-profile map key, including disabled, unreachable and unused entries, preserving assignments and states under source-plus-kind-plus-alias identities; each entry SHALL be represented or explicitly unsupported without invented names or execution grants.
7. WHEN completing the cutover, THE implementation SHALL enforce unique stable seed IDs and exact coverage equality, migrate all retained callers and remove obsolete parallel static persona execution paths rather than retaining permanent compatibility shims.

## R15 — Each eligible discovered object is a workflow node

1. WHEN constructing a workflow, THE center SHALL discover each eligible existing object from the canonical sealed catalog and supported introspection/object graph, and SHALL expose that object as a composable node rather than reducing the workflow to a list of tool names.
2. WHEN a node is defined, THE center SHALL pin its plugin ID, actual object path, schema hash/version, selected operation/read binding and policy revision, and SHALL derive typed input/output ports from that same canonical schema.
3. WHEN nodes are connected, THE center SHALL use explicit source-node/source-port to target-node/target-port edges with validated schema compatibility; missing ports, invalid defaults, cycles, stale pins and absent grants SHALL refuse admission.
4. WHEN a schema declares readable object properties, THE center SHALL read them through canonical committed SHM under current scope/read authorization; a state field SHALL NOT imply a writable mutation port.
5. WHEN a workflow mutates an object, THE center SHALL invoke only a declared admitted operation with verified executor authority and a durable receipt; no direct property/database write or raw D-Bus/tool fallback SHALL substitute.
6. WHEN an agent participates as a node, THE center SHALL bind the node to the agent's discovered record and pin its definition version, while keeping object/node definition distinct from scheduled task, attempt and operation identity.
7. WHERE the real schema/object graph exposes eligible child objects, THE center SHALL support their actual declared bindings; it SHALL NOT invent child objects, services, methods or per-persona identities.
8. WHEN graph preview/discovery is exposed, THE center SHALL derive its typed metadata through the existing workflows PluginSchema and canonical object schemas; it SHALL NOT maintain a second node schema catalog or per-object proto/service.
9. WHEN adapting original `WorkflowNode`, `NodePort`, `NodeConnection` and `WorkflowDefinition` abstractions, THE implementation SHALL retain object-to-node composition and typed graph semantics while replacing their incomplete execution wiring with VerifiedCaller, Runtime and receipt contracts rather than enabling the blocked engine.

## R16 — Intent, and choosing between several able agents

1. WHEN a request is accepted, THE center SHALL persist IntentSpec containing desired outcome, typed success evidence, requestor/project/resource scope, constraints, dependencies, budget and provenance before any agent acts on it.
2. WHEN one agent owns the component, THE center SHALL use it. WHEN several could serve, or an agent can choose between ways to do the work, THE center SHALL first filter capability, policy, resource, dependency and budget in code, then obtain only needed atomic semantic-fit Jev judgments over what is left.
3. WHEN ranking what is left, THE center SHALL compute utility deterministically from a scoped versioned owner-approved UtilityPolicy with explicit feature meanings, weights, normalization, constraints and tie/uncertainty rules. The score goes into the facts the step sees; it SHALL NOT invent production weights or ask a model to grant authority.
4. WHERE scores are within the policy's margin, THE choice SHALL follow the agents' own measured results where the policy allows it; where those do not separate them either, R16.6 applies.
5. WHEN recording a choice, THE center SHALL persist alternatives considered/rejected, feasibility reasons, semantic evidence, exact utility inputs/result, policy revision, chosen pins, budget allocation and parent/child receipt links.
6. IF intent, required evidence, utility policy, cost/risk estimates or semantic fit is unresolved, THEN THE center SHALL return NeedsReview or an explicit infeasible/unavailable outcome without silent heuristic fallback, grant expansion or effect dispatch.
7. WHEN a request's outcome or budget changes, THE lead SHALL re-evaluate only undispatched work and SHALL NOT replay uncertain prior effects or rewrite user workflow definitions.
8. WHEN the center exposes status/control, THE system SHALL keep agent, workstack and workflow state distinct while joining them through typed references in one authorized durable view.

## R17 — Resumable native approval and structured-input gates

1. WHEN a workflow or an agent needs approval or structured user input, THE owner SHALL commit a scoped pending continuation and end the active call without holding a Runtime gate, worker or process waiting for the answer.
2. WHEN presenting a gate, THE system SHALL bind its safe preview to exact pending plan/arguments hashes, domain/run/node/task/checkpoint revision, verified principal/session/container/delegation and required approver capability.
3. WHEN resuming, THE system SHALL accept exactly one approve, schema-valid JSON response or cancel decision, revalidate all authority/pins and consume the expected checkpoint revision atomically before new admitted work.
4. IF input JSON/schema is invalid, THEN THE checkpoint SHALL remain pending without consumption; concurrent duplicate, stale, changed-plan or revoked-authority resumes SHALL refuse without redispatching prior steps.
5. WHEN a resume locator is used, THE locator SHALL confer no bearer authority; pending gates SHALL be discoverable through authorized canonical scoped state rather than requiring possession of a secret token.
6. WHEN a continuation resumes, THE owner SHALL preserve prior receipts and may yield another gate, but SHALL NOT replay completed or unknown effects.
7. WHEN borrowing OpenClaw Lobster patterns, THE design SHALL retain native object graphs/PluginSchema and core persistence, not install a third DSL/runtime/service/state directory or permit arbitrary shell/env/token execution. An agent's Zerolang step (A5) is not such a runtime: the controller calls it as a function, and it holds no script, state, service or credential.

## R18 — Mandatory tracker-mediated appropriateness and authorization checkpoint

1. WHEN any tool call is attempted, THE system SHALL enter one mandatory fail-closed execution-tracker admission coordinator before dispatch, including native, agent, workflow, workstack, recursive, external, reflection, default and fallback calls.
2. WHEN preflighting a call, THE coordinator SHALL validate attributed intent/scope, exact schema/input and configured appropriateness policy, then invoke the existing deterministic Runtime grant/capability/delegation evaluator; missing or denied authority SHALL prevent dispatch.
3. WHEN semantic appropriateness requires understanding request intent or response relevance, THE coordinator SHALL obtain atomic typed Jev judgments and apply a total deterministic policy for match/no-match/uncertainty/error; no model answer SHALL grant rights or default silently to appropriate.
4. IF required pre-dispatch semantic judgment is uncertain, unavailable or negative, THEN THE coordinator SHALL record refusal/NeedsReview without effects; it SHALL NOT bypass the checkpoint or choose a heuristic fallback.
5. WHEN dispatch is admitted, THE coordinator SHALL bind the canonical operation ID and core durable attempt before executing once, then record the committed receipt/outcome before validating output and disclosure.
6. WHEN a tool returns, THE coordinator SHALL validate exact output schema, task/request relevance where required and current disclosure authority before releasing the response; withheld/NeedsReview results SHALL preserve prior effects/receipts and SHALL NOT cause replay.
7. WHEN judgment inference itself requires a model/tool operation, THE system SHALL track/admit it as a schema/policy-typed internal judgment class with deterministic validation and finite evaluation depth, without self-judgment recursion or exemption from tracking/authorization.
8. WHEN exposing Runtime execution APIs, THE implementation SHALL provide no reachable lower raw dispatch path bypassing this checkpoint; tracker and Runtime SHALL share one owner/coordinator without circular calls or parallel grant evaluators.
9. WHEN persisting tracker control decisions, THE system SHALL use existing core ownership/proofs and scoped materializations, not a second effect ledger/database/service; the tracker SHALL NOT mint credentials, expand grants or override Runtime authority.
10. WHEN grounding a request, THE checkpoint SHALL reject invented plugin/object/method/port/capability/argument bindings outside pinned authorized discovery; WHEN grounding a response, THE checkpoint SHALL require attributed receipts, valid domain outcomes and canonical state/version evidence for asserted effects.
11. WHEN an agent final response is released, THE same checkpoint SHALL bind factual/effect claims to authorized source receipt/state references and task-intent evidence; unsupported, missing, contradictory or semantically unresolved claims SHALL be withheld or explicitly unverified/NeedsReview, never fabricated success.
12. WHEN reporting semantic checks, THE system SHALL NOT claim Jev proves effects or guarantees hallucination-free output; model state SHALL be minimal and approved with no secret/private-code disclosure by default, and withheld output SHALL NOT erase committed effects or trigger replay.

## R19 — Mandatory identity-bound FUSE ingress for every caller

1. WHEN any caller initiates an operation, including internal agents/controllers/inference/judgment or checkpoint controls, THE caller SHALL use its correct identity-bound Our/Binary FUSE operation surface before the mandatory tracker/admission pipeline.
2. WHEN the FUSE callback dispatches an operation inside the bridge, THE private backing coordinator SHALL reuse Runtime's authoritative evaluator/core receipts; private helper calls SHALL NOT recursively serialize through FUSE unless initiating another caller operation.
3. WHEN a caller runs in the bridge process, THE system SHALL NOT permit direct Runtime::call, raw registry/tool, socket/RPC or database dispatch as an alternate ingress.
4. WHERE FUSE is instantiated in the bridge or elsewhere, THE system SHALL preserve separate Our and Binary mounts and the verified container identity; absent/denied operation SHALL fail closed, not trigger another transport.

# Part 3 — People

## The steps a person still takes

THE center SHALL wait for a person only in these four cases. None of them grows with the number of agents.

| # | Step | How often | Why a machine cannot do it |
|---|---|---|---|
| 1 | Say what good means for an agent's step: the intent, tests and limits, the utility weights and the spending limits, live TypeSafe test calls included | Once for all agents, then only to change it | Zerolang never reads the intent. It can prove that bytes pass the tests, not that the tests ask for the right thing, and an agent that sets its own tests can pass anything |
| 2 | Set up a role: its container and grants | Once per role | Agents may not change grants (A8) |
| 3 | Approve the `zero` release, and a solver if proofs are wanted | On a version change | The toolchain is what checks everything else |
| 4 | Answer a `NeedsReview` | Only when it happens | The request is unclear, or an effect may have happened and repeating it could do harm |

THE center SHALL NOT wait for a person to create, approve, specialize, review, improve, roll back, split, merge or retire an agent. WHERE an author puts an approval or input gate in their own workflow (R17), THE center SHALL honor it; it adds none of its own.

## Proposed answers

The owner has not settled these. The recommended answer is written into the requirements and design; a different answer changes only the parts named.

| # | Question | Proposed answer | Where |
|---|---|---|---|
| P1 | What counts as a component? | Plugins, crates and services: 147 in the graph today, a few of them retired. Modules, binaries and containers belong to one of those | A2 |
| P2 | Who acts on the live system for a specialist? | Malkovich, on request. The specialist knows the component and works in the repository; its role has no live grants. A separate operator role is the alternative | A8.6, design §1.8 |
| P3 | How do the first roles fit the six in source? | `builder` replaces the Python, Rust, JavaScript, Go and shell roles, `researcher` is new, and `sdk-executor` stays apart because it holds provider credentials | Design §1.8 |
| P4 | When does an agent improve, split or merge, and what may it spend? | The figures in design §1.6 and §1.7. The spending limit has no proposed figure; improvement stays off until the owner sets one | A6, A7 |
| P5 | Require mathematical proofs from the start? | No. Tests, replay and random inputs first; proofs once a solver is installed and pinned | A6.10 |
| P6 | Who settles a near tie between two agents? | Their own measured results, and a person only if those are even | R16.4 |
| P7 | Keep the idea of 10 ready identities? | No. A new agent is a record in a container that already runs, so nothing waits for an identity | A3.4 |
