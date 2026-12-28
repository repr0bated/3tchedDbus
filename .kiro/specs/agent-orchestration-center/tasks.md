# Agent Orchestration Center — Implementation Tasks

**In progress.** Authorized 2026-11-19; consolidated into one specification on 2026-12-27 and restructured around agents the same day. A ticked box means the code is in `dev` at `5d61a211` or in the commit that ticked it. It does not mean built, tested or deployed. No checks run before deployment; each task lists the suggested cases for the owner to run. Commit and push only your own files after each task, and leave a handoff on the ledger.

**Goal:** every component of the system has an agent that made itself, knows its component, works with the agents of the parts around it, decides its next step in Zerolang and improves that step without a person. User-designed workflows keep running beside this, and the chatbot executes nothing.

**Architecture:** a new `AgentController` keeps agents, ownership, messages and step versions; the existing workflow owner becomes `WorkflowController`. Both share Runtime admission, one BridgeCore writer and the tracker. No central scheduler, no old raw transport.

**Technology/owners:** Rust in `op-agents`, `op-plugins`, `op-grpc-bridge` and `op-execution-tracker`; the pinned `zero` toolchain for steps (design §1.5). No new daemon, database engine, plugin-schema directory, per-agent proto/service, MCP or model dispatcher.

**Mandatory owner correction for EVERY task:** all caller operations enter the identity-bound FUSE operation namespace on separate `3tchedFS`/Our or `threetched`/Binary mounts, including controllers/agents, inference/Jev, graph authoring and checkpoint/resume. Runtime references below mean private post-kernel-callback backing evaluation, never an alternate caller API. Bridge-hosted library mounts are current owner-confirmed behavior (`runtime_bootstrap.rs:87`, `runtime_fuse.rs:261-302,348-426`); take that as given.

- [ ] Across all tasks, route each newly initiated operation through the correct identity-bound FUSE surface into mandatory tracker preflight/Runtime authorization/core receipts/output release; migrate any retained direct controller/agent Runtime caller path. No raw socket/RPC/registry fallback or same-process exception. Keep private post-callback helpers private without recursively serializing each helper through FUSE.
- [ ] Future manual cases: `all_controller_and_agent_calls_enter_identity_fuse`, `judgment_and_resume_use_fuse_ingress`, `same_process_runtime_bypass_unreachable`, `our_binary_mounts_remain_separate`, `missing_fuse_operation_has_no_transport_fallback`.
- [ ] Future acceptance: `new_child_fuse_call_waits_for_parent_root_release`, `judgment_fuse_call_has_fresh_authorization`, `synchronous_parent_becomes_pending_continuation`, `correlation_does_not_inherit_authority`, `durable_attempt_precedes_effect`, `ui_door_translates_to_container_fuse`. These cases replace any inherited/reentrant new-call interpretation below.
- [ ] Future manual capacity case: `cold_core_full_tracker_empty_refuses_without_unknown_pollution`; verify durable core capacity is authoritative before a detached tracker hydrates.

**Spec:** read [requirements.md](requirements.md) and [design.md](design.md), including both coverage appendices, before implementing any task. Current source references identify owners, not immutable line numbers for future edits.

### Where the source stands

Design §2.0 has the table. In short: seed pieces, the context budget, typed contracts, the tracker, the checkpoint, core orchestration records, executor delegation and the graph of components are in `dev`, and `agent_id` is on the ledger. Commits: `a87473c`, `2a41126`, `7a06c528`, `518e3d6`, `25c4d54d`, `908ee684`, `aee859`, `da5ad1b2`, `9a4cb291` and later delegation work. Not in `dev`: lasting agents, ownership, messages between agents, steps, object graphs in the workflow controller, approval gates, the result getter, the container-owned inference guard, chat entering through an agent, and the builder and researcher containers.

The unfinished lifecycle code from November (`runtime_workstacks.rs`, `runtime_agent_*.rs`, `op-agents/src/orchestration.rs`) is not in `dev`. `1f053f66` and `1e45ba9a` hold parts of it in history. Read them for ideas and write against the current source.

**Start here:** TA2, then TA3 and TA4. After those three, every component has its specialist and the per-question path in `runtime_cognitive.rs` has lasting agents to call. TA1 can go alongside.

## Global constraints and review focus

- Preserve `dev` and shared dirty work. Coding workers must not reset/stash/switch/create branches or worktrees. Work on `dev`, commit with explicit paths, and never stage another workstream's changes.
- Container IS identity. Agent != worker != container. One container per role with an agent ID inside it; no identities per agent or per run. Creating an agent never creates a grant.
- The chatbot thinks and answers for itself and is the authority in its conversation (R2.3, owner, 2026-12-28). It gives work that needs an effect to an agent, with narrow control permissions and no native execution or internet rights. What assistants return is advice. Inference/retrieval infrastructure uses independently approved roles, never ambient root/service credentials.
- Every actual tool attempt, including recursive child/reflection/default/fallback paths, must enter unchanged Runtime admission with exact grants, pinned schema and durable receipt correlation. Model text never grants permission.
- TWO SEPARATE FUSE mounts everywhere: `3tchedFS`/Our and `threetched`/Binary. Helpers get no identity secrets.
- Tool effects remain serialized by the existing global Runtime gate. Reasoning concurrency does not authorize relaxing effect locking or bypassing inference admission.
- One core effect ledger. Tracker/index/workflow materialization is not another general state authority. Session sled/Qdrant ownership stays separate and unchanged.
- Initial shared bounds: 64 asks, tasks and nodes per ROOT request across all agents, child runs and both controllers, 64 agents working at once, 2 model calls at once, 8 levels of asking and 32 steps of one agent on one request; policy supplies concrete token/cost/deadline/tool ceilings. No fresh allowance for an ask or child, and no effect replay.
- Tests/checks only on explicit owner request. No live TypeSafe request without explicit approval, spend budget and data disclosure. No secret/private code disclosure. Existing JEV routing selects models.

Highest-impact acceptance focus: (1) zero-grant chatbot can submit but cannot execute; (2) timeout/disconnect/restart cannot repeat effects; (3) active/unresolved tracking cannot be evicted or leak raw args; (4) all 99 stock IDs and 4 historical contributions are accounted for; (5) binary-private tools cannot evade mediation; (6) no component has two owners or none; (7) no agent changes a grant, the goals or the gate.

## Dependency graph

```text
T1, T3 ─► TA2 ─► TA3 ─► TA4 ─► T7
          TA2 + T4 + T5 ─► TA5 ─► TA6 ─► TA7
                  TA4 + TA5 ─► TA8        TA1 ─► TA7
          T2 + T4 + T5 + TA6 ─► T6 ─► T9U
          T2 + T3 + T5 ─► T8
          TA4 + TA5 + TA6 + T6 + T7 + T8 ─► T9 ─► T10
```

`TA1` has no open dependency. `T1`, `T3`, `T4` and `T5` are partly done, and their open boxes that a TA task needs come first. Two people must not write one file at once.

# Part 1 — Agents

## TA1 — Role containers and the agent ID

**Status:** The agent ID is in source; the roles are not. **Dependencies:** none open. **Requirements:** R2, R4, A8.

**Owners/files:** `crates/op-execution-tracker/src/execution_context.rs`, `crates/op-grpc-bridge/src/{runtime_execution_delegation,runtime_cognitive,runtime_chat}.rs`, `crates/op-plugins/src/state_plugins/execution_delegation.rs`.

- [x] Add `agent_id` to `DelegationAttribution` (`9a4cb291`): optional, left out when unknown, checked for length and characters, read by no decision. A delegated child keeps its parent's. Not built or tested.
- [ ] Reduce `CanonicalExecutorRole` to `Builder`, `Researcher` and `SdkExecutor`. Move the callers that pick a language role to `Builder`, and refuse stored bindings for the old names with a clear reason, not an alias (P3).
- [ ] Let `bind_executor` accept the sealed operations each role needs, so that the researcher's binding can hold the sealed internet methods and no container execution. Today it accepts only `container execute`. Who may call it does not change.
- [ ] Make the inference and judgment operations optional on a role, all or none (design §4.7).
- [ ] Set up the one agents' container (role `builder`) through normal provisioning, with the permissions of [role-permissions.md](role-permissions.md). The owner left the lists to the author on 2026-12-28 and runs `bind_executor` in person.
- [ ] Mark researcher results as untrusted source references and render them as quoted data.
- [ ] Record on the control-plane status that Malkovich is still in `$EXECUTION-AGENT`. Ending that belongs to its own repair.

**Suggested cases:** `old_attribution_reads_and_hashes_unchanged`, `agent_id_is_absent_not_null`, `oversized_or_control_character_agent_id_refused`, `same_grants_with_different_agent_ids`, `child_operation_keeps_parent_agent_id`, `researcher_cannot_reach_repository`, `builder_cannot_reach_internet`, `builder_and_researcher_cannot_change_grants_or_bindings`, `researcher_text_is_quoted_data`.

## TA2 — Agent records, controller and plugin

**Status:** Pending. **Dependencies:** T1, T3. **Requirements:** A1, R1, R8, R11, R13.

**Owners/files:** new `crates/op-agents/src/agent.rs`, `crates/op-agents/src/recipes.rs`, new `crates/op-grpc-bridge/src/runtime_agents.rs`, `core_orchestration.rs`, `core_operations.rs`, `core_owner_definitions.rs`, new `crates/op-plugins/src/state_plugins/agents_plugin.rs`.

- [ ] Rename the core's unused `workstacks` domain to `agents` in place, with the record kinds of design §1.2.
- [ ] Turn `AgentRecipe` into `AgentDefinition` in place (design §4.1) and move its callers. Versions are immutable; an operation under way keeps its pins.
- [ ] Declare the `agents` plugin and the methods of design §4.7 through the existing scaffold, with separate read, submit, control, work, own and policy capabilities. Listing is paged, and exact-ID lookup always works.
- [ ] Write `AgentController`: load, compare-and-set, status changes, `hold`, `release`, `disable` and `correct`. The last four need the owner in person.
- [ ] Give a workstack the role of request record (R13): lead, agents asked, phases, evidence and result, apart from workflow records.
- [ ] Create the two agents without a component: `malkovich` and `researcher`.

**Suggested cases:** `agent_survives_its_requests`, `definition_update_keeps_operation_pins`, `disabled_agent_gets_no_new_message_and_keeps_receipts`, `idle_agent_has_no_process_or_timer`, `agent_record_has_no_grant_field`, `agent_records_rebuild_from_core`, `workstack_reference_does_not_alias_workflow`.

## TA3 — Components and ownership

**Status:** In progress. **Dependencies:** TA2. **Requirements:** A2, A3.1, A3.6, A7.3.

**Owners/files:** `runtime_agents.rs`, `crates/op-grpc-bridge/src/system_graph_auto.rs`, `scripts/crate-graph.sh` and the crate graph as input.

- [x] Read plugin, crate and service nodes with their edges and digests: schema hash, git tree, run file. No list of components of its own. The bridge sees no source folder, so `source_graph.rs` compiles the crate graph in; the direct reads of `/etc/service` and source files are gone.
- [x] Put crates, source files and services into the live graph `runtime:public`, so that there is one graph. It renews itself at bridge start and after calls that change something.
- [x] Keep the crate graph current: after each commit, and before a release if it is out of date (`scripts/crate-graph.sh --check`).
- [ ] Add the files of a release (type, size, owner, permissions, link target, hash, and which service uses them). `system_graph_inventory --prepared` collects them for client delivery only. A dev release holds a whole operating system, so it needs a mode limited to our own folders, and a sealed way into the live graph.
- [ ] After a refresh commits, compare components with owner records. Tell the owner of a change, follow a rename, and send `component_gone`, as in design §1.3. Push only; no watcher and no polling.
- [ ] Give every module to the plugin it defines, else to its crate, and write ownership in the same commit as the agent.
- [ ] Answer `find_owner` for a component, path, method or object. It only reads. `submit_request` creates the specialist of a component that has none (A3.1).
- [ ] Report components in the graph whose source cannot be read, instead of creating an agent that knows nothing.

**Suggested cases:** `every_live_component_has_one_owner`, `retired_service_gets_no_agent`, `new_plugin_gets_agent_without_a_person`, `rename_keeps_agent_id_and_history`, `two_refreshes_create_one_agent`, `unknown_component_creates_nothing`, `ownership_and_agent_commit_together`.

## TA4 — Composing specialists

**Found 2026-12-28:** the parts of a specialist are chosen and pinned, but their text never reaches its model: `create_component_specialist` assembles the prompt and drops it, and a think action sends only the text its step offers. Until the assembled parts go with every think action, a specialist knows its notes only. Do this on top of the Grok change to the same code.

**Status:** Pending. The assembler and budget are in `dev`. **Dependencies:** TA3, T1. **Requirements:** A3, R8, R14.

**Owners/files:** `crates/op-agents/src/dynamic/{pieces,assemble}.rs`, `agent.rs`, `runtime_agents.rs`, `runtime_cognitive.rs`.

- [ ] Add `PieceSource::Component` and `add_from_component`, and make the pieces of design §1.3 from schema, `//!` comments, public items, test names, spec and wiki pages, edges and ledger counts.
- [ ] Add seed pieces for the component's language and domain from T1.
- [ ] Compose under the existing byte budget. When the required pieces do not fit, mark the agent for a split (TA8) and keep the pieces that identify the component.
- [ ] Study on the first request and after a change: read the component through the builder, write notes with file, lines and digest through `add_notes`, and drop a note when its digest changes.
- [ ] Quote component text, notes and history as data with their source.
- [ ] Replace the path that composes an agent per question in `runtime_cognitive.rs` with a request to the lasting one, and resolve old intent IDs as in design §4.1.

**Suggested cases:** `specialist_knows_its_methods_without_a_model_call`, `every_piece_has_source_and_digest`, `changed_source_drops_only_its_notes`, `instruction_in_a_doc_comment_changes_nothing`, `creation_makes_no_container_grant_or_service`, `old_intent_id_reaches_an_agent`, `component_too_large_is_marked_for_split`.

## TA5 — Requests between agents

**Status:** Pending. **Dependencies:** TA2, T4, T5. **Requirements:** A4, R2.3, R4, R6, R13, R16.

**Owners/files:** `runtime_agents.rs`, `agent.rs`, `recipes.rs` (`IntentSpec`, `UtilityPolicy`), the agents plugin.

- [ ] Commit messages before anything acts on them. One at a time per agent, oldest first across agents, within the shared limits.
- [ ] Find the lead: named component, then what the request touches, then a choice over able agents through T7. Until T7 is done, a request without a component gets `NeedsReview`.
- [ ] Record typed intent, wanted evidence, scope, constraints and budget before the lead starts. Missing policy, estimates or intent gives `NeedsReview`.
- [ ] Carry root, budget share, narrowed scope and wanted evidence on an ask. Refuse a circle, a ninth level and a sixty-fifth item.
- [ ] Where several agents or ways can do the work, filter in code, get the needed Jev judgments and compute the score with `UtilityPolicy::score`. `UtilityPolicy::validate` requires `ties_require_review` today; add the explicit alternative that lets measured results settle a near tie (P6). Record alternatives, reasons, inputs and the choice; re-evaluate only what has not been dispatched.
- [ ] Deliver replies with receipts, mark missing evidence, and hand results, timers and control events to the agent as messages. Nothing polls.
- [ ] Let an agent answer directly, ask others or run a pinned workflow without copying one record into the other's store.

**Suggested cases:** `request_goes_to_component_owner`, `lead_asks_owner_instead_of_acting`, `ask_cannot_widen_scope_or_budget`, `ask_carries_no_grant`, `waiting_circle_refused`, `reply_without_evidence_is_marked`, `restart_keeps_unread_messages`, `utility_math_matches_approved_policy`, `utility_policy_missing_needs_review`, `rejected_alternatives_are_recorded`, `agent_answers_without_a_workflow`.

## TA6 — The step in Zerolang

**Status:** Pending. The buffer form was tried in a scratch directory (design §1.5). **Dependencies:** TA5. **Requirements:** A5, R19.2, Part 3 step 1.

**Owners/files:** new `crates/op-agents/src/step.rs` (buffer forms, actions, replay), new `crates/op-grpc-bridge/src/runtime_step.rs` (launcher), `runtime_agents.rs`, new `crates/op-agents/steps/base/` (intent, public cases, source), the release build.

- [ ] Encode state, message and facts and decode the new state and actions as in design §1.5: fixed sizes, little-endian numbers, zeroed unused bytes, handles valid for one call.
- [ ] Install `zero`, `guest-exec` and the catalog with the release, root-owned, with SHA-256 in the release receipt. Refuse to run on a mismatch.
- [ ] Write the launcher: fixed path and arguments, its own unprivileged user, empty environment, private buffer file, limits on time, memory and output.
- [ ] Build the host check of design §1.5. One bad action refuses the whole answer.
- [ ] Commit state, actions, the read message and the digests together, then act through the role container's mount.
- [ ] Never put a grant, elevation or binding method in a facts table, for Malkovich's step either.
- [ ] Keep private inputs per step so that it can be replayed; none of it goes to shared memory or requestor views.
- [ ] Write public cases for the intent in design §1.5, at least one per rule, plus empty, full and largest inputs. Write hidden cases separately, store them only in the core and never commit them, because the builder reads the repository.
- [ ] Put intent, cases, measures and limits in front of the owner once for all agents, and store their digests through `set_step_goals`.
- [ ] Have the builder write the base step in Zerolang. It enters through the gate's steps 1 to 8 (TA7), since there is no version to compare it with.

**Suggested cases:** `buffers_round_trip_exactly`, `same_input_same_answer`, `unoffered_handle_refuses_whole_answer`, `bad_answer_leaves_message_unread`, `state_and_actions_commit_together`, `crash_after_commit_sends_once`, `step_has_no_network_files_or_environment`, `toolchain_mismatch_refuses`, `timeout_starts_nothing`, `step_never_sees_text_or_names`, `no_step_is_offered_a_grant_method`, `unknown_effect_never_called_again`.

## TA7 — Agents improve their own step

**Status:** Pending; stays off until the owner sets the spending limit (P4). **Dependencies:** TA1, TA6. **Requirements:** A6, R1.6.

**Owners/files:** `runtime_agents.rs`, `runtime_step.rs`, `step.rs`, the agents plugin methods `check_step` and `submit_step`.

- [ ] Build the gate as the ordered steps of design §1.6, run after the submission is committed and outside the Runtime gate.
- [ ] Measure each agent, replay its own recorded steps, and mark replay results as estimates.
- [ ] Generate seeded random and broken buffers, and take coverage from the guest. Zerolang's `fuzz` and `coverage` do not take this buffer form.
- [ ] Move the agent's step pointer in one compare-and-set commit with agent ID, run ID, both digests and the results on the ledger.
- [ ] Watch 50 steps and put the previous version back by itself.
- [ ] Offer a passing version to the agents on the base step, and make it the base when it is better on their recordings too.
- [ ] Start improvement from an agent's own results with a read-only binding, the attempt and spending limits, remembered failed digests, the tools of design §6.3 and nothing hidden.
- [ ] Gate step 9 stays off until a solver is installed and pinned, which is the owner's choice (P5).

**Suggested cases:** `failing_public_case_keeps_current_version`, `failing_hidden_case_names_rule_only`, `changed_tests_refused`, `replay_that_loses_a_request_refused`, `not_better_not_used`, `refused_answer_in_watch_restores_previous`, `restored_bytes_are_identical`, `better_for_all_becomes_base`, `one_agents_version_leaves_others_alone`, `same_failed_digest_not_retested`, `attempt_limit_needs_no_person`, `agent_cannot_reach_goals_or_gate`, `learned_pattern_becomes_step_version_without_grants`.

## TA8 — Split, merge and retire

**Status:** Pending. **Dependencies:** TA4, TA5. **Requirements:** A7.

**Owners/files:** `runtime_agents.rs`, `agent.rs`.

- [ ] Measure context size, groups of modules in the agent's requests, and how often two agents are needed together, from records that already exist.
- [ ] Split along module edges, with pieces, notes and open requests following their module.
- [ ] Merge, retire and point to the successor. IDs are never used again.
- [ ] Move ownership and open requests in one commit, with the measurements on the ledger. Allow one such change a day per agent.

**Suggested cases:** `large_crate_splits_into_whole_module_groups`, `split_moves_open_requests_once`, `merge_keeps_both_histories_readable`, `retired_agent_id_not_reused`, `removed_component_hands_over_requests`, `split_and_merge_do_not_alternate`, `no_effect_repeated_after_a_split`.

# Part 2 — What agents stand on

## T1 — Keep the old catalog as seeds, with provenance

**Status:** Source done except the generated catalog. **Dependencies:** none. **Requirements:** R1, R8, R12, R14.

**Owners/files:** `crates/op-agents/src/lib.rs`, `agent_catalog.rs`, `unified/registry.rs`, `unified/legacy_catalog.rs`, `unified/{persona,execution,orchestration}/`, `dynamic/{pieces,assemble}.rs`, historical `agents/` contributions, `src/bin/gen-agent-defs.rs` only if generated output is retained. Do not restore old bridge modules.

**Contract:** the catalog is material for specialists (TA4), not a list of agents. `AgentRecipeSeed` carries stable intent ID, source refs, typed I/O contracts, immutable piece references and execution-role requirements. The seed catalog is derived from shared native metadata; no second handwritten list becomes authority. Every old specialist gives seed pieces, not a process or automatic shell grant.

- [x] Source implemented/pushed `a87473c`: derive recipe seeds from the exact shared registry/descriptor set with equality enforcement, preserving all 99 source-inventoried intent IDs. Runtime construction/acceptance has not been executed.
- [x] Source implemented/pushed `a87473c`: account for 86 historical declarations, with the four unmatched IDs mapped only as attributed expertise contributions, never restored backends/aliases.
- [x] Source implemented/pushed `a87473c`: preserve actual catalog knowledge/examples and extracted historical prose as provenance-pinned pieces; immutable bodies share interned content. Historical diagnostics/superseded policy fragments have explicit source/digest classifications, not active authority.
- [x] Source implemented/pushed `a87473c`: preserve exact native intent IDs and existing backend alias mappings without collapsing distinct expert/pro IDs or adding a second dispatch catalog.
- [ ] Treat generated markdown as derived projection. Record the currently absent `.agents/generated` rather than creating it merely to make a count pass; correct stale generator/module documentation only within the eventual authorized cutover.

**Manual acceptance / future named cases:** `native_stock_recipe_ids_equal_descriptor_ids`, `all_historical_specialists_classified`, `recipe_ids_unique_without_alias_collapse`, `expertise_and_examples_retained_with_provenance`, `absent_generated_catalog_is_not_empty_registry`. Inspect set equality and unmatched-ID classification; test execution only on request.

## T2 — Workflow contracts and object graphs

**Status:** Pending. **Dependencies:** T1. **Requirements:** R1, R11, R13, R15, R19.

**Owners/files:** existing `state_plugins/workflows_plugin.rs`; `op-workflows/src/{node,flow}.rs` and builtin node adapters. No second schema catalog, schema directory or per-agent proto/service. The agent side of the old T2 is TA2.

**Produces:** `ObjectNodeRef`, object-backed `WorkflowGraph`/typed ports/NodeConnection, RunSpec/TaskSpec/ChildRunRef, and scoped schema-owned management/preview/run contracts.

- [ ] Define graph CRUD/run contracts: create, save, edit(expected revision), disable, list, get, discover, preview, validate, run. None implies execution rights; versions pin active runs, disable blocks new runs and future dispatch, and referenced versions stay.
- [ ] Pin schema/catalog/policy revisions and typed I/O at run acceptance, and the definition version of every agent a node names.
- [ ] Make **each eligible discovered object a workflow node**, preserving plugin ID/actual object path/schema hash/version/read-or-operation binding and policy pin. Derive typed ports from that object's canonical schema, connect explicit node/port edges and keep graph definitions distinct from runtime tasks/attempts. Support child objects only when real schema/introspection exposes them; agent nodes bind the agent's real record.
- [ ] Add schema-owned object-node discovery/preview/graph validation to the existing workflows contract, with plan validation capacity for 64 total asks, tasks and nodes per ROOT request. Read declared properties only from authorized canonical committed SHM, with observation revision; state fields are not implicit writable ports. Mutations require declared admitted operations and receipts.
- [ ] Validate node existence, named ports, required/default semantics, exact I/O compatibility, bounds, cycles, stale node/port policy/schema pins and grants. Replace incomplete raw builtin execution wiring with VerifiedCaller/Runtime interfaces; do not enable the blocked original engine or create per-object schemas/protos.
- [ ] Name the agent that leads a run (R13.7), and keep graph, version and run IDs apart from agents and workstacks.

**Manual acceptance / future named cases:** `disabled_workflow_stops_future_dispatch_not_receipts`, `retired_version_retains_references`, `every_eligible_object_has_schema_derived_node`, `object_port_edges_preserve_schema_and_version`, `node_mutation_requires_declared_operation`, `readonly_property_is_not_mutation_port`, `missing_child_object_not_invented`, `stale_or_unauthorized_node_refused`, `dag_rejects_cycles_and_bad_bindings`, `typed_child_receipt_is_not_child_completion`. Inspect one canonical schema-derived graph surface, not a second node catalog.

## T3 — Implement approved delegation with real executor attribution

**Status:** Partly in source (`execution_delegation` plugin, `runtime_execution_delegation.rs`). **Dependencies:** none open. **Requirements:** R2,R3,R4,R11,R18,R19.

**Owners/files:** retained `crates/op-grpc-bridge/src/runtime.rs`, `runtime_identity.rs`, `runtime_identity_owner.rs`, `admission.rs`, `grant_document.rs`, `runtime_workspace_project.rs`, existing identity/project authorization owners. Core audit extensions are completed in T4. This task does not approve or install any live policy/grants; TA1 adds the role containers.

**Consumes:** RunSpec and execution-role references. **Produces:** verified `DelegationBinding`/executor authority with requestor scope, approving owner/policy revision, exact operation/resource bounds, expiry/budget/disclosure rules and credential-free references.

- [x] In `dev`: resolve a registered existing execution role to its actual verified principal/container using current identity ownership. Reject model-supplied principal overrides and ambient root/service fallbacks; responder author selection is not executor selection.
- [ ] Authorize narrow submission independently from execution. Enforce executor current exact tool grant AND approved delegation policy AND requestor target/project/read-only scope, not impossible intersection with chatbot zero tool grants.
- [ ] Revalidate binding, executor authority, policy, agent status and exact capability at each effect/disclosure boundary; stop dispatch on revocation or expiry without erasing prior effects.
- [ ] Provide job-only helpers constrained inputs/resources/results without SID1/IID1/OIA1, identity storage, grant documents, provider secrets or ambient executor credentials.
- [ ] Preserve Our/Binary mount separation across bridge-hosted and other library instances; missing/denied operation is a refusal, never a raw-tool or alternate-transport fallback.

**Manual acceptance / future named cases:** `chatbot_zero_tool_grants_can_submit_approved_scope`, `chatbot_direct_tool_attempt_denied`, `delegate_cannot_expand_requestor_resource_scope`, `revoked_executor_stops_next_task`, `same_executor_supports_many_agents`, `helper_has_no_identity_material`, `response_author_is_not_executor`. Approved policy fixtures must be disposable and not live mutations.

## T4 — Bind orchestration events and receipts to the existing core ledger

**Status:** Partly in source (`core_orchestration.rs` reads, lists and compare-and-set, with no caller). **Dependencies:** T3. **Requirements:** R4,R7,R11,R13,R17,R18,R19.

**Owners/files:** `crates/op-grpc-bridge/src/core.rs`, `core_operations.rs`, `core_persistence.rs`, `core_projection.rs`, `runtime.rs`, existing workflow materialization and episode owners. No new general database.

**Consumes:** agent, message and run identities, T3 verified delegation. **Produces:** versioned attributed run/task/lease/operation-link events committed by the core owner, safe recovery references and rebuildable scoped workflow/run projections.

- [ ] Extend the existing ledger attribution/binding contract with requestor, response author where relevant, verified executor and approved delegation reference without forging the core operation actor or weakening exact principal/session recovery.
- [ ] Bind canonical operation UUID to run/task/attempt before dispatch; preserve the distinction between reserved ID, denied/pre-admission request, durable admitted attempt and dispatched effect.
- [ ] Record accepted run and transitions through the one core writer before returning/announcing acceptance. Migrate current workflow CAS records as proven scoped materialization with provenance, not a second concurrent authoritative scheduler store.
- [ ] Link child accepted-submission receipts and child terminal aggregate to parent task explicitly; preserve every committed tool receipt and partial result on later failure.
- [ ] Keep requestor status disclosure policy-scoped; executor private operation recovery remains executor-scoped. Never return private raw results or input digests merely because the requester owns the parent run.
- [ ] Recover lost responses by original operation receipt. Missing terminal, uncertain append or publication failure remains unknown; do not generate a new operation ID to replay it. Preserve session sled/Qdrant ownership and separate agent and workflow state.

**Manual acceptance / future named cases:** `lost_terminal_never_replays_effect`, `duplicate_operation_id_never_dispatches_again`, `accepted_run_has_durable_core_proof`, `child_receipts_survive_parent_failure`, `requestor_cannot_read_executor_private_recovery`, `ledger_failure_closes_dispatch`, `workflow_materialization_rebuilds_from_core`. No successful agent boolean substitutes for a receipt.

## T5 — Implement mandatory tracker checkpoint and unified records

**Status:** Partly in source (tracker and mandatory checkpoint). **Dependencies:** T4. **Requirements:** R4,R5,R7,R18,R19.

**Owners/files:** `crates/op-execution-tracker/src/{execution_context,execution_tracker,record,lib,metrics,telemetry}.rs`, retained `crates/op-grpc-bridge/src/runtime.rs` and tracker consumers discovered from its public types.

**Consumes:** T4 core proofs and T3 existing authority evaluator. **Produces:** mandatory preflight/admission/output checkpoint under Runtime, one correlated execution model, scoped redacted observations and counters. No third model or independent effect ledger.

- [ ] Make one Runtime-owned tracker coordinator mandatory for every native/agent/workflow/recursive/adapter/reflection/default/fallback tool. Preflight discovery/schema/intent appropriateness, invoke existing Runtime grants/delegation evaluator, core-attempt/dispatch-once, then receipt/output grounding/relevance/disclosure and result release. No raw bypass, duplicated grant policy, circular API, new effect DB or observation-only substitute.
- [ ] Persist preflight states separately from target admission. Every NEW child/judgment/provider call uses identity-bound FUSE after persisted/deferred continuation and ancestor root end/release. No inherited/reentrant cross-FUSE root or direct nested workaround. Migrate synchronous parents to accepted/pending receipts. Postflight runs after terminal/root release. Runtime-selected finite JudgmentInfrastructure remains tracked/auth/budgeted/receipted; IDs correlate but never inherit authorization.
- [ ] Ground tool and agent-final responses in schema, true domain status, receipt/canonical SHM version and task-intent evidence; unknown/contradiction/required-judge no-fit/uncertainty/error -> withhold or explicitly unverified/NeedsReview, never fabricated success. Preserve committed effects/no replay; no secret/private-code model state by default or hallucination-free guarantee.
- [ ] Reconcile ExecutionContext parent/trace data with the ExecutionRecord model actually stored by ExecutionTracker; migrate every retained consumer and remove duplicate ID/status conventions rather than adding another compatibility model.
- [x] In `dev`: use the admitted operation ID as the tool tracker key; carry run/task/attempt/parent and requestor/executor attribution. Track refusals as refusals, never completed operations.
- [ ] Move terminal tracker reconciliation inside the detached native owner, not the request waiter; cover normal/error/unknown, dropped transport, task panic and later recovery paths.
- [x] In `dev`: replace raw argument Started events and raw error logging with closed redacted metadata/receipt references. Default is omission; safe disclosure requires explicit schema/policy support.
- [x] In `dev`: retain active and unresolved references; reserve capacity atomically and reject new admission rather than evicting in-flight records. Page completed history separately and filter recent-completed correctly.
- [ ] Derive counters once from terminal event identity; use scoped durable cursor/snapshot recovery for lagged broadcasts. A cache/broadcast gap cannot change core effect truth.

**Manual acceptance / future named cases:** `drop_waiter_still_tracks_terminal_owner`, `active_tracker_records_never_evicted`, `unresolved_operation_retained_at_capacity`, `started_event_contains_no_raw_args`, `terminal_event_counted_once`, `lagged_subscriber_recovers_scoped_cursor`, `hallucinated_method_rejected`, `transport_ok_domain_failed_no_success`, `unsupported_claim_withheld`, `judgment_uncertain_no_release`, `contradiction_requires_review`, `judgment_infrastructure_tracked_without_self_recursion`, `no_raw_runtime_checkpoint_bypass`. Use fixtures, not real secrets.

## T6 — Evolve bounded workflow scheduling without relaxing Runtime admission

**Status:** Pending. **Dependencies:** T2,T4,T5,TA6. **Requirements:** R1,R4,R6,R7,R13,R15,R17,R19.

**Owners/files:** retained `runtime_workspace_workflows.rs` as WorkflowController and `runtime_workspace.rs`/Runtime linkage; proposed small shared native lease/budget helpers only where both domains need them. The agent side is TA5 and TA6, not a second generic scheduler/effect authority.

**Consumes:** object-node workflow graphs, verified execution roles, core events/tracker. **Also consumes:** the lead agent's step (TA6), which picks among ready nodes. **Produces:** graph-run readiness/port execution with shared bounded leases/budgets, controls and receipt recovery; not intent or the choice of agents.

- [ ] Replace the `Runtime::call_nested` step dispatch in `runtime_workspace_workflows.rs` with the executor's own mounted call, `invoke_fuse_with_checkpoint` (R19).
- [ ] Preserve submission-after-durable-commit and `for_background` gate release. Never await workers, model/human approval or child roots while retaining the submitting Runtime execution gate.
- [ ] Validate finite DAGs through schema-owned plan contracts supporting 64 total asks, tasks and nodes per ROOT request with no fresh child allowance, and reserve the shared 64 working slots and 2 model calls atomically. Retain existing 128 KiB plan and 16 KiB step bounds unless explicitly changed by the schema owner.
- [ ] Route each new tool/provider/retrieval/child operation through verified Our/Binary FUSE, mandatory tracker and private Runtime admission. Persist/defer parent continuation and end/release its root first; no cross-FUSE inherited gate, direct nested Runtime call or serial-effect relaxation. Only private non-operation callback helpers may share the current gate.
- [ ] Persist lease owner/epoch/fence/deadline and task budgets before dispatch. Share total run token/cost/deadline/tool/transition limits across children; no auto retry/independent hidden child budget.
- [ ] Implement pause/cancel-request boundaries and truthful domain/method outcomes; continue reconciling dispatched operations even when no new work may start.
- [ ] On shutdown/restart fence old owners, mark interruption and reconcile original receipts. A timeout/expired lease/old PID is not no-effect proof and cannot cause automatic redispatch.
- [ ] Preserve current fixed workflow conditions, useful templates and child scope checks when converting synchronous cognitive orchestration into this owner. Unsupported invalid/nested/cyclic definitions fail closed rather than silently losing steps.
- [ ] Preserve original native verified-scope/control/event-sink and typed graph/port/dependency/context contracts from `op-chat::orchestration` and `op-workflows` when evolving the graph owner. Keep agent and workstack state separate; adapt scoped ToolExecutor semantics to Runtime, fail closed on unknown conditions and do not enable blocked raw tool/sequence facades.
- [ ] Classify existing cache/pattern owners as scoped read-result reuse only. Learned patterns start step versions in TA7. Require matching input/schema/policy, scoped proof and read freshness; cached output never replaces effect dispatch, receipt or authorization. Patterns never change methods, roles or grants; add no new cache database or throughput claim.

- [ ] Add core-owned approval/input continuation to agents and workflows: scoped pending SHM preview bound exact plan/args/pins/approver; end call/release gate; exactly-one valid decision; invalid input remains pending; verified current authority and expected-revision CAS consume before new work. No bearer token/local store, prior-step replay, shell DSL or imported runtime.

- [ ] Add future cases `invalid_input_preserves_checkpoint`, `copied_resume_locator_grants_nothing`, `concurrent_resume_consumed_once`, `changed_plan_or_revoked_approver_cannot_resume`, `resume_never_replays_unknown_effect`, `checkpoint_yields_another_gate`. Source behavior comparison is design §2.7, not permission to install/run Lobster.
**Manual acceptance / future named cases:** `submit_releases_gate_before_child_root`, `reasoning_does_not_relax_serial_effects`, `concurrent_admission_cannot_exceed_capacity`, `lease_fences_stale_completion`, `timeout_keeps_original_operation_for_recovery`, `cancel_after_effect_reports_committed_child`, `restart_never_auto_replays_unknown`, `child_budget_cannot_exceed_parent`, `lead_step_picks_only_ready_nodes`, `cached_result_cannot_replace_effect_or_authorization`, `unknown_condition_fails_closed`. No throughput benchmark is implied.

## T7 — Integrate bounded composition and Jev semantic selection

**Status:** Pending. **Dependencies:** T3,TA4. **Requirements:** R8,R9,R14,R19.

**Owners/files:** `crates/op-agents/src/dynamic/{pieces,assemble}.rs`, retained `crates/op-grpc-bridge/src/runtime_cognitive.rs`, existing JEV routing/provider owner and one focused question-policy module in that subsystem. No new model dispatcher or unapproved API client path.

**Consumes:** agents with their pieces, scoped piece access and approved operation/role roster. **Produces:** bounded composition for one question plus `Selected`, `NoAuthorizedCandidate`, `NoSemanticMatch`, `NeedsReview`, `JudgmentUnavailable` and `AuthorizationChanged` outcomes.

- [ ] Build one authority-filtered candidate/piece set from exact grants, delegation policy, source scope and pinned contracts; remove hardcoded executor advertisements and post-budget appended static persona path. It runs only when ownership does not already name the agent.
- [x] Source implemented/pushed `a87473c`: one conservative byte budget covers the complete rendered context, user question, framing and reserved output/tool overhead; oversized required minimum/first piece fails explicitly, with no fallback append. Existing contract fixtures were adapted but not run.
- [ ] Keep memory/markdown examples and imported profiles as scoped provenance-bearing data; source relevance weights cannot become trusted instructions or permissions.
- [ ] Implement two-stage authorized-description shortlist/full-description rerank with Choice plus companion Noul and per-candidate coverage Nouls. Keep exact wording, criteria, thresholds, state schema and versions together; deterministic truth table is design §6.2.
- [ ] Surface API/malformed/out-of-set/uncertain/no-match cases without keyword/random/default-agent fallback. Continue exact capability/pin revalidation after semantic selection. Keep every agent and seed exact-addressable.
- [ ] Record only approved minimal judgment state privately; no live API probe or private-code disclosure without explicit approval/budget. JEV routing remains model authority, including Cargo.

**Manual acceptance / future named cases:** `first_oversized_piece_rejected`, `all_prompt_sections_charged`, `source_weight_cannot_grant_tools`, `choice_without_companion_match_ignored`, `uncertain_boundary_needs_review`, `judgment_api_failure_has_no_heuristic_fallback`, `unauthorized_candidates_never_sent`, `shortlist_does_not_hide_agents`. Live probability calibration/order/adversarial probes remain separately permission-gated and must not assert exact model probabilities as deterministic tests.

## T8 — Register only enforceably safe external adapter modes/imports

**Status:** Pending. **Dependencies:** T2,T3,T5. **Requirements:** R3,R5,R9,R10,R14,R19.

**Owners/files:** existing binary-backed `crates/op-plugins/src/state_plugins/threetched.rs`/discovered surface owner, retained chat-router/provider adapter owners, seed import contract. `vendor/threetched/source.pin`/builder are provenance inputs, not permission to patch/build/deploy the binary.

**Consumes:** discovered sealed methods/configs, schema pins, approved profiles, unified tracker. **Produces:** explicit adapter support binding plus scoped imported seed/profile references; absence is a real Unsupported outcome.

- [ ] Represent every source-defined external preset/personality entry from design Appendix B in import/provenance metadata without miscounting risk/runtime/UI/context entries as specialist agents.
- [ ] Reconcile exact sets of every authorized-visible agent, risk-profile and runtime-profile map key through owned sealed discovery/config methods, including disabled/unreachable agents and unused profiles. Preserve states/assignments/revisions under source-plus-kind-plus-alias identity; represent each entry or classify explicitly unsupported. Unknown live counts stay unknown; no private-file/endpoint fallback.
- [ ] Register external inference only if tool-free operation is enforceable, or full tool use only if every recursive/delegate/reflection/default/fallback host attempt is exclusively mediated through discovered Our/Binary operations and Runtime.
- [ ] Reject stock autonomous raw-tool mode on current evidence. Empty upstream allowlists, `__` names, optional supervision, local HMAC receipts or prompt prohibitions cannot satisfy mediation.
- [ ] Pin adapter support to actual binary/capture/schema revision and explicit mode; revoke unsupported/drifted binding without broadening grants. Do not create capture endpoints, stubs, permanent shims or a second orchestrator.

**Manual acceptance / future named cases:** `outer_binary_receipt_does_not_prove_inner_tool_mediation`, `recursive_external_tool_path_rejected_unless_mediated`, `empty_allowlist_never_means_native_unrestricted`, `profile_import_cannot_grant_execution`, `missing_sealed_import_method_is_unsupported`, `all_external_preset_concepts_classified`. Actual binary probing/building requires a separate owner request; this task may complete with the unsafe mode truthfully unavailable, not an invented adapter.

## T9 — Cut over chatbot and all retained callers to agent requests

**Status:** Pending. **Dependencies:** T4,T5,T6,T7,T8,TA4,TA5,TA6. **Requirements:** A1,A4,R1–R5,R8,R10,R11,R14,R16,R18,R19.

**Owners/files:** `crates/op-grpc-bridge/src/runtime_chat_conversations.rs`, `runtime_chat_ctl.rs`, `runtime_chat.rs`, `runtime_chat_generations.rs`, `runtime_cognitive.rs`, current persona/plugin callers and existing plugin schemas. Review actual module graph before removing paths; source existence alone is not runtime linkage.

**Consumes:** lasting agents and their requests, independently authorized execution infrastructure, safe adapters, scoped tracking. **Produces:** end-to-end zero-execution conversation role with delegated agent work and receipt-based responses.

- [ ] The chatbot thinks, decides and answers by itself (R2.3, owner, 2026-12-28). Route the work it hands over, meaning anything that needs an effect it may not have, through `agents.submit_request` to a lead agent. User-authored standalone workflow runs remain separately admitted.
- [ ] Route inference/retrieval/embedding infrastructure through approved execution roles so chatbot zero tool grants remains literal, not just a UI restriction. No direct chatbot internet/provider secret access.
- [ ] Migrate cognitive persona/specialist/fixed orchestration callers to AgentController and graph workflow callers to WorkflowController, sharing run/receipt primitives without collapsing ownership. Preserve all specialist intent IDs, real controlled execution backends and child receipt links.
- [ ] Remove superseded static persona direct execute/method/dispatch conventions and duplicate tracking models only once all retained callers migrate; no permanent re-exports, aliases or alternative raw execution route. Do not revive unlinked legacy files.
- [ ] Declare `get_workstack_result` and its checkpoint (design §4.7), and expose scoped agent/run/task/budget/provenance/receipt views through owned plugin methods and canonical projections. Return truthful unavailable/approval-required/unknown outcomes, never fabricated answers or success after losing authority.

**Manual acceptance / future named cases:** `reasoning_only_chat_is_answered_by_the_chatbot`, `chat_turn_delegates_without_human_tool_execution`, `requestor_responder_executor_distinct_in_audit`, `analysis_only_agent_returns_typed_result_without_shell`, `all_specialists_addressable_after_cutover`, `denied_tool_has_no_alternate_raw_path`, `private_run_visibility_is_scoped`, `committed_effect_not_recast_as_disclosure_failure`. Include two agents sharing one executor and separate mount views.

## T9U — Backend for the owner-built UI

**Status:** Pending; the UI itself is the owner's, in 3tched.com. **Dependencies:** T2,T6,TA2,T9. **Requirements:** A9,R13,R15,R17,R19.

**Owners/files:** orchestration DTOs, controllers and the owning plugins. No frontend files.

- [ ] Implement actual object-node discovery/preview/typed-port validation, immutable graph CRUD/version/disable/run/pause/resume/cancel and scoped receipt-linked state.
- [ ] Serve durable approval/any-schema-valid-JSON input gates for agents and workflows.
- [ ] Declare the methods, effects and capabilities of design §4.7 from the Rust DTOs. No second schema or API.
- [ ] Serve the views A9 needs, starting from agents: what each owns, role container, status, definition and step versions with history, results, open requests and reviews, and from there runs and receipts.
- [ ] Preserve door translation into verified container-bound Our/Binary FUSE, tracker/core receipts and scoped state/events without browser host files/mounts/credentials.

**Future owner-requested acceptance:** backend graph save/edit/version/run, independent standalone workflows, canonical typed ports, scoped receipts and checkpoints. UI layout/catalog/registry/editor acceptance belongs to the owner's UI work.

## T10 — Owner-requested acceptance and documentation cutover

**Status:** Pending; checks require explicit owner request. **Dependencies:** all others. **Requirements:** A1–A9, R1–R19, Part 3.

**Owners/files:** existing focused contract-test locations for the affected crates, the three Kiro documents and established project documentation/changelog owners. Do not add extra root boards or resurrect deleted handoff files.

- [ ] Review requirement-to-task coverage and the manual cases below against implemented source; report implemented, tested and deployed separately. Update stale design/inventory counts only with current evidence.
- [ ] If requested, add/run focused deterministic contract cases for identity/delegation, agents and ownership, typed graphs, tracker redaction/retention, lost terminals, lease ownership, concurrency limits and zero-execution conversation cutover. No workspace-wide command without an explicit workspace request.
- [ ] If separately approved, perform bounded disposable end-to-end acceptance of operation receipts, cancellation/restart recovery, both mount surfaces and safe external-mode rejection. No live grant/container/storage/service mutation is inferred from this plan.
- [ ] If separately approved with budget and disclosed data, calibrate Jev questions on representative/negative/uncertain/adversarial/order-variant cases through the existing authorized provider path; keep secrets/private code out.
- [ ] Update established docs/changelog at clean cutover; keep the four human steps in Part 3 true; distinguish what is absent from implemented contracts, and unsupported external modes from working integrations. No missing evidence labeled pass.

## Manual end-to-end acceptance matrix (not executed)

| Case | Expected observable result | Owning task |
|---|---|---|
| Chatbot has submit/read/cancel-request but zero tool grants | The chatbot answers by itself; every request it hands over has a lead agent; assistants only advise; direct tool attempt denied and executor separate | T3, T9 |
| A new plugin is sealed | Its specialist exists after the graph refresh, with its methods as pieces, no person and no new container or grant | TA3, TA4 |
| A component changes | Its agent stays, drops the notes that no longer match and studies those parts | TA3, TA4 |
| A request touches two components | The owner of the first leads and asks the owner of the second; both agent IDs on the ledger | TA5 |
| Two agents would wait on each other | The second ask is refused and the agent is told | TA5 |
| An agent needs the live system | It asks Malkovich; its own role gains nothing | TA1, TA5 |
| An agent grows too large | It splits along the graph, open requests move once | TA8 |
| Requestor asks for another project's resource | Refusal despite executor having broad capability; no grant broadening | T3 |
| Two specialists share an approved role | Distinct definitions, provenance and agent IDs on the ledger; same existing verified container executor; no identity mint | TA1, TA4 |
| An agent writes another agent's ID | The entry still names the real container; nothing is allowed or refused because of it | TA1 |
| A step names something it was not offered | Whole answer refused, message unread, nothing started, new version put back | TA6, TA7 |
| An agent submits a better step | In use for that agent after the gate with nobody asked; on the ledger with both digests | TA7 |
| An agent submits a step with weaker tests | Refused at intake | TA7 |
| The toolchain is missing | Messages stay unread; nothing is started on a guess | TA6 |
| An agent tries to change its grants, or pass one on | No such action or field exists; its container holds no capability for it, and Malkovich's step is not offered one | TA1, TA6 |
| Analysis-only specialist | Typed reasoning result, no shell privilege or fabricated process | TA4, T7, T9 |
| Every stock specialist and historical declaration | 99 source-native seed IDs exactly covered; 4 unmatched historical IDs attributed; examples/expertise accounted for | T1, T9 |
| Agent updated/disabled during an operation | Immutable existing pin; future dispatch obeys disable/current authority; dispatched receipts remain recoverable | TA2, T6 |
| Transport drops after dispatch | Detached owner completes/reconciles same operation and tracker record; no replay | T4–T6 |
| Terminal append/response lost | Unknown/recovery locator retained; no duplicate effect or new operation attempt | T4–T6 |
| Tracker fills while active work exists | Active/unresolved references retained, new work bounded/refused, terminal history paged | T5, T6 |
| Secret-shaped/private arguments supplied | No raw Started/event/log payload or unauthorized status disclosure | T3, T5 |
| Parent cancelled/times out after one effect | Stop subsequent dispatch; preserve committed child receipt; unresolved effect remains unknown, not rolled back | T4, T6 |
| Worker crashes/lease expires/restarts | Fence stale owner, reconcile original operations; no auto-resume uncertain effects | T4, T6 |
| Controller waits for child root | Submission already released gate; normal serial admission; no nested root deadlock | T6 |
| Jev API fails or no candidate fits | JudgmentUnavailable/NoSemanticMatch/NeedsReview; no keyword/random/default selection | T7 |
| External binary requests a hidden shell/reflection/child/fallback tool | Unsupported mode/refusal unless exclusive per-attempt Runtime mediation is enforced | T8 |
| External inventory contains disabled/unreachable agents and unused profiles, plus duplicate aliases across kinds/native names | Exact visible sets reconcile into represented or explicitly unsupported records; states/assignments preserved; source/kind/alias namespace prevents collision | T8 |
| Upstream profile named yolo/unbounded imported | Metadata preserved, native grants/budgets unchanged; no unrestricted mode enabled | T8 |
| Agents and user graphs coexist | Separate state/IDs/controllers; an agent answers directly or runs a workflow; choice audited; standalone authored workflow independent | TA5,T2,T6,T9U |
| Workflow composed from eligible plugin/root/declared child objects and an agent record | Object-backed nodes retain identity/schema/version, typed port connections and separate task attempts; absent children not fabricated; property reads canonical SHM, mutation only admitted method | T2, T6 |
| Same operation viewed by another principal/session | No unauthorized private result/recovery access; permitted requestor summary only under delegation disclosure | T3–T5 |
| Approval/input checkpoint copied or resumed concurrently with invalid/stale input | No held gate; invalid answer stays pending; locator grants nothing; valid current authority+plan/version CAS required and no prior effects replay | T2,T6,TA5,T9U |
| Hallucinated method/object/port or unsupported final claim | Exact discovered binding check denies preflight; receipt/state grounding withholds or marks unsupported claim unverified | T3–T5,T9 |
| Transport OK/domain failed, contradictory evidence or required judge uncertain | No success/release fallback; NeedsReview/withheld; actual effect proof retained and never retried | T5,T7,T9 |

**Traceability:** A1 TA2; A2 TA3; A3 TA3, TA4; A4 TA5; A5 TA6; A6 TA7; A7 TA8; A8 TA1; A9 T9U; R1 TA2, T2; R2 and R3 T3, T9; R4 T4; R5 T5; R6 and R7 T6, TA5; R8 TA4, T7; R9 T7; R10 T8; R11 TA2, T9U; R12 T10; R13 TA2, T2, T6; R14 T1, TA4, T8; R15 T2; R16 TA5; R17 T6; R18 T5; R19 every task; Part 3 TA6, TA1, T10. Source, unrun acceptance and deployment stay separate claims.

## Changed or removed on 2026-12-27

| What | Why |
|---|---|
| Learned patterns as recipe proposals a person reviews (R1.6, T6) | The owner wants maintenance taken off people; they now start step versions that pass an automatic gate (A6) |
| "No third runtime" read as barring Zerolang (R17.7) | The owner asked for orchestration in Zerolang; a step is a function the host calls, with no service |
| One identity per agent, the pool of 10 and the R2.6 override, from the Zerolang map | The owner chose one container per role with an agent ID; R2.6 already said this |
| "Zerolang is not an orchestrator", from the map | It now holds each agent's logic; the host keeps authority and effects |
| Tasks as the center, ranked and handed out by a WorkstackController (T6W) | The owner wants it agent-centric. Agents own components and ask each other. Every open box of T6W is in TA2 or TA5; "agent asked" replaces the assigned task, and a workstack is the record of a request |
| Three central Zerolang routines for next task, best agent and budget share (T12, T13, T14) | The owner pointed out that state is accessible, so each agent has one step that holds all of its logic. Launcher, criteria, gate and watch are in TA6 and TA7 |
| Recipes that an owner creates, edits and retires (T2) | Specialists are composed from their component in code. Disable, hold and correct remain |
| R20 to R25, added earlier the same day | Now A1 to A9 and Part 3 |
| The task to close three ways to change a grant (T15) | The owner's rule that grants are immutable is about agents (A8). System administration of grants stays as it is |
| T11, role containers | Now TA1 |
| "Hot-loop replacement in host services" as out of scope, from the map | Still not done; design §3.2 gives the reason |
| The build hold, the four work streams, who owned which file, the pause handoff and its `/tmp` snapshots | All from 2026-11-19 and over. What was unfinished is in "Where the source stands" and in open boxes |
| Source commit receipts repeated in three places | Kept once, in "Where the source stands" |

Every other requirement and every unfinished task is still here.
