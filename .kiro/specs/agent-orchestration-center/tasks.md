# Agent Orchestration Center — Implementation Tasks

**In progress.** Authorized 2026-11-19; consolidated into one specification on 2026-12-27. A ticked box means the code is in `dev` at `5d61a211` or in the commit that ticked it. It does not mean built, tested or deployed. No checks run before deployment; each task lists the suggested cases for the owner to run. Commit and push only your own files after each task, and leave a handoff on the ledger.

**Goal:** preserve user-designed object-node Workflows and behind-the-scenes intent/utility Workstacks as separate native systems, covering every specialist and sharing zero-exec chatbot delegation, Runtime admission, receipts and tracker. Agents share one container per role, their choices are made by Zerolang routines they maintain themselves, and nothing that runs can change a grant.

**Architecture:** evolve WorkflowController for authored graph runs; add the missing native WorkstackController for task intent/utility and direct agent coordination, optionally selecting workflows. Reuse bounded mechanics, registry/pieces, one BridgeCore writer and unified tracker; do not make either domain a universal wrapper or restore raw legacy transports.

**Technology/owners:** Rust, existing `op-agents`, `op-plugins` PluginSchema scaffold helpers, retained `op-grpc-bridge::Runtime`/BridgeCore, `op-execution-tracker` and existing domain/index owners. The `zero` toolchain, pinned, runs the decision routines (design §5.5). No new daemon, database engine, plugin-schema directory, per-persona proto/service, MCP or model dispatcher.

**Mandatory owner correction for EVERY task:** all caller operations enter the identity-bound FUSE operation namespace on separate `3tchedFS`/Our or `threetched`/Binary mounts, including controllers/agents, inference/Jev, graph authoring and checkpoint/resume. Runtime references below mean private post-kernel-callback backing evaluation, never an alternate caller API. Bridge-hosted library mounts are current owner-confirmed behavior (`runtime_bootstrap.rs:87`, `runtime_fuse.rs:261-302,348-426`); take that as given.

- [ ] Across T2–T9U, route each newly initiated operation through the correct identity-bound FUSE surface into mandatory tracker preflight/Runtime authorization/core receipts/output release; migrate any retained direct controller/agent Runtime caller path. No raw socket/RPC/registry fallback or same-process exception. Keep private post-callback helpers private without recursively serializing each helper through FUSE.
- [ ] Future manual cases: `all_controller_and_agent_calls_enter_identity_fuse`, `judgment_and_resume_use_fuse_ingress`, `same_process_runtime_bypass_unreachable`, `our_binary_mounts_remain_separate`, `missing_fuse_operation_has_no_transport_fallback`.
- [ ] Future acceptance: `new_child_fuse_call_waits_for_parent_root_release`, `judgment_fuse_call_has_fresh_authorization`, `synchronous_parent_becomes_pending_continuation`, `correlation_does_not_inherit_authority`, `durable_attempt_precedes_effect`, `ui_door_translates_to_container_fuse`. These cases replace any inherited/reentrant new-call interpretation below.
- [ ] Future manual capacity case: `cold_core_full_tracker_empty_refuses_without_unknown_pollution`; verify durable core capacity is authoritative before a detached tracker hydrates.

**Spec:** read [requirements.md](requirements.md) and [design.md](design.md), including both coverage appendices, before implementing any task. Current source references identify owners, not immutable line numbers for future edits.

### Where the source stands

Design §2.0 has the table. In short: recipes, the context budget, typed contracts, the tracker, the checkpoint, core orchestration records and executor delegation are in `dev`. Commits: `a87473c`, `2a41126`, `7a06c528`, `518e3d6`, `25c4d54d`, `908ee684`, `aee859`, `da5ad1b2`, and later delegation work. Not in `dev`: the workstacks plugin and controller, object graphs in the workflow controller, approval gates, the result getter, the container-owned inference guard, chat entering a workstack, role containers for the builder and researcher, and everything Zerolang.

The unfinished lifecycle code from November (`runtime_workstacks.rs`, `runtime_agent_*.rs`, `op-agents/src/orchestration.rs`) is not in `dev`. `1f053f66` and `1e45ba9a` hold parts of it in history. Read them for ideas and write against the current source.

**Start here:** T15, because it closes a live gap, and T11. Then T2 and T12. T6 can work in order without T12 until the first routine is in use.

## Global constraints and review focus

- Preserve `dev` and shared dirty work. Coding workers must not reset/stash/switch/create branches or worktrees. Work on `dev`, commit with explicit paths, and never stage another workstream's changes.
- Container IS identity. Recipe/profile != worker != container. One container per role with an agent ID inside it; no identities per persona or per run.
- Every accepted user request, including reasoning-only conversation, enters an attributed agent run. Chatbot submits/observes/relays only, with narrow control permissions and no direct answers, native execution or internet rights. Inference/retrieval infrastructure uses independently approved roles, never ambient root/service credentials.
- Every actual tool attempt, including recursive child/reflection/default/fallback paths, must enter unchanged Runtime admission with exact grants, pinned schema and durable receipt correlation. Model text never grants permission.
- TWO SEPARATE FUSE mounts everywhere: `3tchedFS`/Our and `threetched`/Binary. Helpers get no identity secrets.
- Tool effects remain serialized by the existing global Runtime gate. Reasoning concurrency does not authorize relaxing effect locking or bypassing inference admission.
- One core effect ledger. Tracker/index/workflow materialization is not another general state authority. Session sled/Qdrant ownership stays separate and unchanged.
- Initial shared bounds: 64 total expanded tasks/nodes per ROOT request across all child runs and both controllers/domains, 64 aggregate resident active runs, 2 reasoning workers and 32 reasoning transitions; policy supplies concrete token/cost/deadline/tool ceilings. No fresh child/domain allowance or effect replay.
- Tests/checks only on explicit owner request. No live TypeSafe request without explicit approval, spend budget and data disclosure. No secret/private code disclosure. Existing JEV routing selects models.

Highest-impact acceptance focus: (1) zero-grant chatbot can submit but cannot execute; (2) timeout/disconnect/restart cannot repeat effects; (3) active/unresolved tracking cannot be evicted or leak raw args; (4) all 99 stock IDs and 4 historical contributions are accounted for; (5) binary-private tools cannot evade mediation; (6) workstack phases remain a separate domain.

## Dependency graph

`T11` and `T15` have no open dependency; `T3 -> T11` is satisfied by the delegation code in `dev`; `T2 + T11 -> T12 -> T13`, since T2 declares the `workstacks` plugin that keeps routine records; `T12 + T13 -> T6, T6W` for the choices they ask for; `T13 + T6W -> T14`, since an improvement run is a workstack run; `T1 -> T2 -> T3 -> T4 -> T5 -> T6`; `T2 + T3 -> T7`; `T2 + T3 + T5 -> T8`; `T4 + T5 + T6 + T7 + T8 -> T6W`; `T6W -> T9`; `T2 + T6 + T6W + T9 -> T9U`; `T1..T9 + T6W + T9U + T11..T15 -> T10`. T6W is workstack policy orchestration; T9U is the backend for the owner's workflow editor. Two people must not write one file at once.

## T1 — Establish exhaustive recipe seed and provenance coverage

**Status:** Source done except the generated catalog. **Dependencies:** none. **Requirements:** R1, R8, R12, R14.

**Owners/files:** `crates/op-agents/src/lib.rs`, `agent_catalog.rs`, `unified/registry.rs`, `unified/legacy_catalog.rs`, `unified/{persona,execution,orchestration}/`, `dynamic/{pieces,assemble}.rs`, historical `agents/` contributions, `src/bin/gen-agent-defs.rs` only if generated output is retained. Do not restore old bridge modules.

**Contract:** `AgentRecipeSeed` carries stable intent ID, source refs, typed I/O contracts, immutable piece references and execution-role requirements. The seed catalog is derived from shared native metadata; no second handwritten list becomes authority. Every current specialist produces a runnable reasoning recipe, not a process or automatic shell grant.

- [x] Source implemented/pushed `a87473c`: derive recipe seeds from the exact shared registry/descriptor set with equality enforcement, preserving all 99 source-inventoried intent IDs. Runtime construction/acceptance has not been executed.
- [x] Source implemented/pushed `a87473c`: account for 86 historical declarations, with the four unmatched IDs mapped only as attributed expertise contributions, never restored backends/aliases.
- [x] Source implemented/pushed `a87473c`: preserve actual catalog knowledge/examples and extracted historical prose as provenance-pinned pieces; immutable bodies share interned content. Historical diagnostics/superseded policy fragments have explicit source/digest classifications, not active authority.
- [x] Source implemented/pushed `a87473c`: preserve exact native intent IDs and existing backend alias mappings without collapsing distinct expert/pro IDs or adding a second dispatch catalog.
- [ ] Treat generated markdown as derived projection. Record the currently absent `.agents/generated` rather than creating it merely to make a count pass; correct stale generator/module documentation only within the eventual authorized cutover.

**Manual acceptance / future named cases:** `native_stock_recipe_ids_equal_descriptor_ids`, `all_historical_specialists_classified`, `recipe_ids_unique_without_alias_collapse`, `expertise_and_examples_retained_with_provenance`, `absent_generated_catalog_is_not_empty_registry`. Inspect set equality and unmatched-ID classification; test execution only on request.

## T2 — Add plugin-owned recipe lifecycle and typed run contracts

**Status:** Pending. **Dependencies:** T1. **Requirements:** R1,R6,R8,R11,R13,R14,R15,R19.

**Owners/files:** existing `state_plugins/workflows_plugin.rs` for authored graph contracts; proposed `state_plugins/workstacks_plugin.rs` for missing task/intent/utility and recipe owner, using existing scaffold/inventory conventions; `op-workflows/src/{node,flow}.rs` and builtin node adapters; shared `op-agents` metadata. No second schema catalog, schema directory or per-persona proto/service.

**Consumes:** T1 recipe seeds and canonical catalog/PluginSchema/actual object graph. **Produces:** immutable `AgentRecipe`, `ObjectNodeRef`, object-backed `WorkflowGraph`/typed ports/NodeConnection, RunSpec/TaskSpec/ChildRunRef, and scoped schema-owned management/preview/submit/status/control contracts.

- [ ] Define recipe create/update(expected revision)/disable/retire/list/get contracts; distinguish owner-management from chatbot submit/status/cancel-request capabilities. Proposed names in design §4.1 are schema-owned future methods, not calls to assume already exist.
- [ ] Define separate workstacks task/intent/utility/recipe metadata and workflows graph CRUD/run contracts. Workflow create/save/edit(expected revision)/disable/list/get/discover/preview/validate/run never imply execution rights; versions pin active runs. Workstacks expose typed submit/status/control and approved policy references without requiring graph wrappers.
- [ ] Pin exact recipe version, piece digests, execution-role reference, schema/catalog/policy revisions and typed I/O at run acceptance. Updates cannot mutate running definitions; disable blocks new runs/future dispatch; retain in-flight reconciliation and referenced versions.
- [ ] Make **each eligible discovered object a workflow node**, preserving plugin ID/actual object path/schema hash/version/read-or-operation binding and policy pin. Derive typed ports from that object's canonical schema, connect explicit node/port edges and keep graph definitions distinct from runtime tasks/attempts. Support child objects only when real schema/introspection exposes them; agent recipes bind actual plugin-owned recipe records, not per-persona services.
- [ ] Add schema-owned object-node discovery/preview/graph validation to the existing workflows contract, with plan validation capacity for 64 total expanded tasks/nodes per ROOT request shared across all child runs and both controllers/domains, not fresh allowance per child/domain. Read declared properties only from authorized canonical committed SHM, with observation revision; state fields are not implicit writable ports. Mutations require declared admitted operations and receipts.
- [ ] Validate node existence, named ports, required/default semantics, exact I/O compatibility, bounds, cycles, stale node/port policy/schema pins and grants. Replace incomplete raw builtin execution wiring with VerifiedCaller/Runtime interfaces; do not enable the blocked original engine or create per-object schemas/protos.
- [ ] Keep workstack task/intent/phase IDs/state distinct from authored workflow graph/version/run IDs. Add the missing native workstacks contract rather than restoring an old service or putting its state into workflow tables; allow direct agent coordination and optional workflow child refs.
- [ ] Expose complete authorized paged recipe discovery and exact-ID lookup even when a semantic selector shortlists only three candidates.

**Manual acceptance / future named cases:** `recipe_update_pins_existing_run`, `disabled_recipe_stops_future_dispatch_not_receipts`, `retired_version_retains_references`, `every_eligible_object_has_schema_derived_node`, `object_port_edges_preserve_schema_and_version`, `node_mutation_requires_declared_operation`, `readonly_property_is_not_mutation_port`, `missing_child_object_not_invented`, `stale_or_unauthorized_node_refused`, `dag_rejects_cycles_and_bad_bindings`, `typed_child_receipt_is_not_child_completion`, `workstack_reference_does_not_alias_workflow`. Inspect one canonical schema-derived graph surface, not a second node catalog.

## T3 — Implement approved delegation with real executor attribution

**Status:** Partly in source (`execution_delegation` plugin, `runtime_execution_delegation.rs`). **Dependencies:** T2. **Requirements:** R2,R3,R4,R11,R18,R19.

**Owners/files:** retained `crates/op-grpc-bridge/src/runtime.rs`, `runtime_identity.rs`, `runtime_identity_owner.rs`, `admission.rs`, `grant_document.rs`, `runtime_workspace_project.rs`, existing identity/project authorization owners. Core audit extensions are completed in T4. This task does not approve or install any live policy/grants; T11 adds the role containers and T15 the owner check on bindings.

**Consumes:** RunSpec and execution-role references. **Produces:** verified `DelegationBinding`/executor authority with requestor scope, approving owner/policy revision, exact operation/resource bounds, expiry/budget/disclosure rules and credential-free references.

- [x] In `dev`: resolve a registered existing execution role to its actual verified principal/container using current identity ownership. Reject model-supplied principal overrides and ambient root/service fallbacks; responder author selection is not executor selection.
- [ ] Authorize narrow submission independently from execution. Enforce executor current exact tool grant AND approved delegation policy AND requestor target/project/read-only scope, not impossible intersection with chatbot zero tool grants.
- [ ] Revalidate binding, executor authority, policy, recipe status and exact capability at each effect/disclosure boundary; stop dispatch on revocation or expiry without erasing prior effects.
- [ ] Provide job-only helpers constrained inputs/resources/results without SID1/IID1/OIA1, identity storage, grant documents, provider secrets or ambient executor credentials.
- [ ] Preserve Our/Binary mount separation across bridge-hosted and other library instances; missing/denied operation is a refusal, never a raw-tool or alternate-transport fallback.

**Manual acceptance / future named cases:** `chatbot_zero_tool_grants_can_submit_approved_scope`, `chatbot_direct_tool_attempt_denied`, `delegate_cannot_expand_requestor_resource_scope`, `revoked_executor_stops_next_task`, `same_executor_supports_multiple_personas`, `helper_has_no_identity_material`, `response_author_is_not_executor`. Approved policy fixtures must be disposable and not live mutations.

## T4 — Bind orchestration events and receipts to the existing core ledger

**Status:** Partly in source (`core_orchestration.rs` reads, lists and compare-and-set, with no caller). **Dependencies:** T3. **Requirements:** R4,R7,R11,R13,R17,R18,R19.

**Owners/files:** `crates/op-grpc-bridge/src/core.rs`, `core_operations.rs`, `core_persistence.rs`, `core_projection.rs`, `runtime.rs`, existing workflow materialization and episode owners. No new general database.

**Consumes:** T2 run/task identities, T3 verified delegation. **Produces:** versioned attributed run/task/lease/operation-link events committed by the core owner, safe recovery references and rebuildable scoped workflow/run projections.

- [ ] Extend the existing ledger attribution/binding contract with requestor, response author where relevant, verified executor and approved delegation reference without forging the core operation actor or weakening exact principal/session recovery.
- [ ] Bind canonical operation UUID to run/task/attempt before dispatch; preserve the distinction between reserved ID, denied/pre-admission request, durable admitted attempt and dispatched effect.
- [ ] Record accepted run and transitions through the one core writer before returning/announcing acceptance. Migrate current workflow CAS records as proven scoped materialization with provenance, not a second concurrent authoritative scheduler store.
- [ ] Link child accepted-submission receipts and child terminal aggregate to parent task explicitly; preserve every committed tool receipt and partial result on later failure.
- [ ] Keep requestor status disclosure policy-scoped; executor private operation recovery remains executor-scoped. Never return private raw results or input digests merely because the requester owns the parent run.
- [ ] Recover lost responses by original operation receipt. Missing terminal, uncertain append or publication failure remains unknown; do not generate a new operation ID to replay it. Preserve session sled/Qdrant ownership and separate workstack domain state.

**Manual acceptance / future named cases:** `lost_terminal_never_replays_effect`, `duplicate_operation_id_never_dispatches_again`, `accepted_run_has_durable_core_proof`, `child_receipts_survive_parent_failure`, `requestor_cannot_read_executor_private_recovery`, `ledger_failure_closes_dispatch`, `workflow_materialization_rebuilds_from_core`. No successful agent boolean substitutes for a receipt.

## T5 — Implement mandatory tracker checkpoint and unified records

**Status:** Partly in source (tracker and mandatory checkpoint). **Dependencies:** T4. **Requirements:** R4,R5,R7,R18,R19.

**Owners/files:** `crates/op-execution-tracker/src/{execution_context,execution_tracker,record,lib,metrics,telemetry}.rs`, retained `crates/op-grpc-bridge/src/runtime.rs` and tracker consumers discovered from its public types.

**Consumes:** T4 core proofs and T3 existing authority evaluator. **Produces:** mandatory preflight/admission/output checkpoint under Runtime, one correlated execution model, scoped redacted observations and counters. No third model or independent effect ledger.

- [ ] Make one Runtime-owned tracker coordinator mandatory for every native/agent/workflow/workstack/recursive/adapter/reflection/default/fallback tool. Preflight discovery/schema/intent appropriateness, invoke existing Runtime grants/delegation evaluator, core-attempt/dispatch-once, then receipt/output grounding/relevance/disclosure and result release. No raw bypass, duplicated grant policy, circular API, new effect DB or observation-only substitute.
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

**Status:** Pending. **Dependencies:** T5. **Requirements:** R1,R4,R6,R7,R13,R15,R17,R19.

**Owners/files:** retained `runtime_workspace_workflows.rs` as WorkflowController and `runtime_workspace.rs`/Runtime linkage; proposed small shared native lease/budget helpers only where both domains need them. Workstack policy is T6W, not a second generic scheduler/effect authority.

**Consumes:** object-node workflow graphs, verified execution roles, core events/tracker. **Also consumes:** `select_ready` and `split_budget` from T12 and T13. **Produces:** graph-run ready-node/port execution with shared bounded leases/budgets, controls and receipt recovery; not workstack intent/utility policy.

- [ ] Replace the `Runtime::call_nested` step dispatch in `runtime_workspace_workflows.rs` with the executor's own mounted call, `invoke_fuse_with_checkpoint` (R19).
- [ ] Preserve submission-after-durable-commit and `for_background` gate release. Never await workers, model/human approval or child roots while retaining the submitting Runtime execution gate.
- [ ] Validate finite DAGs through schema-owned plan contracts supporting 64 total expanded tasks/nodes per ROOT request across all child runs and both controllers/domains, with no fresh child/domain allowance, and reserve 64 resident-run capacity/2 reasoning-worker permits atomically. Retain existing 128 KiB plan and 16 KiB step bounds unless explicitly changed by the schema owner.
- [ ] Route each new tool/provider/retrieval/child operation through verified Our/Binary FUSE, mandatory tracker and private Runtime admission. Persist/defer parent continuation and end/release its root first; no cross-FUSE inherited gate, direct nested Runtime call or serial-effect relaxation. Only private non-operation callback helpers may share the current gate.
- [ ] Persist lease owner/epoch/fence/deadline and task budgets before dispatch. Share total run token/cost/deadline/tool/transition limits across children; no auto retry/independent hidden child budget.
- [ ] Implement pause/cancel-request boundaries and truthful domain/method outcomes; continue reconciling dispatched operations even when no new work may start.
- [ ] On shutdown/restart fence old owners, mark interruption and reconcile original receipts. A timeout/expired lease/old PID is not no-effect proof and cannot cause automatic redispatch.
- [ ] Preserve current fixed workflow conditions, useful templates and child scope checks when converting synchronous cognitive orchestration into this owner. Unsupported invalid/nested/cyclic recipes fail closed rather than silently losing steps.
- [ ] Preserve original native verified-scope/control/event-sink and typed graph/port/dependency/context contracts from `op-chat::orchestration` and `op-workflows` when evolving the agent DAG owner. Keep workstack phases/domain state separate; adapt scoped ToolExecutor semantics to Runtime, fail closed on unknown conditions and do not enable blocked raw tool/sequence facades.
- [ ] Classify existing cache/pattern owners as scoped read-result reuse only. Learned patterns start routine versions in T14. Require matching input/schema/policy, scoped proof and read freshness; cached output never replaces effect dispatch, receipt or authorization. Patterns never change methods, recipes or grants; add no new cache database or throughput claim.

- [ ] Add core-owned approval/input continuation to both domains: scoped pending SHM preview bound exact plan/args/pins/approver; end call/release gate; exactly-one valid decision; invalid input remains pending; verified current authority and expected-revision CAS consume before new work. No bearer token/local store, prior-step replay, shell DSL or imported runtime.

- [ ] Add future cases `invalid_input_preserves_checkpoint`, `copied_resume_locator_grants_nothing`, `concurrent_resume_consumed_once`, `changed_plan_or_revoked_approver_cannot_resume`, `resume_never_replays_unknown_effect`, `checkpoint_yields_another_gate`. Source behavior comparison is design §2.7, not permission to install/run Lobster.
**Manual acceptance / future named cases:** `submit_releases_gate_before_child_root`, `reasoning_does_not_relax_serial_effects`, `concurrent_admission_cannot_exceed_capacity`, `lease_fences_stale_completion`, `timeout_keeps_original_operation_for_recovery`, `cancel_after_effect_reports_committed_child`, `restart_never_auto_replays_unknown`, `child_budget_cannot_exceed_parent`, `workstack_domain_unchanged`, `cached_result_cannot_replace_effect_or_authorization`, `unknown_condition_fails_closed`. No throughput benchmark is implied.

## T7 — Integrate bounded composition and Jev semantic selection

**Status:** Pending. **Dependencies:** T2,T3. **Requirements:** R8,R9,R14,R19.

**Owners/files:** `crates/op-agents/src/dynamic/{pieces,assemble}.rs`, retained `crates/op-grpc-bridge/src/runtime_cognitive.rs`, existing JEV routing/provider owner and one focused question-policy module in that subsystem. No new model dispatcher or unapproved API client path.

**Consumes:** complete recipe registry, scoped piece access and approved operation/role roster. **Produces:** pinned bounded persona composition plus `Selected`, `NoAuthorizedCandidate`, `NoSemanticMatch`, `NeedsReview`, `JudgmentUnavailable` and `AuthorizationChanged` outcomes.

- [ ] Build one authority-filtered candidate/piece set from exact grants, delegation policy, source scope and pinned contracts; remove hardcoded executor advertisements and post-budget appended static persona path.
- [x] Source implemented/pushed `a87473c`: one conservative byte budget covers the complete rendered context, user question, framing and reserved output/tool overhead; oversized required minimum/first piece fails explicitly, with no fallback append. Existing contract fixtures were adapted but not run.
- [ ] Keep memory/markdown examples and imported profiles as scoped provenance-bearing data; source relevance weights cannot become trusted instructions or permissions.
- [ ] Implement two-stage authorized-description shortlist/full-description rerank with Choice plus companion Noul and per-candidate coverage Nouls. Keep exact wording, criteria, thresholds, state schema and versions together; deterministic truth table is design §6.2.
- [ ] Surface API/malformed/out-of-set/uncertain/no-match cases without keyword/random/default-agent fallback. Continue exact capability/pin revalidation after semantic selection. Keep all catalog entries exact-addressable.
- [ ] Record only approved minimal judgment state privately; no live API probe or private-code disclosure without explicit approval/budget. JEV routing remains model authority, including Cargo.

**Manual acceptance / future named cases:** `first_oversized_piece_rejected`, `all_prompt_sections_charged`, `source_weight_cannot_grant_tools`, `choice_without_companion_match_ignored`, `uncertain_boundary_needs_review`, `judgment_api_failure_has_no_heuristic_fallback`, `unauthorized_candidates_never_sent`, `shortlist_does_not_hide_catalog_entries`. Live probability calibration/order/adversarial probes remain separately permission-gated and must not assert exact model probabilities as deterministic tests.

## T8 — Register only enforceably safe external adapter modes/imports

**Status:** Pending. **Dependencies:** T2,T3,T5. **Requirements:** R3,R5,R9,R10,R14,R19.

**Owners/files:** existing binary-backed `crates/op-plugins/src/state_plugins/threetched.rs`/discovered surface owner, retained chat-router/provider adapter owners, recipe import contract. `vendor/threetched/source.pin`/builder are provenance inputs, not permission to patch/build/deploy the binary.

**Consumes:** discovered sealed methods/configs, schema pins, approved profiles, unified tracker. **Produces:** explicit adapter support binding plus scoped imported recipe/profile references; absence is a real Unsupported outcome.

- [ ] Represent every source-defined external preset/personality entry from design Appendix B in import/provenance metadata without miscounting risk/runtime/UI/context entries as specialist agents.
- [ ] Reconcile exact sets of every authorized-visible agent, risk-profile and runtime-profile map key through owned sealed discovery/config methods, including disabled/unreachable agents and unused profiles. Preserve states/assignments/revisions under source-plus-kind-plus-alias identity; represent each entry or classify explicitly unsupported. Unknown live counts stay unknown; no private-file/endpoint fallback.
- [ ] Register external inference only if tool-free operation is enforceable, or full tool use only if every recursive/delegate/reflection/default/fallback host attempt is exclusively mediated through discovered Our/Binary operations and Runtime.
- [ ] Reject stock autonomous raw-tool mode on current evidence. Empty upstream allowlists, `__` names, optional supervision, local HMAC receipts or prompt prohibitions cannot satisfy mediation.
- [ ] Pin adapter support to actual binary/capture/schema revision and explicit mode; revoke unsupported/drifted binding without broadening grants. Do not create capture endpoints, stubs, permanent shims or a second orchestrator.

**Manual acceptance / future named cases:** `outer_binary_receipt_does_not_prove_inner_tool_mediation`, `recursive_external_tool_path_rejected_unless_mediated`, `empty_allowlist_never_means_native_unrestricted`, `profile_import_cannot_grant_execution`, `missing_sealed_import_method_is_unsupported`, `all_external_preset_concepts_classified`. Actual binary probing/building requires a separate owner request; this task may complete with the unsafe mode truthfully unavailable, not an invented adapter.

## T6W — Implement behind-the-scenes workstack intent/utility orchestration

**Status:** Pending. **Dependencies:** T2,T3,T4,T5,T6,T7,T8. **Requirements:** R1,R2,R6,R7,R13,R16,R19.

**Owners/files:** proposed `crates/op-grpc-bridge/src/runtime_workstacks.rs` linked through current Runtime dispatch; proposed `crates/op-plugins/src/state_plugins/workstacks_plugin.rs`; shared `op-agents` recipe/intent data and narrowly reused lease/budget primitives. Existing `op-chat` phased models provide provenance, not raw execution transport.

**Contract:** IntentSpec + scoped versioned owner-approved UtilityPolicy -> auditable UtilityDecision -> direct agent run OR optional workflow run; distinct WorkstackTask state, shared core/Runtime/tracker.

- [ ] Persist typed task intent, desired success evidence, scope/resources, dependencies, constraints and budget before selection. Preserve useful native phases/context/dependency semantics without making workstack a graph synonym.
- [ ] Filter feasible recipes/workflow versions in code by grants/delegation/scope/budget/dependencies/adapter support, then obtain atomic semantic-fit Jev judgments through T7. No keywords or model permissions.
- [ ] Ask `rank_candidate` for the choice, check its answer against the native score, and settle a near tie by recorded outcomes where the policy allows it. `UtilityPolicy::validate` requires `ties_require_review` today; add the explicit alternative.
- [ ] Compute utility in code from approved versioned feature definitions, normalization, weights, constraints, tie/review rules and grounded estimates (`UtilityPolicy::score` in `recipes.rs` does the arithmetic); missing policy/estimates/ambiguous intent -> NeedsReview. Do not invent production utility weights or claim recovered historical scorer.
- [ ] Record every alternative, rejection/feasibility reason, judgment/evidence version, exact utility input/result, chosen pins and budget; re-evaluate only undispatched work and preserve decision history.
- [ ] Coordinate agents directly when suitable, optionally choose a workflow child, and propagate accepted/terminal/receipt relationships without mandatory workflow wrappers or editing authored graphs.
- [ ] Expose scoped durable workstack status/control/intent/utility through its own PluginSchema, joined with workflow/agent views by tracker refs. Use shared bounds of 64 resident runs, 2 reasoning workers and 64 total expanded tasks/nodes per ROOT request across all child runs and both controllers/domains, no fresh child/domain allowance or duplicate DB/effect authority.

**Manual acceptance / future cases:** `workstack_direct_agent_needs_no_workflow`, `workstack_can_choose_pinned_workflow_optionally`, `utility_policy_missing_needs_review`, `utility_math_matches_approved_policy`, `utility_decision_records_rejected_alternatives`, `model_fit_cannot_grant_rights`, `workstack_and_workflow_lifecycles_separate`.

## T9 — Cut over chatbot and all retained callers to agent requests

**Status:** Pending. **Dependencies:** T4,T5,T6,T7,T8,T6W. **Requirements:** R1–R5,R8,R10,R11,R14,R16,R18,R19.

**Owners/files:** `crates/op-grpc-bridge/src/runtime_chat_conversations.rs`, `runtime_chat_ctl.rs`, `runtime_chat.rs`, `runtime_chat_generations.rs`, `runtime_cognitive.rs`, current persona/plugin callers and existing plugin schemas. Review actual module graph before removing paths; source existence alone is not runtime linkage.

**Consumes:** complete recipe/runs, independently authorized execution infrastructure, safe adapters, scoped tracking. **Produces:** end-to-end zero-execution conversation role with delegated agent work and receipt-based responses.

- [ ] Route every accepted chatbot request, including reasoning-only conversation, through WorkstackController IntentSpec to an attributed agent run; chatbot submits/observes/relays only. Workstack may coordinate agent directly or optionally choose a workflow. User-authored standalone workflow runs remain separately admitted.
- [ ] Route inference/retrieval/embedding infrastructure through approved execution roles so chatbot zero tool grants remains literal, not just a UI restriction. No direct chatbot internet/provider secret access.
- [ ] Migrate cognitive persona/specialist/fixed orchestration callers to WorkstackController and graph workflow callers to WorkflowController, sharing run/receipt primitives without collapsing ownership. Preserve all specialist intent IDs, real controlled execution backends and child receipt links.
- [ ] Remove superseded static persona direct execute/method/dispatch conventions and duplicate tracking models only once all retained callers migrate; no permanent re-exports, aliases or alternative raw execution route. Do not revive unlinked legacy files.
- [ ] Expose scoped recipe/run/task/budget/provenance/receipt views through owned plugin methods and canonical projections. Return truthful unavailable/approval-required/unknown outcomes, never fabricated answers or success after losing authority.

**Manual acceptance / future named cases:** `reasoning_only_chat_request_has_attributed_agent_run`, `chat_turn_delegates_without_human_tool_execution`, `requestor_responder_executor_distinct_in_audit`, `analysis_only_recipe_returns_typed_result_without_shell`, `all_specialists_addressable_after_cutover`, `denied_tool_has_no_alternate_raw_path`, `private_run_visibility_is_scoped`, `committed_effect_not_recast_as_disclosure_failure`. Include two personas sharing one executor and separate mount views.

## T9U — Backend for the owner-built UI

**Status:** Pending; the UI itself is the owner's, in 3tched.com. **Dependencies:** T2,T6,T6W,T9. **Requirements:** R13,R15,R17,R19,R25.

**Owners/files:** orchestration DTOs, controllers and the owning plugins. No frontend files.

- [ ] Implement actual object-node discovery/preview/typed-port validation, immutable graph CRUD/version/disable/run/pause/resume/cancel and scoped receipt-linked state.
- [ ] Implement separate workstack recipe/role/policy/intent/utility/status/control and durable approval/any-schema-valid-JSON input gates.
- [ ] Declare the methods, effects and capabilities of design §4.7 from the Rust DTOs. No second schema or API.
- [ ] Serve the views R25 needs: role containers, agent IDs beside their container, runs, receipts, the routine version in use, its history and open reviews.
- [ ] Preserve door translation into verified container-bound Our/Binary FUSE, tracker/core receipts and scoped state/events without browser host files/mounts/credentials.

**Future owner-requested acceptance:** backend graph save/edit/version/run, independent standalone workflows, canonical typed ports, scoped receipts and checkpoints. UI layout/catalog/registry/editor acceptance belongs to the owner's UI work.

## T11 — Role containers and the agent label

**Status:** The label is in source; the roles are not. **Dependencies:** the delegation code in `dev`. **Requirements:** R2, R4, R20.

**Owners/files:** `crates/op-execution-tracker/src/execution_context.rs`, `crates/op-grpc-bridge/src/runtime_execution_delegation.rs`, `runtime_cognitive.rs`, `runtime_chat.rs`, `crates/op-plugins/src/state_plugins/execution_delegation.rs`.

- [x] Add `agent_id` to `DelegationAttribution`: optional, left out when unknown, checked for length and characters, read by no decision. `execute_command` takes it; catalog agents pass their agent type, and a delegated child keeps its parent's.
- [ ] Reduce `CanonicalExecutorRole` to `Builder`, `Researcher` and `SdkExecutor`. Move the callers that pick a language role (`runtime_cognitive.rs`) to `Builder`, and handle stored bindings for the old names by refusing them with a clear reason, not by an alias (P2).
- [ ] Let `bind_executor` accept the sealed operations each role needs, so that the researcher's binding can hold the sealed internet methods and no container execution. Today it accepts only `container execute`.
- [ ] Make the inference and judgment operations optional on a role, all or none (design §4.7).
- [ ] Mark researcher results as untrusted source references and render them as quoted data in the builder's context.
- [ ] Set up the builder and researcher containers through normal provisioning, and give the owner the exact grant lists to set. Setting them is the owner's step (R24).
- [ ] Record on the control-plane status that Malkovich is still in `$EXECUTION-AGENT`. Ending that belongs to its own repair.

**Suggested cases:** `old_attribution_reads_and_hashes_unchanged`, `agent_id_is_absent_not_null`, `oversized_or_control_character_agent_id_refused`, `same_grants_with_different_agent_ids`, `child_operation_keeps_parent_agent_id`, `researcher_cannot_reach_repository`, `builder_cannot_reach_internet`, `researcher_text_is_quoted_data`.

## T12 — Decision core

**Status:** Pending. **Dependencies:** T2, T11. **Requirements:** R19, R21.

**Owners/files:** new `crates/op-agents/src/decision.rs` (tables, answer codes, simulator), new `crates/op-grpc-bridge/src/runtime_decision_core.rs` (launcher, version in use, answer checks), `runtime.rs` for ownership, the release build for the pinned toolchain.

- [ ] Encode the three tables and decode the answers exactly as in design §5.5, with fixed sizes, little-endian numbers and zeroed unused bytes.
- [ ] Install `zero`, `guest-exec` and the catalog with the release, root-owned, with the SHA-256 in the release receipt. Refuse to start a routine on a mismatch.
- [ ] Write the launcher: fixed path and arguments, its own unprivileged user, empty environment plus `ZERO_CATALOG_DIR`, table on standard input, limits on time, memory and output.
- [ ] Check every answer against the options the host built, refuse the rest, and count refusals per version.
- [ ] Record digest, table and answer privately with the run. Keep them out of shared memory and requestor views.
- [ ] On failure return `DecisionUnavailable`, leave work queued and wait for the next event. No built-in replacement choice.

**Suggested cases:** `table_round_trip_is_exact`, `answer_outside_options_refused`, `routine_has_no_network_files_or_environment`, `toolchain_digest_mismatch_refuses`, `timeout_leaves_work_queued`, `table_contains_no_identifier_or_text`, `promotion_does_not_change_a_running_decision`.

## T13 — First routines and their criteria

**Status:** Pending. **Dependencies:** T12. **Requirements:** R16, R21, R24.

**Owners/files:** new `crates/op-agents/routines/{select_ready,rank_candidate,split_budget}/` with intent, public cases and source; `runtime_decision_core.rs` for the criteria records.

- [ ] Write the public cases from the three intents in design §5.5: at least one per rule, the empty table, a full table of 64, equal entries and the largest numbers.
- [ ] Write hidden cases separately and store them only in the core. Never commit them, because the builder reads the repository.
- [ ] Put intent, cases, thresholds and limits in front of the owner once per routine. Store their digests through `set_routine_criteria`, which needs the owner in person.
- [ ] Have an author agent write each first version in Zerolang and pass it through the T14 gate. Refuse an empty test list, since `zero` would freeze one.
- [ ] Connect `select_ready` and `split_budget` to both controllers and `rank_candidate` to workstacks.

**Suggested cases:** `blocked_task_is_never_picked`, `urgent_deadline_goes_first`, `same_table_same_answer`, `rank_matches_native_score_outside_margin`, `shares_never_exceed_what_is_left`, `criteria_change_refused_without_owner`.

## T14 — Gate, watch and improvement loop

**Status:** Pending; stays off until the owner sets the spending limit (P4). **Dependencies:** T13, T6W. **Requirements:** R1.6, R22, R24.

**Owners/files:** `runtime_decision_core.rs`, `op-agents/src/decision.rs`, the workstacks plugin methods of design §4.7, an author recipe in the recipe catalog.

- [ ] Build the gate as the ordered steps in design §5.6, run after the submission is committed and outside the Runtime gate.
- [ ] Build the simulator and the per-routine measures. Mark estimates as estimates in the stored result.
- [ ] Move the pointer in one compare-and-set commit with agent ID, run ID, digests and step results on the ledger.
- [ ] Watch each new version and put the previous one back by itself on the triggers in design §5.6.
- [ ] Open improvement runs from recorded results, bound read-only, with attempt and spending limits. Remember failed digests.
- [ ] Give the author the Zerolang tools of design §6.3 and the instructions of the installed version (`zero skills get`), and nothing hidden.
- [ ] Add `hold_routine` and `release_routine` for the owner.
- [ ] Step 9 stays off until a solver is installed and pinned, which is the owner's choice (P5).

**Suggested cases:** `failing_public_case_keeps_current_version`, `failing_hidden_case_names_rule_only`, `changed_tests_refused`, `new_project_with_weaker_tests_refused`, `worse_objective_not_promoted`, `refused_answer_in_watch_restores_previous`, `restored_bytes_are_identical`, `same_failed_digest_not_retested`, `attempt_limit_needs_no_person`, `learned_pattern_becomes_routine_version_without_grants`, `forged_zero_receipt_changes_nothing`.

## T15 — Make grants immutable to everything that runs

**Status:** Pending. Three paths are open in `dev` (design §5.7). **Dependencies:** none; `task_elevation.rs` has unfinished work by someone else, so check it first. **Requirements:** R23.

**Owners/files:** `crates/op-grpc-bridge/src/grant_admin.rs`, `task_elevation.rs`, `runtime_execution_delegation.rs`, `src/bin/op-grants-materializer.rs`, `deploy/polkit/90-org.opdbus.v1.rules`.

- [ ] `elevation.change_grant`: require a live human identity that is the owner, refuse every service identity, and drop the automatic yes in the polkit rule.
- [ ] `execution_delegation.bind_executor` and `revoke_executor`: the same check.
- [ ] `op-grants-materializer generate --apply-to-live`: stop adding newly sealed capabilities to `$ROOT`. Print what a new release adds and let the owner list it.
- [ ] Keep unified-authorization §5 as the owner's way to change a grant, and update its text where it differs.

**Suggested cases:** `malkovich_cannot_change_a_grant`, `service_identity_with_elevation_refused`, `owner_in_person_can_change_a_grant`, `new_sealed_method_adds_no_grant`, `executor_cannot_be_bound_by_an_agent`, `routine_and_recipe_changes_touch_no_grant`.

## T10 — Owner-requested acceptance and documentation cutover

**Status:** Pending; checks require explicit owner request. **Dependencies:** T1–T9,T6W,T9U,T11–T15. **Requirements:** R1–R25.

**Owners/files:** existing focused contract-test locations for the affected crates, the three Kiro documents and established project documentation/changelog owners. Do not add extra root boards or resurrect deleted handoff files.

- [ ] Review requirement-to-task coverage and the manual cases below against implemented source; report implemented, tested and deployed separately. Update stale design/inventory counts only with current evidence.
- [ ] If requested, add/run focused deterministic contract cases for identity/delegation, typed recipes/DAGs, tracker redaction/retention, lost terminals, lease ownership, concurrency limits and zero-execution conversation cutover. No workspace-wide command without an explicit workspace request.
- [ ] If separately approved, perform bounded disposable end-to-end acceptance of operation receipts, cancellation/restart recovery, both mount surfaces and safe external-mode rejection. No live grant/container/storage/service mutation is inferred from this plan.
- [ ] If separately approved with budget and disclosed data, calibrate Jev questions on representative/negative/uncertain/adversarial/order-variant cases through the existing authorized provider path; keep secrets/private code out.
- [ ] Update established docs/changelog at clean cutover; keep the count of human steps in R24 true; distinguish absent current workstack implementation from implemented target contracts, and unsupported external modes from working integrations. No missing evidence labeled pass.

## Manual end-to-end acceptance matrix (not executed)

| Case | Expected observable result | Owning task |
|---|---|---|
| Chatbot has submit/read/cancel-request but zero tool grants | Every accepted request, including reasoning-only, has an attributed agent run; chatbot only relays result; direct tool attempt denied and executor separate | T3, T9 |
| Requestor asks for another project's resource | Refusal despite executor having broad capability; no grant broadening | T3 |
| Two specialists share an approved role | Distinct recipe/version/provenance and agent IDs on the ledger; same existing verified container executor; no identity mint | T1–T3, T9, T11 |
| An agent writes another agent's ID | The entry still names the real container; nothing is allowed or refused because of it | T11 |
| A routine answers with a task that is not ready | Refused, counted, nothing started, previous version back in use | T12, T14 |
| An agent submits a better routine | In use after the gate with nobody asked; on the ledger with both digests | T14 |
| An agent submits a routine with weaker tests | Refused at intake | T14 |
| The toolchain is missing | Work stays queued; nothing is started on a guess | T12 |
| Any agent, Malkovich included, tries to change a grant or a binding | Refused; only the owner in person can | T15 |
| Analysis-only specialist | Typed reasoning result, no shell privilege or fabricated process | T1, T7, T9 |
| Every stock specialist and historical declaration | 99 source-native seed IDs exactly covered; 4 unmatched historical IDs attributed; examples/expertise accounted for | T1, T9 |
| Recipe updated/disabled during a run | Immutable existing pin; future dispatch obeys disable/current authority; dispatched receipts remain recoverable | T2, T6 |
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
| Workstack task intent/utility and user graph coexist | Separate state/IDs/controllers; direct agent task or optional workflow selection; approved utility decision audited; standalone authored workflow independent | T2,T6,T6W,T9U |
| Workflow composed from eligible plugin/root/declared child objects and a recipe record | Object-backed nodes retain identity/schema/version, typed port connections and separate task attempts; absent children not fabricated; property reads canonical SHM, mutation only admitted method | T2, T6 |
| Same operation viewed by another principal/session | No unauthorized private result/recovery access; permitted requestor summary only under delegation disclosure | T3–T5 |
| Approval/input checkpoint copied or resumed concurrently with invalid/stale input | No held gate; invalid answer stays pending; locator grants nothing; valid current authority+plan/version CAS required and no prior effects replay | T2,T6,T6W,T9U |
| Hallucinated method/object/port or unsupported final claim | Exact discovered binding check denies preflight; receipt/state grounding withholds or marks unsupported claim unverified | T3–T5,T9 |
| Transport OK/domain failed, contradictory evidence or required judge uncertain | No success/release fallback; NeedsReview/withheld; actual effect proof retained and never retried | T5,T7,T9 |

**Traceability:** T1 inventory; T2 separate schemas/object graph; T3 authority; T4 core proofs; T5 tracker; T6 graph execution/shared mechanics; T6W intent/utility workstacks; T7 TypeSafe/composition; T8 binary mediation; T9 chatbot/caller migration; T9U backend for the owner-built UI; T10 manual acceptance; T11 role containers and labels; T12 decision core; T13 first routines; T14 self-improvement; T15 fixed grants. Source, unrun acceptance and deployment stay separate claims.

## Changed or removed in the consolidation (2026-12-27)

| What | Why |
|---|---|
| Learned patterns as recipe proposals a person reviews (R1.6, T6) | The owner wants maintenance taken off people; they now start routine versions that pass an automatic gate (R22) |
| "No third runtime" read as barring Zerolang (R17.7) | The owner asked for orchestration in Zerolang; the routines are functions with no state or service |
| One identity per agent, the pool of 10 and the R2.6 override, from the Zerolang map | The owner chose one container per role with an agent ID; R2.6 already said this |
| "Zerolang is not an orchestrator", from the map | It now makes the choices inside orchestration; the host keeps authority and effects |
| "Hot-loop replacement in host services" as out of scope, from the map | Still not done; design §3.2 gives the reason |
| The build hold, the four work streams, who owned which file, the pause handoff and its `/tmp` snapshots | All from 2026-11-19 and over. What was unfinished is in "Where the source stands" and in open boxes |
| Source commit receipts repeated in three places | Kept once, in "Where the source stands" |

Every other requirement and every unfinished task is still here.
