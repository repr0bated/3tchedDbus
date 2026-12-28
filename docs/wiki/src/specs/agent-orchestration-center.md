# Agent Orchestration Center — Requirements

Spec `agent-orchestration-center`, source `.kiro/specs/agent-orchestration-center/` (chatbot-agent.md, design.md, old-features.md, requirements.md, role-permissions.md, search-agent.md, tasks.md).

## Design sections

- 1. Agents
- 2. Current-state review: native agents and retained runtime
- 3. Chosen architecture and alternatives
- 4. State and authority contracts
- 5. Scheduling, state machine and persistence
- 6. Dynamic context and semantic routing
- 7. Owned plugin contracts and clean cutover
- 8. Threat and failure boundaries
- Appendix A — Exhaustive native coverage inventory
- Appendix B — Complete source-defined external profile/personality representation

## Tasks: 13 of 129 done

Open tasks (first line of each, up to 20):

- Across all tasks, route each newly initiated operation through the correct identity-bound FUSE surface into mandatory tracker preflight/Runtime authorization/core ...
- Future manual cases: `all_controller_and_agent_calls_enter_identity_fuse`, `judgment_and_resume_use_fuse_ingress`, `same_process_runtime_bypass_unreachable`, ...
- Future acceptance: `new_child_fuse_call_waits_for_parent_root_release`, `judgment_fuse_call_has_fresh_authorization`, `synchronous_parent_becomes_pending_continuation`, ...
- Future manual capacity case: `cold_core_full_tracker_empty_refuses_without_unknown_pollution`; verify durable core capacity is authoritative before a detached tracker hydrates.
- Reduce `CanonicalExecutorRole` to `Builder`, `Researcher` and `SdkExecutor`. Move the callers that pick a language role to `Builder`, and refuse stored bindings for the old ...
- Let `bind_executor` accept the sealed operations each role needs, so that the researcher's binding can hold the sealed internet methods and no container execution. Today it ...
- Make the inference and judgment operations optional on a role, all or none (design §4.7).
- Set up the one agents' container (role `builder`) through normal provisioning, with the permissions of [role-permissions.md](role-permissions.md). The owner left the lists to ...
- Mark researcher results as untrusted source references and render them as quoted data.
- Record on the control-plane status that Malkovich is still in `$EXECUTION-AGENT`. Ending that belongs to its own repair.
- Rename the core's unused `workstacks` domain to `agents` in place, with the record kinds of design §1.2.
- Turn `AgentRecipe` into `AgentDefinition` in place (design §4.1) and move its callers. Versions are immutable; an operation under way keeps its pins.
- Declare the `agents` plugin and the methods of design §4.7 through the existing scaffold, with separate read, submit, control, work, own and policy capabilities. Listing is ...
- Write `AgentController`: load, compare-and-set, status changes, `hold`, `release`, `disable` and `correct`. The last four need the owner in person.
- Give a workstack the role of request record (R13): lead, agents asked, phases, evidence and result, apart from workflow records.
- Create the two agents without a component: `malkovich` and `researcher`.
- Add the files of a release (type, size, owner, permissions, link target, hash, and which service uses them). `system_graph_inventory --prepared` collects them for client ...
- After a refresh commits, compare components with owner records. Tell the owner of a change, follow a rename, and send `component_gone`, as in design §1.3. Push only; no watcher ...
- Give every module to the plugin it defines, else to its crate, and write ownership in the same commit as the agent.
- Answer `find_owner` for a component, path, method or object. It only reads. `submit_request` creates the specialist of a component that has none (A3.1).

