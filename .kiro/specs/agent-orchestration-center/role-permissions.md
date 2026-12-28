# Permissions of the Agents' Container

Status: decided 2026-12-28. The owner: "one container for all is fine, right, you can set agent id to differentiate", and on the lists, "i trust your judgement on perjmissions". Nothing here is granted yet. Method and permission names were read from the running system that day.

## One container

All working agents share one container, under the role `builder`, which the running system already accepts: build, search and every specialist. The agent ID on each ledger entry says which one acted. Agents last, because that is how they learn.

Malkovich stays in its own container: it is the control plane, and it delegates to this one. A researcher, if one is ever wanted, also stays apart, because it reads the internet and this container holds the code and a shell.

## What the container may do

| Method | Permission | Offered to |
|---|---|---|
| `identity_sled.execute_in_owned_container` | `cap.service.identity-sled.container.exec@v1` | Build and specialists |
| `cognitive.code_search`, `code_context`, `search_blob_vectors`, `schema_read` | `cognitive.read` | All |
| `json_render.list_components`, `get_component_schema`, `get_generator_context`, `validate_spec` | `json_render.read` | Search |
| `json_render.list_catalog`, `get_catalog_entry` | `json_render.gallery` | Search |
| The one model call and `jev.judge` | Their own, bound together | All |

**Offered to** is a list the controller keeps for each agent. A step can only name what it was offered, so search cannot start a command although the container could. The list narrows; it never adds to the container's grants.

**What the agent ID is not.** It is a label, not a permission (A8.4). A command in the container's shell has all the grants above whichever agent started it. So nothing goes into this container that every agent in it may not have.

## Left out on purpose

- **Conversations and private memories.** Search reads them with the identity of whoever asks, through the host (S6.1). The container has no grant for them and keeps no copy.
- `qdrant.search_points` and `scroll_points`: raw reads would go around the owner check.
- `cognitive.memory_store`, `memory_delete`, `invoke_tool`, `workflow_run`, `gemini_query`.
- `json_render.set_generator_context`: design belongs to each identity's own chatbot, not to this container.
- Internet, GitHub credentials, pushing, releases, services and the live system.
- `agents.submit_step`: the controller submits a new version to the gate, so a command in the shell cannot.
- `elevation.*`, `execution_delegation.bind_executor` and `revoke_executor`, writes to `identity_sled`, `agents.set_step_goals`, `put_utility_policy`, `put_execution_role`, any secret but the container's own, and any wildcard grant.

## The build agent

It compiles, tests, lints and runs the build line in its own clone, with Zerolang deciding the order and learning from the results. It does not put a release live: `./dev-release.sh` changes the running server and stays on the host. A finished change is a commit in the clone, which reaches `dev` through a separate, admitted step.

## The test and lint agent

The owner asked for it on 2026-12-28: "one for running tests and linting while server is idle". `tester` takes each crate that a commit on `dev` touched, and runs `cargo fmt --check`, clippy and the tests. It waits for ten idle minutes, and any real build stops it. It reports only what got worse or was fixed.

Its work needs no model and no container, so it runs today in the agent relay (`crates/op-agent-relay/src/tester.rs`), in its own copy of the repository, with `sudo` off for the tests. It changes no source file. Once the shared container is bound, the agent `tester` can also be asked to explain a failure.

## Limits of the binding

Only the clone's path, one command at a time, at most an hour for each, results shared with the caller, and an end after 90 days that the owner renews. The Grok subscription pays for thinking, so there is no money limit; the attempt limits stay.

## Before it is switched on

1. The model call bound to `xai.grok_47`.
2. The container, made by normal provisioning.
3. `bind_executor`, once, by the owner in person. That is a rule of the system, not a question of trust.
