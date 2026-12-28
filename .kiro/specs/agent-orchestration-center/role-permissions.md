# Permissions of the Role Containers — Search and Builder

Status: decided 2026-12-28. The owner left the choice to the author: "i trust your judgement on perjmissions". Nothing here is granted yet. Method and permission names were read from the running system that day.

Two layers hold at once. The container's **grants** say what it may ever call. The **binding** names the exact methods agents may use there. A method must pass both.

## Search, also home of the design assistant

| Method | Permission | For |
|---|---|---|
| `cognitive.code_search`, `code_context`, `search_blob_vectors`, `schema_read` | `cognitive.read` | Code, plugin methods, schemas |
| `cognitive.memory_semantic_query` | `cognitive.read` | Shared memories, and Malkovich's conversations through an explicit read share |
| `json_render.list_components`, `get_component_schema`, `get_generator_context`, `validate_spec` | `json_render.read` | Design advice from components and anonymous counts |
| `json_render.list_catalog`, `get_catalog_entry` | `json_render.gallery` | Published components only |
| The one model call and `jev.judge` | Their own, bound together | Thinking |

Left out on purpose:

- `qdrant.search_points` and `scroll_points`: raw reads would go around the owner check on private collections.
- `cognitive.memory_store`, `memory_delete`, `invoke_tool`, `workflow_run`, `gemini_query`.
- `json_render.set_generator_context`: design hands its advice back, and Malkovich's nightly job saves it, as it does now.
- `identity_sled.execute_in_owned_container`, and any repository, shell or internet.

A user's own memories and chats are read with that user's identity by the host (S6.1), never through these grants. `cognitive.read` covers more reads than the binding names, so the binding is what keeps this role small. The container has no shell that could use the rest.

## Builder

| Method | Permission | For |
|---|---|---|
| `identity_sled.execute_in_owned_container` | `cap.service.identity-sled.container.exec@v1` | Commands inside its own container only |
| `cognitive.code_search`, `code_context`, `schema_read` | `cognitive.read` | Knowing the code it changes |
| The one model call and `jev.judge` | Their own, bound together | Thinking |

Inside the container: its own clone of the repository, the language tools and the pinned `zero`.

Left out on purpose:

- Internet, GitHub credentials and pushing. A finished change is a commit in its clone; it reaches `dev` through a separate, admitted step.
- Releases, services, the live system and the host's build tree.
- Other agents' conversations and any text that Search or a researcher found.
- `agents.submit_step`: the controller submits a new version to the gate, so a command in the shell cannot.

## Neither role, ever

`elevation.*`, `execution_delegation.bind_executor` and `revoke_executor`, writes to `identity_sled`, `agents.set_step_goals`, `put_utility_policy`, `put_execution_role`, any secret other than the container's own, and any wildcard grant.

## Limits of a binding

- Search: read-only, results shared with the caller, at most 64 calls a request.
- Builder: only its clone's path, results shared, one command at a time, at most an hour for each.
- Both expire after 90 days and are renewed by the owner. The Grok subscription pays for thinking, so there is no money limit; the attempt limits stay.

## What the code needs first

1. A `search` role in `CanonicalExecutorRole`. `bind_executor` SHALL refuse container execution for it, as it does for `researcher`. Today every other role is required to have it.
2. A read share of Malkovich's conversations that names the reader. Until it exists, Search does without them; it SHALL NOT be given Malkovich's identity instead.
3. The model call bound to `xai.grok_47`.

Then the containers go through normal provisioning. `bind_executor` stays a step the owner runs in person; that is a rule of the system, not a question of trust.
