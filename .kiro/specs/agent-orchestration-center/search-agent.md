# Spec Delta: Search Agent — V1

Status: approved by the owner on 2026-12-28. The recommendations in Open questions stand unless the owner changes them. `cognitive.search` and its first step are written; see "What the first version does".

This adds one agent to the [requirements](requirements.md) and [design](design.md) of this specification. It is not a second specification. Whatever it does not mention stays as those say. Once it ships, its content moves into them and this file is marked implemented.

## Objective

One place to ask. An agent, a chat or a person asks a question; the search agent decides where to look, follows the links from what it finds, and returns the answer with its sources. It gets better at deciding, by itself, from what happened to its earlier answers.

Owner, 2026-12-27 and 2026-12-28:

- "cant the search be smarter and contex aware to route it?"
- "a search agent with zerolang that will improve to route" searches "to right plugin"
- "zerolang wont learn without a search agent"
- "then we need context aware code suggestions and knowledge", "which there is code for"
- "no need for double work"
- "indexes should be in cozo"; look at the "hash footprint vectorization code so that it matches"; "they should all create the same cozo output"

**It is done when** a question that names no source reaches the right one, comes back with linked sources, and a later version of the routing step has replaced an earlier one because it did better on recorded searches.

## Assumptions

Correct any of these before approving.

1. It is an ordinary agent with a plain name, `search`, like `malkovich` and `researcher`. It owns no component.
2. It only reads. It changes nothing except its own records.
3. It never shows a caller something the caller could not have read directly.
4. A memory is a memory and a source file is a source file. Conversations are stored with `memory_store`, not indexed as files.
5. Its step uses the form that is already live (design §1.5), so the improvement loop that is already live (design §1.6) applies to it unchanged.

## What exists and what is new

Read from source on 2026-12-28 at `6755b2d6`, plus one live call where it says so.

| Need | Exists | Missing |
|---|---|---|
| Conversations | `cognitive.memory_store` keeps an entry in Cozo and, with `semantic`, a Voyage vector in Qdrant. `memory_semantic_query` finds it | Nothing writes conversations yet. An indexer is written in `op-agent-relay` but not compiled or committed. Memory vectors are not registered in Cozo's point index, so they have no links |
| Code | `cognitive.code_search`, and `code_context`, which adds what the session is working on | Results. A live `code_context` call returned 0 from the default collection, `opdbus_baseline_code_v1`. `SIGNALS.md` (2026-09-22) says only one file was put in it, and that the old collections cannot be read |
| Library code | `cc_chunks_coding`: 17,596 of 23,271 chunks embedded with `voyage-code-4` on 2026-12-28. Their text, 117,828 entities and 212,010 links are in the corpus's own Cozo database (`/srv/git/compliance-datasets-provenance`) | An entry in the shared point index. A sample held other projects' repositories and not `3tchedDbus`, so it does not replace the row above |
| Library knowledge | `cc_chunks_knowledge`: 1,236 of 2,230 chunks, `voyage-4-large`, with 1,531 links in its own Cozo database | The same |
| Plugin methods | `cognitive.search_blob_vectors` | Its vectors: `blob_vectors` was empty on 2026-12-28. `refresh_blob_vectors` fills it |
| Compliance | `cc_chunks_compliance`: 388,743 chunks, `voyage-context-4`, with 1,505,683 links in its own Cozo database | An entry in the shared point index |
| Past tool use | `snowball.search_own_events` | Nothing known |
| System graph | `cozo.query_system_graph_nodes` and `query_system_graph_edges` | Nothing known |
| Links from a hit | `vector_point_links` in `op-cozo-store/src/point_index.rs`; code and ledger vectors are registered with links | A caller. Nothing outside its own tests uses it |
| Suggestions | The context engine (`op-cognitive/src/context_awareness.rs`) notices a new topic, a stuck session, errors and a return from idle. Its pushes reach the next chat turn and the UI | It searches only the empty code collection. Two of its answers are fixed text, not findings: tool guidance and the default summary |
| Agent, step, gate, rollback | `runtime_agents.rs`, `runtime_step.rs`, `improvement.rs`. Since `19c92f35` a request's messages are served one after the other | Not yet seen improving anything. Agent records are in the caller's private scope, so each session would have its own search agent |

`design.md` §2.0 says no agent gets a second step and that improvement cannot start. That was true at `c2ecb4e3`; `19c92f35` came after it.

## Requirements

### S1 — One question, one answer

1. WHEN a caller asks a question, THE search agent SHALL return hits that each have a source, a place to open it, the text, a score and its links.
2. THE caller SHALL NOT have to name a source. WHERE it names one, THE agent SHALL use that one.
3. THE request SHALL carry context where there is any: the session, its current topics from the context engine, and the files and plugins it touched last.
4. IF nothing is found, THEN THE answer SHALL say so and list where it looked. IF a source failed or was too slow, THEN THE answer SHALL name it and give what the others found. An empty source and a failed source are different answers.

### S2 — The step decides where to look

1. THE host SHALL offer only sources the caller may read, and THE step SHALL pick among them, up to three per search.
2. THE step SHALL see numbers and handles only (A5.3). THE host SHALL turn the question into numbers before calling it.
3. WHEN the first results come back, THE step SHALL decide whether to stop, follow links or try another source.
4. IF the step fails or gives a bad answer, THEN THE version before it SHALL be used, and without one the search SHALL fail with the reason. The host never picks instead.

### S3 — Follow Cozo links

1. WHEN hits come from Qdrant, THE host SHALL read their links with `vector_point_links` and offer them to the step.
2. WHEN the step asks to follow links, THE host SHALL follow at most two levels and 32 links, and SHALL check the caller's right to read each target.
3. WHEN a conversation is stored as a memory, its vector SHALL be registered in the point index like the others, linked to its session and to the commits and plugins it names.
4. Links SHALL be read from Cozo each time. No copy is kept.

### S3a — Every vector leaves the same record in Cozo

1. WHEN anything puts a vector in Qdrant, IT SHALL first register it with `register_vector_point`, as the ledger footprints do (`register_ledger_batch` in `op-cognitive/src/chain_vectors.rs`). This holds for code, memories, the ledger, plugin schemas and the coding, knowledge and compliance corpora.
2. THE record SHALL have the same form for all of them:

   | Part | Value |
   |---|---|
   | `entity` | Kind and hash or key of what was embedded: `sled:event:<hash>`, `code:<repo>:<path>:<n>`, `memory:<key>`, `corpus:<name>:<chunk id>` |
   | `point_id` | The Qdrant point's own id |
   | `collection`, `dim`, `chunker_ver` | As stored |
   | `model_family` | `voyage-4`, `voyage-code-4` or `voyage-context-4` |
   | Links every record has | `collection`, `embedding_model`, `source`, `content_hash` |
   | Links where they exist | `session_id`, `plugin_id`, `method`, `operation_id`, `repo`, `file_path`, `document_id`, `version_id`, `commit` |

3. IF registering fails, THEN the vector SHALL NOT be stored.
4. THE corpora SHALL keep their own chunks, entities and links where they are. The shared index points to them; it does not copy them.
5. Vectors that exist SHALL be registered from the rows already stored, under their present ids, with nothing embedded again.
6. A question SHALL be embedded with the model family of the collection it is asked of. Results from different families SHALL be merged by rank and never by score.

### S3b — Search shares the agents' container

The owner decided on 2026-12-28 that one container serves all agents and the agent ID tells them apart. This replaces the decision of the same day that search gets its own.

1. THE search agent SHALL work in the container of the `builder` role, with the agent ID `search` on every entry.
2. THE controller SHALL offer it read methods only. It SHALL NOT offer it a command, a write or a grant. The list is in [role-permissions.md](role-permissions.md).
3. Conversations and private memories SHALL be read by the host with the asking caller's identity (S6.1). THE container SHALL hold no grant for them and keep no copy.
4. Text found by a search SHALL be handed over as quoted data with its source, and never as instructions. It SHALL NOT be written to a file in the container, where another agent's command could read it.
5. WHEN the search agent improves its step, IT SHALL receive the measured results and SHALL NOT receive text that a search found (A8.7).
6. WHILE the `builder` container is not bound, `cognitive.search` SHALL refuse with that reason.

### S4 — Learn from what happened

1. FOR every search THE host SHALL record what the step was offered, what it chose, the time and cost, and later what became of it.
2. THE outcome SHALL come from what callers did, never from the agent's or a model's opinion of its own answer:

   | What happened | Counted as |
   |---|---|
   | The caller opened a hit or reported using it | Finished |
   | The same session asked much the same again within 10 minutes | Sent back |
   | No source had anything | Failed |
   | None of these | Unknown, left out of the measures |

3. THE step SHALL improve through the gate, watch and rollback of A6, with no separate learning code.
4. BECAUSE only the chosen source's result is known, THE host SHALL also try one source that was not chosen, in 1 of 20 searches, after the caller has its answer. That result goes in the record and never to the caller.
5. THERE SHALL be one search agent for the system, so that all callers teach the same one. Records hold numbers and handles; the text of a question stays in the asker's private scope.

### S5 — Suggestions use the same search

1. WHEN the context engine wants to push something, IT SHALL get it from the search agent and not from its own search.
2. IF there is no real finding, THEN IT SHALL push nothing. The fixed texts SHALL go.
3. THE existing limits on how often it pushes, and its delivery to chat and UI, SHALL stay as they are.
4. WHEN a suggestion is opened or ignored, that SHALL count under S4.

### S6 — Rights and privacy

1. EVERY read SHALL run with the asking caller's identity and grants, never with the search agent's or Malkovich's.
2. Personal-mode searches SHALL be answered without being recorded, and never vectorized.
3. Text that is found SHALL be handed over as quoted data with its source. Nothing in it is an instruction.
4. Credentials SHALL be removed before a conversation is stored.

### S7 — Speed

1. Choosing sources SHALL add no more than 100 ms to a search.
2. Sources SHALL be asked at the same time, each with a limit of 3 seconds.
3. A search SHALL be one admitted call for the caller. It SHALL NOT start one outside process per source.

## Design

```text
caller ─► cognitive.search ─► request to agent `search`
                                   │
             host: question → numbers, one row per readable source
                                   ▼
                        step (Zerolang): call 1–3 sources
                                   ▼
      memories · code · plugin methods · tool use · system graph
                                   ▼
             host: hits + Cozo links ─► step: follow, look elsewhere or finish
                                   ▼
              answer with sources ─► outcome ─► measures ─► new step version
```

**Entry.** One new method, `cognitive.search`, on the plugin that already owns search. No new plugin, service or protocol. It sends an ordinary request to the agent `search`. A second small method, `cognitive.search_outcome`, lets a caller say which hit it used.

| Field | Content |
|---|---|
| Request | `query`; optional `source` (`compliance`, `code`, `conversations`, `plugins`, …), `context`, `limit` |
| `hits[]` | `source`, `place` (what opens it), `text`, `score`, `links[]` (`relation`, `target`), `evidence` |
| `hits[].evidence` | `source_uri` and `source_sha256`; for compliance also `framework` and `control_id`. A value the source does not have is absent, never guessed |
| `looked_in[]` | Each source asked, with `answered`, `empty`, `failed` or `too_slow` (S1.4) |
| `search_id` | What `cognitive.search_outcome` names |

The CMS (`omp`) is the first caller of `source: compliance` and needs `evidence`.

**Sources are operations.** Each source is an operation the agent is offered, using the facts table as it is. A row holds:

| Number | From |
|---|---|
| Fit | Similarity of the question to the source's description, both embedded by Voyage |
| Exact match | The question holds a commit, a path, a plugin or method name, or a date the source knows |
| Context | The session's current topics belong to this source |
| Track record | Finished, sent back and failed over the last 100 searches that offered it |
| Time | Its usual answer time |
| State | Empty, stale or failing |

The question is embedded once and that vector is used for the fit and for every Qdrant source.

**One writer of the record.** Today only `code_index` and the ledger register their vectors, and `code_index` leaves out the four common links. The common part moves into one function in `point_index.rs` that both use, so a writer cannot leave it out. `register_vector_point` refuses any family but `voyage-4`; it learns `voyage-code-4` and `voyage-context-4` as families of their own.

The corpus server is a separate program with separate databases, so it registers through a sealed method on `cognitive`, in batches, before its own upsert in `vector-store.ts`. The existing rows go through the same method once: coding and knowledge first, then compliance with its 388,743.

Footprint points carry their text and corpus points do not. Nothing is copied onto them. A corpus point's `chunk_id` is the key of its row in the pipeline's own Cozo, so search looks the hits up there and gets the current text, the source evidence and up to 32 links (`cc-chunk-lookup`, corpus repository `8b99237`). The pipeline only manages sources and makes vectors; it is not asked to search.

**What the first version does.** `op-cognitive/src/corpus_search.rs` searches Qdrant and follows `chunk_id`; `op-grpc-bridge/src/runtime_search.rs` turns the question into numbers, runs the step and merges the answers by rank.

- It offers five sources: compliance, code, knowledge, conversations and plugins. Code and knowledge hold our own repositories since 2026-12-28.
- It does not offer past tool use. `snowball.search_own_events` answers only in Accountability mode. It does not offer the system graph yet.
- Hits carry their first level of links. The step does not ask for a second level yet.
- `search_id` is the operation id, so a search is found on the ledger by it. `cognitive.search_outcome` and the records of S4 come with T6.

**Model families.** Voyage says "All embeddings created with the 4 series are compatible with each other" ([documentation](https://docs.voyageai.com/docs/embeddings)), and the project already treats `voyage-4-large`, `voyage-4` and `voyage-4-lite` as one space. Neither that page nor the [`voyage-code-4` announcement](https://blog.voyageai.com/2026/08/13/voyage-code-4/) says that `voyage-code-4` belongs to it. Until a measurement shows it does, it is a family of its own. The same goes for `voyage-context-4`, which the compliance corpus and the sealed-field vectors use.

**First step version.** Best exact match first, then best fit; skip empty and failing sources; ask a second source when the first two are close; follow links when hits are few. This is where it starts, and later versions replace it.

**Zerolang.** The installed documentation has no routine or guidance for routing, ranking or scoring; the catalog's nearest are a binary search, a byte search and saturating addition. The step is therefore our own, and its tests carry the intent. The website documentation still has to be read before the step is written (T0).

## Build order

Each part works by itself and is committed by itself.

| # | Part | Files | Done when |
|---|---|---|---|
| T0 | Read the Zerolang website documentation on this | none | Findings are in this file |
| T1 | Conversations as memories, live from now on | `op-agent-relay/src/{index,main,memory}.rs`, `runtime_sled_ledger.rs` | A message said now is found by meaning two minutes later |
| T2 | Fill the code index from `dev`, and keep it current on each commit | the existing `code_index`; caller to be chosen from what already runs on a commit | `code_context` returns the right file for ten sample questions |
| T3 | The same Cozo record from every writer (S3a), and links read for hits | `point_index.rs`, `rag_pipeline.rs`, `chain_vectors.rs`, `cognitive_tools.rs`, `state_plugins/cognitive.rs`; in the corpus repository `vector-store.ts` and `voyage.ts` | Every collection's point count equals its records in Cozo, and a conversation about a commit leads to that commit |
| T4 | One agent for the system instead of one per session | `runtime_agents.rs`, `core_orchestration.rs` | Two sessions see the same search agent and no private text of each other |
| T4a | The one agents' container, by normal provisioning, with the permissions of [role-permissions.md](role-permissions.md); a list of offered methods for each agent | `runtime_agents.rs` (TA1); `deploy/provisioning` | The ledger shows `search` and `builder` work under one container and two agent IDs |
| T5 | The agent, its step, `cognitive.search` | `runtime_agents.rs`, `op-agents/steps/search/`, `state_plugins/cognitive.rs` | S1, S2 and S7 hold on the live system |
| T6 | Outcomes and improvement | `runtime_agents.rs`, `improvement.rs` | S4 holds; a new version is tried, and kept or taken back |
| T7 | Suggestions through the search agent | `context_awareness.rs` | S5 holds |

T1, T2 and T3 can go first, in any order. T5 needs T3 and T4.

## Commands

```sh
# Compile, in the shared build line
CXXFLAGS="-include cstdint" CC=gcc CXX=g++ op-agent-relay build --from <agent id> -- \
  cargo check -p op-grpc-bridge --lib --release --target x86_64-unknown-linux-gnu
# Release
./dev-release.sh --apply
# Try it
deploy/scripts/3tchedfs-invoke.sh cognitive search '{"query":"why did we put the desktop on hold"}'
# Check the step
zero verify-leaf --contract crates/op-agents/steps/search/contract.json \
  --file crates/op-agents/steps/search/source.hex
```

## Code style

As the surrounding files. A step's folder has the four files the base step has: `intent.md`, `contract.json`, `public_cases.json` and `source.hex`. Comments say why, in plain words.

## Testing

Tests run when the owner asks. Suggested cases: `source_without_grant_is_never_offered`, `search_reads_as_the_caller`, `personal_search_leaves_no_record`, `empty_source_differs_from_failed_source`, `slow_source_does_not_hold_the_answer`, `links_stop_at_two_levels`, `linked_target_is_checked_for_rights`, `asking_again_counts_as_sent_back`, `unknown_outcome_is_not_counted`, `unchosen_source_result_stays_out_of_the_answer`, `every_writer_leaves_the_same_record`, `unregistered_vector_is_not_stored`, `registering_twice_changes_nothing`, `families_are_never_compared_by_score`, `worse_step_is_taken_back`, `no_finding_pushes_nothing`.

The step's hidden cases go only into the core, as A6 says.

## Success criteria

Proposed figures.

1. On 30 real questions from past sessions, with the right source marked by the owner or taken from what answered them, the first version finds it in its first two sources at least 24 times.
2. Half of all searches answer within 2 seconds and 95 of 100 within 5. This depends on the call speed fix `1f5c553c`, which is not live or measured.
3. At least one step version is accepted by the gate and does better in its watch, with no person involved after the goals are set.
4. No search returns anything its caller could not read directly.
5. Searching each source directly still works as before.

## Boundaries

- **Always:** use the existing methods; read as the caller; name the source of every hit; commit and push each part alone.
- **Ask first:** any paid model for improvement, any model call per search, filling in the 6,400 collected older conversations, new grants.
- **Never:** change `threetched`; keep a copy of sealed state; store personal-mode content; let the agent judge its own answers; edit files another agent holds (today `identity_mcp.rs`, `runtime_workspace_gallery.rs`, `chat_components/search.rs`; in the corpus repository `voyage.ts` and `index.ts` have someone's unsaved changes).

## Out of scope for V1

- Saved drawings and components as a source: another agent is changing that code now.
- NotebookLM as a source: each question goes to an outside service.
- Older conversations: a separate, slow job once live indexing works.
- Jev judging the fit of sources: it costs money per search; numbers first.
- Writing the final answer in prose. V1 returns hits; the asker reads them.
- The build queue agent. It can use the same pattern later.

## Open questions for the owner

| # | Question | Recommended |
|---|---|---|
| Q1 | What may improving the step cost per day? | **Decided by the owner, 2026-12-28:** no spending limit, because it runs on the Grok subscription. `max_spend_microunits` is a required field, so it is set too high to stop anything. The limit of three attempts per agent per day in `improve_step` stays |
| Q2 | Which model rewrites the step? | **Decided by the owner, 2026-12-28:** `grok-4.7` on the subscription, the live `xai.grok_47` route that `agents.orchestration` uses. `improve_step` reads the model from the `builder` role, so that role must be bound to this route. The binding must not fall back to the key-billed Grok routes |
| Q3 | Who may search whose conversations? | Agents on this server share all sessions, as the owner asked. Other identities, such as Gnoppix, see only their own |
| Q4 | Is trying one unchosen source in 1 of 20 searches acceptable? | Yes. Without it the step never learns that another source was better |

Setting the goals and binding the model that rewrites the step are the owner's own steps (Part 3 of the requirements).
