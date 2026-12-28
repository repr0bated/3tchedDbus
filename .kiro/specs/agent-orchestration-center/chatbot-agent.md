# Spec Delta: The Chatbot Learns — V1

Status: approved by the owner on 2026-12-28. No code is written.

A delta of [agent orchestration](requirements.md). It inherits every rule there and states only what is new. The owner asked for it on 2026-12-28: "yes add chatbot in all ways".

## Objective

The chatbot gets better at its work through Zerolang, the way the agents do, in everything it does: talking, remembering, searching, drawing, asking for advice and handing work over.

A model does its thinking and Zerolang cannot change a model. What can improve is what surrounds the model on every message: what it is given to read, whom it asks, when it tries again and how long it may take. Today those are fixed numbers in Rust that nobody measures.

## Assumptions

1. The chatbot stays the authority in its conversation (R2.3). The routine prepares; the model decides and answers.
2. No new identity or container. The chatbot stays in the container of its user. Only the work of improving runs in `builder`.
3. One routine serves every chatbot, so that all of them teach it. Results are numbers, so sharing them shares no text.
4. The live model, persona and grants are the owner's and are not part of this.

## What exists

| Choice | Today | Where |
|---|---|---|
| Memories, past chats and tool use to include | At most 12,000 bytes, 2 s per source, tool use from a score of 0.3, always in the order memory, chats, tool use. `ControlPlane` mode only | `runtime_chat_recall.rs` |
| References for a drawing | At most 2,400 bytes, 4 components, 2 purposes, 1 of each other kind | `chat_components/search.rs` |
| Tries at repairing a drawing | Always 3 | `chat_components.rs`, `render_catalog`, `resolve` |
| Asking for design advice | Whenever a component is missing | `chat_components.rs`, `design_partner` |
| Handing work to an agent | The model decides alone | `agents.submit_request` |
| Whether a turn was any good | Not recorded | — |

## Requirements

### C1 — One routine around each turn

1. WHEN a turn is admitted and before the model is asked, THE host SHALL call the chatbot's routine with numbers about the message and about what could be included, and SHALL get back a plan.
2. WHEN a drawing fails its checks, THE host SHALL call the same routine again, and it SHALL choose: repair, start over with other references, ask for advice, or stop and say so.
3. THE routine SHALL see numbers, codes and handles only (A5.3). It SHALL NOT see the message, a memory, a name or a drawing.
4. THE plan SHALL name only what the host offered. THE host SHALL check it as it checks any step (A5.5).
5. IF the routine fails, is refused or takes longer than 50 ms, THEN the turn SHALL go on with today's fixed values. The user SHALL NOT see an error for it.

### C2 — What it may choose

1. Which memories, past chats, tool use and search results to include, in what order and how many bytes of each.
2. Whether to ask Search first, and how long to wait for it.
3. Which references and components to include for a drawing.
4. Whether design advice is worth its wait.
5. What to do after a failed drawing, within the turn's time.
6. Which agents to show the model as able to take the work. The model chooses among them or does without.
7. How the turn's time and context are divided over the above.

### C3 — What it may not touch

1. THE routine SHALL NOT write, change, shorten, hold back or replace an answer or a drawing.
2. IT SHALL NOT choose or change the model, provider, persona, chat mode, grants, consent or the user's settings.
3. IT SHALL NOT decide whether a message is admitted. Jev's judgment and the caller's grants stay as they are.
4. WHEN the user turned semantic search off, THE host SHALL NOT offer any source that needs it.
5. THE model SHALL always be able to look up more than the plan included, with the tools it has now.
6. A result the user or the model asked for by name SHALL be included whatever the plan says.

### C4 — Learn from what happened

1. FOR every turn that may be recorded, THE host SHALL keep what was offered, what the plan chose, the time and cost, and later what became of it.
2. THE outcome SHALL come from events, never from a model's opinion of its own answer:

   | Part | Good | Bad | Left out |
   |---|---|---|---|
   | Talking | The conversation went on to something else, or ended after a finished turn | The user stopped the answer, asked much the same again within 10 minutes, or the turn failed or ran out of time | Anything else |
   | Remembering | An included item was used by the answer's sources or by a later tool call | The model had to look up something that had been offered and left out | Included and never referred to |
   | Searching | A hit was opened or cited | The same search was made again | No outcome known |
   | Drawing | It passed at the first try, and was kept or used | It needed repair, failed, or was replaced by asking again | Only drawn |
   | Advice | The component passed its checks and was published | It failed with the advice | No component was made |
   | Handing over | The agent finished with its evidence | It was refused, failed or sent back | Still open |

3. THE hard measures, which a new version may never make worse, SHALL be failed turns, stopped answers and time to the first word. The objective SHALL be fewer repeats and repairs for each finished turn.
4. A thumbs-up or -down, which the interface SHALL offer, SHALL outrank everything in the table.
5. BECAUSE only the chosen plan's result is known, THE host SHALL include one item that the plan left out in 1 of 20 turns, within the same byte limit and only from sources the turn may use. It SHALL mark that turn, so it is not counted against the version.
6. THE routine SHALL improve through the gate, watch and rollback of A6, with no learning code of its own. Its improvement runs in `builder` on the owner's Grok subscription with no spending limit, and at most three attempts a day.
7. WHERE one kind of turn gets worse while the total gets better, such as talk for drawing, THE gate SHALL refuse the version.

### C5 — Privacy

1. A personal-mode turn SHALL use the version in use and SHALL leave no recording, count or outcome.
2. A recording SHALL hold sizes, scores, ages, times, kinds and handles. It SHALL NOT hold text, titles, keys, or a hash made from any of them.
3. Handles SHALL be random for each turn, so two recordings cannot be tied to one memory.
4. "Asked much the same again" SHALL be computed inside the user's own scope. Only yes or no leaves it.
5. THE improving agent SHALL NOT receive the user, container or conversation a recording came from.

### C6 — The owner can see and stop it

1. THE UI data SHALL show the version in use, its results next to the one before, and what the plan chose for a turn. Where that appears is for the owner of the UI to decide.
2. THE owner SHALL be able to hold the routine at one version, or turn it off and so return to today's fixed values, without a release.

## Design

```text
message ─► admission (Jev, grants, consent) ─► host: numbers, one row per item on offer
                                                       │
                                         routine: plan (Zerolang, isolated)
                                                       ▼
                 host: checks plan, gathers items ─► MODEL thinks and answers ─► user
                                                       │
                          drawing failed? ─► routine again: repair / over / advice / stop
                                                       ▼
                             events afterwards ─► outcome ─► measures ─► new version
```

It is a second small routine beside the lead choice of design §1.4, with the same launcher, isolation, digests, gate, watch and rollback. An agent named `chatbot` holds its version, results and goals. That agent is a record; it never speaks in a conversation.

```text
status = prepare(out_plan, facts, items)

facts      256 B   phase, mode, time left, byte limit, message size, attempt, failure code, consent
items      8 KiB   up to 128 rows of 64 bytes: kind, handle, score, age, bytes, expected time, past use
out_plan   2 KiB   chosen handles in order, bytes for each, wait for each, next move, reason code
status             0 planned · 1 use the fixed values · 2 form unknown
```

It keeps nothing between calls. The first version gives exactly today's fixed values, so switching it on changes nothing, and every later version is measured against it.

The gathering stays where it is: `runtime_chat_recall.rs` and `chat_components/search.rs` return scored items instead of finished text, and the host joins those the plan chose. When `cognitive.search` exists, it becomes one more kind of item.

## Build order

| Task | What | Needs | Done when |
|---|---|---|---|
| C-T1 | Record offers and outcomes for turns, with today's fixed values | none | A drawing and a chat each show an outcome, and a personal turn shows none |
| C-T2 | Recall and references return scored items | none | The text sent to the model is byte for byte what it was |
| C-T3 | The routine, its contract and first version | TA6, C-T2 | Old turns replayed through it give the fixed values |
| C-T4 | The plan in live turns, with the fixed values to fall back on | C-T3 | Stopping the launcher mid-turn does not disturb the turn |
| C-T5 | Improvement: goals, gate, watch, rollback | A6 working, `builder` bound, goals set by the owner in person | A new version is tried, then kept or taken back |
| C-T6 | Search, advice and agents as items | [Search](search-agent.md) T5, A10 | Each has outcomes under C4 |

C-T1 and C-T2 need no agent, container or Zerolang and can start at once. The later tasks then have weeks of results to learn from.

## Testing

Rust unit tests beside the code, run only when the owner asks: `first_version_equals_fixed_values`, `failed_routine_leaves_turn_unchanged`, `plan_cannot_name_an_item_not_offered`, `personal_turn_leaves_no_recording`, `recording_holds_no_text_or_hash`, `consent_off_offers_no_semantic_item`, `requested_item_is_always_included`, `worse_in_one_kind_is_refused`, `held_version_does_not_change`.

## Success criteria

1. With the first version in use, answers and drawings are the same as before.
2. The routine adds no more than 50 ms to a turn.
3. The share of drawings that pass at the first try, and of questions asked twice, is known for each version.
4. A version that makes any hard measure worse is taken back with no person involved.
5. No recording contains text from a conversation.

## Boundaries

- **Always:** the chatbot answers; the fixed values are there when the routine is not.
- **Ask first:** changing a hard measure; recording anything beyond C5.2; anything a rating button records beyond up or down.
- **Never:** the model, persona, grants or an answer changed by the routine; a personal turn recorded.

## Out of scope for V1

- Training or fine-tuning a model.
- Rewriting the chatbot's prompt or persona by itself.
- A separate routine for each user.

## Decided by the owner, 2026-12-28

| | Question | Answer |
|---|---|---|
| CQ1 | May all chatbots, Gnoppix's included, teach one routine with numbers only? | Yes. One user alone gives too few results to learn from |
| CQ2 | Is including one left-out item in 1 of 20 turns acceptable? | Yes. The model still decides what to use |
| CQ3 | Should the interface get a thumbs-up and -down? | Yes, but Astra decides where |
