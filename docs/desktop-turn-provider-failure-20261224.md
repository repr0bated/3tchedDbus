# A chat view that never renders, reported as one provider sentence

Date: 2026-12-24 · Scope: `3tchedDbus` (dev) + `3tched.com` · Source trace only, no builds, no tests.

The chatbot is the whole user interface; a view is the ordinary case and the
desktop is one view. The acceptance case here is `render a view of all catalog
elements`, and both attempts (`render the gnoppix desktop`, `render gui`) ended
on the same single sentence with no frame.

## Verdict

The sentence is **not** the shell's fallback and **not** a JSON-spec rejection.
It is the bridge's constant text for one upstream error code
(`PROVIDER_ERROR`), and the turn genuinely died at the provider call: the
configured model id is stale for its provider, the gateway classifies the
400 as non-retryable, and its fallback chain never runs. Any prompt fails
identically, so the desktop never had a chance to be drawn.

**Status (2026-12-24T13:29Z): the provider half is closed live; the render half
is untouched.** A turn answers again on a live pair. No view can follow yet, for
the two independent reasons below, so the symptom stands.

Two independent breaks sit behind the symptom:

1. **Deterministic, provider-level.** `[agents.dashboard]` is bound to
   `custom.salad_personal` → model `qwen3.5-35b-a3b`; salad answers `400`
   `model_not_found`; `attempt 1/3: non_retryable`; no other model is tried.
   JEV admitted the message first, so this is strictly downstream of admission.
2. **Render-path gaps that would still bite after (1) is fixed.** The browser
   carries no catalog, guide, or spec instruction; the instruction exists only
   for `ui_render` mode and the default mode is not `ui_render`; the guide is
   actively withheld in `ui_render`; the canvas is discarded unless the model
   happens to make a tracked call; and `desktop-agent` / `op-web-entry` are
   absent, so `DesktopFrame` could not attach an image even if drawn.

## 1. Every producer of the sentence

Exactly one producer exists, in the bridge. No UI file contains the string
(`grep` over `src/`, `sdk/`, `proto/`, `static/`, `dist/` returns nothing).

| # | Site | Layer | Condition |
|---|---|---|---|
| 1 | `crates/op-grpc-bridge/src/gateway_chat.rs:1258` | bridge, constant table | `error_text(Some("PROVIDER_ERROR"))` |

Path from the upstream code to the pixels:

- `gateway_chat.rs:1118-1128` — the `/ws/chat` `"error"` arm reads **only**
  `frame["code"]`, logs it (`:1120-1127`), and returns
  `End::Failed(error_text(code))` (`:1128`).
- `:1150-1154` — `failed()` pushes a live part
  `{"type":"error","errorText":reason}` and sets `output.text = reason`,
  `status = Error`.
- `:1184` — `End::Failed` → `failed()`.
- `container_ui_door.rs:1369-1406` (`turn_ending`) copies `status` and `text`
  into `Ending`; metadata carries model/provider/tokens/`status`/`tracked`
  (`:1396-1403`) and **no code and no detail**.
- `container_ui_door.rs:1655` — `TurnStatus::Error` becomes
  `{"type":"error","errorText": ending.text}` and the metadata is dropped.
  The live error part is skipped by the transform at `:1567`.
- Browser: the chunk sets `chat.error` (`node_modules/ai/dist/index.js:3690-3692`),
  `render-stream.ts:39` turns it into `failed`, `:47-51` prints `Failed`, and
  `ChatPanel.svelte:182-184` prints the sentence.

**Is the copy masking a different error?** Yes in effect, though not by
fallback copy. The shell has no fallback sentence of its own for this state
(`ChatPanel.svelte:183` falls back to `'The chat request failed.'`, a different
string), so what was seen is the bridge's own text. But `PROVIDER_ERROR` is a
one-word bucket: auth, dead model id, rate limit, quota, bad base URL, upstream
5xx and context overflow all print it. The last hop collapses six
distinguishable causes into one sentence, and the receipt carries no field that
would separate them.

**Shown twice.** The sentence is written to two carriers — the live error part
(`:1151`) and the receipt `text` (`:1153`) — and surfaces that render receipt
text as the answer (`ChatPanel.svelte:171-172` `prose`, `door-chat-http.ts:89`
throws it) print it again next to the error line. Which of the two produced the
observed duplicate on the live turn is `[UNVERIFIED]`; the message parts were not
captured.

## 2. The turn path, and the first stage that fails

| Stage | Site | Result on this request |
|---|---|---|
| transport POST `/api/chat` | `3tched.com/src/chat/door-chat-http.ts:62-77`, body built `:38-59` | ok — `{id, messages, mode, options}` only, latest user message only |
| window `/api/chat` | `container_ui_door.rs:1207-1275` (`chat_turn`) | ok |
| `turn_arguments` | `:1283-1330` | ok — id, mode, last user text, options |
| JEV admission of the user message | `gateway_chat.rs:185-193` | **admitted** — `jev judgment unsettled; admitting questions=appropriate`, then `revalidate()` at `:188-191` passes |
| mode admission | `gateway_chat.rs:157-163` | ok |
| agent + session (`target`) | `gateway_chat.rs:176`, `:539-570` → `runtime_chat.rs:604-651` → `gateway_picker.rs:247-256`, `:258-263` | ok — alias found, enabled, `model_provider` present |
| prompt assembly | `gateway_chat.rs:196-203` | `LIBRARY_RENDER_PROMPT` + `RENDER_RULES` **only** when mode is `UiRender` (`:197-198`) |
| WS handshake + `message` frame | `gateway_chat.rs:841-887`, `:894-945` | ok (trace frames 1551 / 1588) |
| **provider generation** | inside `zeroclaw` | **fails** — HTTP 400 `model_not_found`, attempt 1/3 `non_retryable`, `All model_providers/models failed` |
| error frame → receipt | `gateway_chat.rs:1118-1128` → `:1184` | `PROVIDER_ERROR`, status `Error` |
| canvas build | `gateway_chat.rs:252-266` | skipped (`Complete` only), so `view` is null |

First failing stage: **the provider generation inside the gateway, at the model
the agent's `model_provider` resolves to.** Everything the bridge owns up to
that point succeeds.

`sessions 161/162` are consistent: `message_count 1`, `state error`, zero
assistant rows.

## 3. "Render the desktop" versus an ordinary prompt

On this path nothing about the desktop is special *except* that it is a view,
and a view needs a spec fence plus a tracked call. Facts:

**Q1 — does the turn carry the catalog or the authoring guide? No.**
- The browser sends text and mode only: `door-chat-http.ts:53-58`.
  `readUiAuthoringGuide`, `readMountedCatalog`, `readCanvasResponse` and
  `validateCanvasSpec` are imported only by `door-chat-adapter.ts:1-3` — the
  **CLI** path (`src/cli/main.ts:40-43`), not the browser. `ChatPanel.svelte`
  imports none of them.
- Door side, the only instruction is `LIBRARY_RENDER_PROMPT` + `RENDER_RULES`
  (`gateway_chat.rs:1217-1223`) and it is prepended **only** in `UiRender`
  (`:196-202`). It points at an MCP tool, `json_render__list_components`, for
  the catalog — the catalog is never in the prompt.
- That tool is listed only for a non-owner alias (`identity_mcp.rs:373-378`)
  and only if granted (`granted_tools`, `:399`+). If it is not granted, the
  model is asked for a spec with no catalog at all.
- The design guide (`gateway_chat/forma-chat.md`, 16 lines) is delivered as a
  hint on the first tracked rendering call — but `forma::chat` sets
  `pending = None` for `UiRender` (`forma.rs:28-31`), so `guidance`
  (`identity_mcp.rs:645-652`) can never fire on a render turn. Render turns get
  the weakest guidance of any mode.
- `render_turn`/`turn_arguments` (`container_ui_door.rs:1416`, `:1283`) carry
  nothing extra either; the surface is not a turn argument.

**Q2 — is a canvas answer validated before it renders? Yes, and a good answer can
therefore vanish.**
- `turn_view::build` (`turn_view.rs:31-46`) returns a **notice** when the turn
  made no tracked call (`:36-39`) and drops the model's drawing unless
  `mergeable` and `validator.validate` both pass (`:44-47`).
- Limits: `max_bytes 200000`, `max_elements 256`, `max_depth 20`
  (`json_render_chat_canvas_contract.rs:9`, `PROFILE_JSON.limits`), enforced at
  `json_render_chat_canvas.rs:267`, `:277`, `:319`.
- A spec naming a component outside the profile fails the same way, silently:
  the turn still ends `Complete` with prose and only tracked cards. `render the
  desktop` is *not* an element (the profile has no host component), so a model
  that writes `DesktopFrame` loses it with no message.
- "All catalog elements" is exactly the shape that trips `max_elements`
  (256) — and `list_components` returns the **whole sealed catalog**
  (`json_render_methods.rs:155-161`), while the validator admits only the 62
  profile components, so the model is invited to name elements the canvas will
  refuse.

**Q3 — which mode must a render turn use? `ui_render`, and nothing enforces it.**
- `ui_render` is `ChatMode::UiRender` (`3tched.com/src/chat/chat-mode.ts:15`,
  offered at `:37`; kernel side `chat_mode_policy.rs:46-53`).
- Route: ordinary (`chat_mode_routing.rs:43`), so provider/model come from the
  caller's own agent (`:56-63`), unlike ControlPlane/Accountability which pin a
  role profile.
- The default for an ordinary identity is Personal (`chat_mode_policy.rs:138-152`),
  so a fresh thread — the one that got `message_count 1` — is **not** in
  `ui_render`. A view ask there yields prose; neither prompt constant is prepended.
- A desktop/view ask under the wrong mode is reported as ordinary success, never
  as a provider failure — the mode is not even diagnosable after the fact.
- Render is also refused outright for some sessions: `render_target`
  (`gateway_picker.rs:213-221`) rejects `SessionKind::ControlPlaneChatbot`, and
  the seed config has no `[agents.ui_render]` at all
  (`deploy/config/threetched-runtime.toml`, 26 `[agents.*]` entries, none is
  `ui_render`). Both refusals surface as `NO_AGENT`
  (`gateway_chat.rs:554-561`), a different sentence.

**Q4 — does the profile contain what the UI knows? No, in both directions.**
`PROFILE_JSON` is 62 components (`json_render_chat_canvas_contract.rs:9`).
Absent from the profile but known to the UI shell: `DesktopFrame`,
`DesktopSettings`, `DesktopProvisioning`, `GalleryControls`, `SealsPanel`,
`LiveLogPanel`, `RoutingPanel`, `ConfirmationShell`, `ServiceAdmin`,
`NativeAccess`, `NativePlayers` (`Desktop.svelte:21-66`) plus the three host
controls excluded on purpose (`json_render_chat_canvas.rs:24-28`). Conversely
the profile carries `dashboard*`, `notebook*`, `pageHeader`, `container`, `row`,
`text`, `heading`, `stat`, `badge`, none of which `comicComponents` implements
(`canvas/registry/index.ts:44-46`) — those render blank, not an error.

**Q5 — which single link is shut?** Nothing on this chain is shut *upstream of
the provider call*: every guard before it passes. The link that is shut is the
provider itself (stale id), and the render link is not shut but **unreachable**,
because the instruction, the guide, and any check that the mode is
`ui_render` are all missing.

## 4. Where the model/provider pair is chosen, and what checks it

- Per turn: `target` → `chat_agent_alias` (`gateway_chat.rs:539-570`,
  `runtime_chat.rs:604-651`). `ui_render` resolves through
  `render_chat_alias` (`gateway_picker.rs:247-256`, owner check `:238`); every
  other ordinary mode falls through to `"dashboard"` (`runtime_chat.rs:646-650`).
- The pair itself is the gateway's own config, read only as a string:
  `binding()` requires `enabled == true` and a `model_provider`
  (`gateway_picker.rs:258-263`). For `UiRender` `render_chat_alias` re-reads it
  and fails with `picker agent unavailable` (`:254`). **Nothing checks that the
  model id exists.**
- Commit path: `select` (`:89-135`) validates against the config document
  (`selection_target`, `:301-336`) and confirms by re-reading the document
  (`:129-133`). It never calls `catalog_models`.
- Discovery exists but is only on the picker read path:
  `PickerModels` → `catalog_models` → `GET /api/config/catalog/models`
  (`gateway_picker.rs:41-64`, `gateway_chat.rs:101-121`, `live` flag).
  `[UNVERIFIED]` whether the daemon's own cache refresh is stale-independent.
- Staleness is real and demonstrable: `models_cache.json` is from Dec 9, the
  registry's `refreshed_at` is `2026-11-28T12:25:00Z` (26 days), while
  `model_registry.list_providers` still reports salad `ok` — a health check that
  does not exercise one id.
- `TurnInput` has no provider/model/fallback field
  (`chat_sdk.rs:41-67`), so the bridge cannot pin, refresh, or offer an
  alternative at dispatch. Provider config is not ours to write here by design
  (`gateway_picker.rs:1-2`).

Refresh trigger: the picker UI re-lists per provider
(`3tched.com/src/chat/native-routing.ts:122-126`,
`model-catalog.ts:87-93`) and even documents that it is "not a profile refresh"
(`model-catalog.ts:61-64`). Nothing refreshes on turn dispatch.

## 5. The collapsed conditions, and what each actually proves

Every row ends in the same `<p class="err">` (`ChatPanel.svelte:182-184`) after
`turnStatus` (`render-stream.ts:39-41`) says `failed` and `statusLabel`
(`:51`) says `Failed`.

| Emitted condition | Site | Text | What it would prove |
|---|---|---|---|
| upstream `error` frame, any code | `gateway_chat.rs:1118-1128` | per code | a provider/gateway fault **after** admission; only the code distinguishes which |
| …`PROVIDER_ERROR` | `:1258` | *the sentence* | model id / auth / quota / rate / 5xx / overflow — **which one is not in the receipt** |
| …`AUTH_ERROR` | `:1257` | credentials refused | key rejected, not a model problem |
| `End::Failed(NO_AGENT)` | `:552-561` | no agent for this mode | `ui_render` alias missing/disabled, or the session kind cannot render (`gateway_picker.rs:213-221`) |
| `End::Failed(UNAVAILABLE)` / `LOST` | `:709`, `:730`, `:804`, `:821` | gateway unavailable/lost | transport, not provider |
| `INVALID_REPLY` | `:1044`, `:1051` | unreadable reply | protocol, not provider |
| over-long answer/frame | `:1051`, `:786` | size limit | model answered too much |
| empty answer, no view, no calls | `:261-265` | "neither text nor a canvas" | model returned nothing |
| drawing without a tracked call | `turn_view.rs:36-39` | notice element | answer arrived but is untrustworthy |
| spec beyond limits / unknown component | `:44-47`, `json_render_chat_canvas.rs:267`, `:277`, `:319` | *nothing* | view silently replaced by tracked cards |
| JEV refusal | `gateway_chat.rs:233` | refusal reason | before the gateway; distinct via `finish` metadata `refused` (`container_ui_door.rs:1651-1655`, `render-stream.ts:40`) |
| mount/gRPC error | `container_ui_door.rs:1249`, `:1374` | status message | mount, not provider |

Distinguishable from a receipt today: only `refused` (`status` in finish
metadata) and `Error` (error chunk). `PROVIDER_ERROR` vs `AUTH_ERROR` vs
`NO_AGENT` are distinguishable **only by their chosen sentence** — the receipt
never carries the code, so a support ticket has to quote the wording.

## 6. Fixes, shortest first

Live config, no source change, restores service:

1. **A select cannot fix a model on its own — understand the bind first.** A
   `PickerSelect` names a *connection*, not a model: `selection_target`
   (`gateway_picker.rs:301-336`) resolves `(family, model)` against
   `providers.models.<family>.<alias>`, the sealed schema's `provider` enum
   accepts only the bare family (`require_provider`, `:76-86`), and the
   reference must be unique across that family. The live `/api/config` carries
   exactly one `custom` connection, `salad_personal`, whose `model` is
   `qwen3.5-35b-a3b`, which gives:

   | attempt | result |
   |---|---|
   | `custom` + `qwen3.6-35b-a3b` | `BeforeEffect`: `no unique configured connection for this provider and model` |
   | `opencode` + `glm-5.3-flash` | same — the id is shared by three `go_*` connections |
   | `opencode` + `big-pickle` | select accepted, then provider `400`: `Model big-pickle isn't included in OpenCode Go` |

   So pointing an agent at a *listed* id means editing the profile
   (`providers.models.<family>.<alias>.model`), and a bare select only works for
   a connection the profile already binds uniquely. Both a select and the
   profile edit are consumed by the same confirm re-read (`:129-133`).
2. The pair that actually resolved live: `opencode` + `deepseek-v4.1-flash`,
   unique to `go_cp_route_deepseek_v41_flash`. Receipt and verification in
   `## Outcome`.
3. Drop `models_cache.json` and confirm a fresh `refreshed_at`; a Dec 9 cache
   plus a Nov 28 registry is what let a dead id pass every check.
4. **`op-web-entry`: link it.** The definition exists both live
   (`/etc/sv/op-web-entry`) and in the repo (`deploy/runit/op-web-entry/`); it
   is simply unlinked and marked `down`. A symlink into
   `/etc/runit/runsvdir/default` plus removing `down` is enough — no release.
5. **`desktop-agent`: nothing to link.** No definition anywhere (`/etc/sv`,
   `deploy/runit`, `deploy/seed`, installed release trees), so this needs a
   release/appliance change. Until it lands, `open` has no producer to attach
   at all: `openDesktop` cannot link (`app/session.ts:426-439`), `ownedLink`
   stays null, `showingDesktop` stays false (`Desktop.svelte:110`) and
   `DesktopFrame` never mounts — even on a perfect turn.
6. Add `[agents.ui_render]` to `deploy/config/threetched-runtime.toml` (26
   agents, none is `ui_render`) and bind it to a live profile.

Source, in the order that reduces guessing fastest:

7. **Legibility without a new abstraction.** In `gateway_chat.rs:1120-1128`
   read `frame["message"]` (or whatever bounded detail field the frame carries
   — `[UNVERIFIED]`; today only `code` is read) and keep it: add one
   `detail: Option<String>` to `TurnOutput` (`chat_sdk.rs:115-137`), copy it in
   `turn_ending` (`container_ui_door.rs:1393-1405`), and put it in the error
   chunk as a `data` field next to `errorText`; `ChatPanel.svelte:182-184`
   prints it under the sentence. Keep `error_text` as the fallback and bound the
   detail so "no provider body" still holds (`.kiro/specs/zeroclaw-gateway-chat/design.md:263`,
   `:505`). Cost: one field, no new type.
8. **Stop a dead id from reaching the wire.** In `binding()`
   (`gateway_picker.rs:258-263`) or `target` (`gateway_chat.rs:539-570`), require
   the resolved model to appear in a live `catalog_models` answer (short TTL) and
   refuse with `picker agent unavailable`-style before the WS; make `select`
   (`:89-135`) use the live listing, not only `selection_target`.
9. **Fallback.** Have the gateway retry the provider's other eligible models —
   the bridge already computes that set (`eligible_models`,
   `gateway_picker.rs:144-161`) — instead of `attempt 1/3: non_retryable` dying
   the turn. Best paired with a distinct code.
10. **Code refinement.** Send `MODEL_NOT_FOUND` (the trace already knows
   `model_not_found`) and add the arm in `error_text`
   (`gateway_chat.rs:1255-1267`) with its own sentence. Cheap, and it needs no
   detail field to be useful.
11. **Make a select persist to the runtime file (class: source).** The picker's
    write is an in-memory write. `select` (`gateway_picker.rs:113-137`) calls
    `put_agent_model_provider` (`threetched.rs:1022-1033`) → `put_config_prop`
    (`:931-974`), a single `PUT /api/config/prop` that returns the body and
    stops; the confirm at `:129-133` re-reads `/api/config`, which is the same
    in-memory document. Nothing writes `config.toml` back and nothing reads the
    digest. The file-write machinery exists but only on the other path:
    `config_write_needs_reload` (`:866-869`) covers `config.set`/`config.patch`,
    `identity_config_set` (`:905-921`) is the CLI form, and the persist check is
    `config_toml_digest` (`:980-1002`) + `gateway_refresh_required`
    (`:1006-1008`) + `reload_gateway_config` (`:1194-1200`). So the picker needs
    to re-issue the write through the file path (or persist-then-reload) and
    confirm by digest, not only by the in-memory re-read — a reload alone would
    revert to the stale file. Live, until that lands: re-issue the same pair
    through `config set`, then check `config.toml`.
12. **Render path.** Prepend `LIBRARY_RENDER_PROMPT` + `RENDER_RULES` for any mode asked to draw
   (`gateway_chat.rs:196`), and stop suppressing `forma` guidance for `UiRender`
   (`forma.rs:28-31`). Make `list_components` return the chat profile's 62, not
   the whole sealed catalog (`json_render_methods.rs:155-161`), so the catalog
   and the validator agree.
13. **Say when a view was dropped.** `turn_view::build` returns `None`/notice
    with no reason; carry "view rejected: <limit|component>" into the receipt
    text so a `Complete` turn is not silently canvas-less.

## 7. Outcome (2026-12-24T13:29Z)

The provider half is closed. Evidence, in order:

- The live pair is now `opencode` / `deepseek-v4.1-flash` on the failing agent;
  the `PickerSelect` receipt is `8f7f79e8-c6e1-4bf1-9c70-0c3273a4bbee`
  (terminal `65c7f8df…`).
- The `PickerSelection` re-read returns that same pair, so the write is
  committed and visible to the next turn (`gateway_picker.rs:66-72`).
- A real `chat_sdk.Turn` ("say ok") then completed: `status=complete`,
  `model=deepseek-v4.1-flash`, 20 output tokens, no `PROVIDER_ERROR` and no
  error chunk. The chat answers again.
- **The repair is not durable.** After that successful select, `GET /api/config`
  and `/var/lib/zeroclaw/config.toml:237` both still read
  `model_provider = "custom.salad_personal"`; only the file mtime moved. The
  picker state and the turn read `opencode`/`deepseek-v4.1-flash` because both
  read the in-memory document, and the file is a mirror nothing re-derives
  (§6.11). **A gateway restart reverts the workspace to the dead salad pair.**
  Persistence of the file by the daemon on shutdown is `[UNVERIFIED]`.

So §1–§5 hold as the account of the failure and §6.7–§6.13 as the remaining
hardening. The render half is unchanged: no `desktop-agent` exists to attach
(§6.5), and a render turn still cannot be reached or instructed (§3, §6.6,
§6.12). None of this makes a frame appear yet, and §6.11 keeps today's fix from
surviving a restart.

## 8. Unverified

- Which agent alias the two failed turns used (`dashboard` is the config
  evidence and the ordinary-mode route, `runtime_chat.rs:646-650`; not proven
  per turn).
- Whether the live config has `[agents.ui_render]` (absent from the seed only).
- Which field, if any, the `/ws/chat` error frame carries besides `code`.
- The exact duplicate-render mechanism for the repeated sentence.
- Whether salad currently lists `qwen3.6-35b-a3b` (the earlier `model_not_found`
  makes a rename likely, not proven).
- Whether `big-pickle` is meant to be reachable at all, or is a stale
  `opencode` suggestion.
- The daemon's cache-refresh trigger and interval.
