# XFCE render loop — root cause and handoff, 2026-12-24

Scope: conceptual root cause of "first pass renders, then the pipeline stops; later
nothing renders at all" in the rewrite of the continuous rw render loop for the
Gnoppix XFCE desktop inside the Incus container. Source trace only; no build, no
test run, no code change. Repo paths are relative to `/srv/git/3tchedDbus`;
UI paths are prefixed `3tched.com/` (`/srv/git/3tched.com`).

**Deadline: demo by the 1st.** The picker has been the blocker and the slow-downer,
so provider and model are hardcoded for this push and the picker leaves the load
path entirely; the settings page and its fields stay deferred.

Invariants taken as fixed: the mount is 72 distinct sealed blobs, each with its
own schema; SHM and the rendered UI state are the same 72-blob rw data; XFCE
state renders into the reactive background through json-render patches over
that state; TLS is the login, the container is the identity, the door is the
only ingress, every call is admitted and receipted.

### What is new here, so the gaps read as young rather than as regressions

The desktop is days old and deliberately new — it is the pitch for going beyond
Knoppix, and normally this stack is only the user interface. So the missing halves
named below are gaps in a new surface, and the interface remains the normal
product: the interface must work with the desktop absent, and the desktop must
become the first canvas rather than a prerequisite.

The other new thing in the tree is a Linux distribution, built as a real install:
`deploy/seed/make-systemd-seed.sh` with the `deploy/seed/rootfs/` overlay, driven
by the `deploy/provisioning/` `10`/`18`/`25` steps, assembles a cold btrfs subvolume
seed under the Incus pool's `images/`/`guest-staging/` from an approved base and
publishes it as a new named image; a receipt records the seed location
(`deploy/provisioning/18-stage-running-root-seed.sh:129`) and nothing is restarted.
It and the desktop touch at the one point that matters: **the desktop is what an
installed system boots into**, so this document's purpose declaration and
composition schema are part of that image's contract, not only of the browser's.

**Four shapes exist, and only the last carries a desktop canvas.** All four are named
here with one clause each; none of the first three is designed here.

| Shape | What it is |
|---|---|
| web | the same interface, no desktop at all |
| full Linux VPS | the same remote shape with the governance backend on it |
| subsidiary LXD container | a nested, subordinate workspace given its own identity and mount (`deploy/provisioning/31-provision-subsidiary.sh`, created admission-pending through the sealed `lxd` plugin) |
| this one | the token-streamed desktop, the new pitch surface; the same thing again, with a canvas |

One property holds for every row: they are all **self-contained remote containers
over the same backend**, each reached by the interface as the identity — Gnoppix, the
browser GUI and the subsidiary alike, and this one is merely the same thing that also
renders a canvas. "Remote" is why the identity and tunnel story matters at all, and
web3 is its identity and economics layer (`web3/client.ts`, `terms.ts`,
`hire-card.ts`), not a feature of any one shape.

Concretely, what all four share is **the 3tched backend**: the sealed plugins, the
mount, the identity, the chat stream, plus web3 for the identity. 3tched is the
backend and it is the same backend in every shape; the canvas is one render of it.

So a repair lands in the backend, never in a per-shape fork — only this shape adds a
canvas, and **every repair step must keep the other three working**: nothing may come
to depend on the canvas to exist, and no repair may trade the **identity** for a
canvas. The control-plane contract is identical in all four (§0.2): the chatbot reads
and proposes, it never executes, and it has no internet — so no shape may assume it
can.

Two consequences set the direction:

- the web shape is this same chat minus the canvas content, so nothing may depend on
  the canvas to render at all — the identity is what is left when the canvas is gone;
- the VPS shape is the same backend running the governance plane, which is why the
  desktop is a **view of a real session** and not an emulation — there is nothing to
  emulate, the session is already there.

Within this one, the demo/scalable split still holds and only applies here: the
token-streaming desktop is the impressive demo, fitting Knoppix's privacy base and
the governance/sovereignty story, and it is the funding stepping stone; it is also
not scalable, which is accepted. The durable path is the same views derived from
blob state, which is what the repair steps build. So no step may optimise the token
path at the expense of the derived one.

## 0. The rule this document holds every part to

**The plugin is the one source of truth. No copies, no caches, no indexes, no
waiting, no polling. Concentrate on now and the future — not on polling, waiting,
or recovering the past.**

The plugins are sealed into the blobs in SHM, and that is the one source of truth
for everything: the blob *is* the plugin, schema and present state together.
`/dev/shm/opdbus/plugin-blobs/<plugin>.<schema_hash>.blob` is the authority, and
the FUSE filesystem is its **runtime mirror** — not a copy: the same objects, live.
A read through the mount *is* a read of SHM and a write is a write to it. That is
why no client-side copy is ever needed, and why a cell of the GUI can hold a
pointer into a blob — a `$state` path — instead of a value: a rerender re-reads.
No snapshot, no warm copy, no local mirror of our own; a local mirror would be a
copy of a mirror.

Everything else is derived the same way and declared once: an element exists
because a schema derives it, a receipt exists because the call derives it, nothing
is declared twice. And because the container is the identity looking out through
its own mount, a render loop must be **read/write of my own mount** — so every
`search`, `poll` or `wait` in the current pipeline is a defect, not a design
choice. Section A is that surface; the same surface is why the write direction (C)
dies with it.

Every row of this document is decided by which tier it sits in.

| Tier | Rule | What it means |
|---|---|---|
| **1. Schema — no exceptions** | The schema in the sealed blobs is the one source of truth | any second schema declaration, any place a shape is restated, is drift and must derive from the blob |
| **2. State — an index is allowed** | reads have to be findable | the index runs over the SHM blobs and holds no derived value of its own; it is not a copy of content |
| **3. Caches — drift until proven forced** | tolerated only where a client library forces one, and always rebuilt from 1/2, never consulted first |

Nothing in this library forces a cache of blob content: the AI SDK is used only as
a transport and a message list (`door-chat-http.ts:62-77` sends one turn, the
`useChat` message array at `ChatPanel.svelte:128-163` is turn state, not a mirror
of a blob). So tier 3 items are all candidates for deletion — except one that is
already sentenced: **`config.toml` is deprecated outright.** It is ZeroClaw's own
binary artifact, and the read must come from ZeroClaw itself through the
`threetched` pass-through.

### 0.2 The control-plane contract

The chatbot is the **DevOps and the orchestrator**: it sees everything, it gestures at
everything, and it is **not allowed to execute** — and **it has no internet**.
Execution and network are delegated, and a **root operation needs two humans**. That
single shape explains every security rule here, so each part is a rule the code must
show:

- **Its surface is read plus intent.** It reads all state and proposes operations; it
  never substitutes for the call. A proposal is not an effect — accepting one only
  lets the original action be re-admitted once
  (`ui_workspace_contract.rs:156-161`, `:163-170`).
- **No outbound network from the chatbot process.** Anything fetched goes through
  something delegated. What delegates today is ZeroClaw on loopback — the endpoint is
  `http://127.0.0.1:844` (`deploy/runit/op-grpc-bridge/run:115`) and every config or
  turn read is built from it (`gateway_chat.rs:76-80`). Whether the bridge process
  ever dials out elsewhere is **[UNVERIFIED]**.
- **A root or disruptive operation needs two human confirmations.** The seat exists
  and is bound to the live mounted browser connection (`ui_decision.rs:1-5`, `:32-40`)
  — but it records **one** decision (`ui_workspace_contract.rs:163`,
  `UiProposalStatus` has only `Pending`/`Accepted`). Two humans is therefore a gap
  the seat must grow into, not a property it has.
- **The master identity descriptor and any secret are never carried by the chatbot
  as something it mints.** Its caller identity comes from the container's own
  binding through the mount (`CallerV1.BindCurrentContainer`), not from a credential
  it holds.

The contract is identical in all four shapes (see the table at the top), so **nothing
in the render work may assume the chatbot can execute** — a canvas that needs an
effect must go through a call and a receipt like everything else.

### Where memory lives, so the next agent looks instead of re-deriving

- **authoritative and agent-writable**: these repo documents and their commits.
- **durable and sealed**: the ledger (`snowball` seals) and the findings in
  `docs/memory-durability-20261224.md`.
- **human-indexed history**: `~/.notebooklm-sources` (with `~/.notebooklm-mcp-cli`),
  the owner's home page and home directory — every CLI conversation, collected and
  searchable through NotebookLM. It is not vectorised by design: a human searches it
  and an agent reads it, and an agent never re-syncs it.
- **derived**: project conversation vectors in Cozo/Qdrant.

Try them in that order — repo first, ledger second, history third, vectors last —
and treat anything taken from history as a lead: re-verify it against source before
building on it.

### 0.3 Where the drift already is, by tier

| Tier | Instances | Verdict |
|---|---|---|
| **1 — second schema** | `hostCatalog` + its eleven prop schemas authored in the shell (`Desktop.svelte:21-71`); `xfceCatalog` as a second catalog and `xfce-registry.ts:9-17` as a second registry, with `xfce-catalog.ts:6-22` restating the desktop shapes that `build_spec` emits (`desktop_stream.rs:519-631`); `PROFILE_JSON` (`json_render_chat_canvas_contract.rs:9`) naming 23 components no registry implements (B.5); `SCHEMA-TAG-ROUTING-CODE.md` restating routing shape as prose, and duplicated verbatim under `docs/wiki/src/library/repo/` | must derive: from a purpose document, or from the owning blob once step 1 lands |
| **2 — allowed** | the reducer's `FeedState.plugins` index (A.7) | keep; it holds the delivered schema, not a derivative |
| **3a — declared deprecated** | `config.toml`, ZeroClaw's own binary artifact. Nothing reads it in the picker today, but nothing reads the mount either: every picker call goes straight to the gateway over HTTP (`gateway_addr` → `config_request` → `GET /api/config…`, `gateway_chat.rs:70-80`) | must be read from ZeroClaw through the `threetched` pass-through, one typed method per call; the file is a copy by construction |
| **3b — cache** | `models_cache.json` (Dec 9) and the registry's `refreshed_at` (`2026-11-28T12:25:00Z`) | nothing forces them (§0.1); they are how a dead id passed every check |

Per picker call, exactly what reads a config document today — the reader to
replace, method by method:

| Call | Today | After |
|---|---|---|
| `PickerOptions` | `catalog_providers` → `GET /api/config/sections/providers.models` (`gateway_chat.rs:91-99`, called at `gateway_picker.rs:35`) | the pass-through answers |
| `PickerModels` | `catalog_models` → `GET /api/config/catalog/models` (`gateway_chat.rs:101-121`, used at `gateway_picker.rs:47`) | the pass-through answers |
| `PickerSelection` | reads the document to report what is stored (`read_config_document` `gateway_chat.rs:70-74`, used at `gateway_picker.rs:103`) | the pass-through answers — and it must say what ZeroClaw says, not a local record that happens to agree |
| `PickerSelect` | `read_config_document` → `selection_target` (`gateway_picker.rs:52-54`, `:301-333`) | `selection_target` resolves against the pass-through's answer |

No method returns the config document today: `PickerModelsOutput` carries only
`provider`/`models`/`live` (`threetched.rs:78-84`) and `PickerOptionsOutput` only
modes/providers/help/can_select (`:65-70`), while `selection_target` needs the
per-alias `api_key`/`enabled`/`credential` fields (`:301-333`). So the read has to
be exposed on the pass-through — a `PickerConfig`-shaped typed method answering
what `/api/config` answers — and nothing below it may fall back to the file.

Outside the tiers, still defects for other reasons: **waiting** — `POLL_INTERVAL`
650 ms (`desktop_stream.rs:29`), credit windows (`wire.ts:152-154`,
`desktop_wire.rs:440`), `PROGRESS_POLL`/`PROGRESS_START` (`dispatch.rs:240`,
`mount_door.rs:40-42`), `mounted.rs:928`, the 2 s prepare and 30 s opening budgets
(`desktop_agent.rs:44`, `:50-52`), the reconnect backoff (`session.ts:83`, `:399`),
the `pending`-once gate (`session.ts:307-313`) — none of it observes a state that
could just be read now; and **recovering the past** — re-deriving a spec from
in-memory `prev_spec` (`desktop_stream.rs:794`, `:784`), reconnecting to regain a
dead socket (A.2, A.5), replay-shaped `pending` — the target keeps no past: current
committed state is the whole input.

Nothing in this document repairs drift by remembering harder. Every E step is
either **read now** or **write now**; where a step is about a wait, it removes the
wait rather than tuning it.

---

## A. Where the first pass terminates, and why nothing re-arms

The first pass is not a first iteration of a loop. It is emitted once, before
the loop exists:

```
desktop_stream.rs:804   emit_diff(channel, &mut prev_spec, build_spec(...)).await?;
desktop_stream.rs:811   loop { tokio::select! { biased; incoming = read_frame(channel) => ... } }
```

### A.1 Termination points, in the order they can fire

| # | Site | Result | Re-armed today |
|---|---|---|---|
| 1 | `desktop_stream.rs:804` → `782` → `43-54`: `write_all_shared` `bail!("ipc peer closed during write")` (`:47`) or any io error | `run_agent` → `Err`, process exits | no |
| 2 | `desktop_stream.rs:804` stall: `stream.writable()` (`:45`) has no timeout | hang, not death | never — no deadline anywhere on this write |
| 3 | `desktop_stream.rs:815` `match incoming?` — `read_frame` errors: `ensure!(len <= MAX_IPC_PAYLOAD)` (`:65`), `bail!("ipc truncated frame")` (`:68`), `bail!("ipc unexpected eof after …")` (`:83`) | `Err`; the *frame* is lost and the byte stream is desynced, so the whole loop must die | no |
| 4 | `desktop_stream.rs:816` `None => return Ok(())` — a clean-looking EOF | `Ok(())`, indistinguishable from done | no |
| 5 | `desktop_stream.rs:828`, `:850` `emit_diff(..).await?` (same as 1) | `Err` | no |
| 6 | outer select drops the future: `desktop_agent.rs:506` (guard closed), `:512-523` (native stream, workspace, and the four process-exit arms) | `retain` returns | no |

Case 4 is what makes the symptom look like a clean stop rather than a crash:
`hold` returns `Ok(())` on the same `None` (`desktop_socket.rs:156`), so `serve`
reports `State::Disconnected` (`:111`), i.e. a *successful* end.

### A.2 Nothing re-arms — three independent one-shots

| Side | Proof | Consequence |
|---|---|---|
| guest process | `desktop_agent.rs:595` `MessageStream::for_match_rule(rule, connection, Some(1))`, `:598` one `calls.next()`, `:627-640` one `session()`, `:762` `session().await` is the whole of `run()` | one Attach per **process**. `run_agent` returning ends the process. There is no `loop {}` around `session()`. |
| bridge session | `desktop_socket.rs:104-109` one `agent::handoff`, `:124-161` one `select!`; `None` → `return Ok(())` (`:156`), error → `return Err` (`:150`) | one `open` per WebSocket. `serve` has no retry. |
| browser | `desktop-link.ts:48-70` constructs exactly one `WebSocket`; `#fail` (`:161-168`) closes it; `session.ts:307-313` consumes `pending` once and is the only caller of `openDesktop` (`:427-441`) | after `ended` (`:432-436`) `desktopLinkBox` is null and no code path calls `openDesktop` again; the frame only comes back on a full canvas remount. |

`read_frame` is also the *only* reader on the door side of that socket, so once
it returns, nothing else can salvage the stream.

### A.3 State that dies with the pass

`prev_spec` (`desktop_stream.rs:794`) and `viewports` (`:793`) live in guest
memory and are lost with the process. On the UI side `#spec` is nulled on close
(`desktop-link.ts:62`) and on any non-live state (`:186-193`). So after any
line in A.1 there is **no source from which the last spec could be re-derived** —
the mount holds no desktop composition at all (section B).

### A.4 Protocol details that make the death silent or unrecoverable

- Tag handling: `Some(_) => {}` (`desktop_stream.rs:831`) discards every tag but
  `TAG_ACTION`. The door never sends `TAG_PATCH`, so door→guest is action-only;
  a mis-tagged or unknown frame is a silent no-op, never an error.
- `pack_patch_frames` **silently drops** any single patch that alone exceeds
  `MAX_IPC_PAYLOAD` (`desktop_stream.rs:313-315`, `continue`). A `PixelViewport`
  carries a base64 JPEG up to `MAX_SNAPSHOT_BYTES` 40 KiB (`:28`, `:496`), i.e.
  ~54.6 KiB before the JSON envelope, so the viewport patch is exactly the
  patch that can vanish — and because `*prev = Some(next)` (`:784`) still runs,
  the dropped patch is never re-derived.
- `biased;` (`:813`) polls the action arm first: a steady action stream starves
  the 650 ms ticker outright.
- `POLL_INTERVAL` 650 ms (`:29`) plus one `inspect_desktop` per tick (`:835`) —
  four subprocesses joined (`:458-463`) plus one `xprop` per window (`:475`) and
  up to one `import` per window (`:842`) — awaited inside the `select!` arm, so
  the arm only completes after all of them. While it runs, patches and actions
  are not serviced at all.
- Waits stacked on the same path: `PROBE_TIMEOUT` 3 s (`:31`), `CMD_TIMEOUT`
  10 s (`:30`), and on the bridge `prepare_deadline` 2 s (`desktop_agent.rs:44`),
  the 30 s `opening_deadline` (`:50-52`), `PROGRESS_START` 5 s / `PROGRESS_POLL`
  60 ms (`mount_door.rs:40-42`, `:343`, `:367`), `PROGRESS_POLL` 60 ms again
  (`mounted.rs:928`), `PROGRESS_POLL` 50 ms (`dispatch.rs:240`).

### A.5 The dead-end state the operator sees

Observed: the settings surface renders, both primary controls dimmed, no console
error at all, and the background never gets a frame. That combination is not a
failed call. It is the UI's own gating arithmetic landing on a state with no exit.

`DesktopSettings.svelte:132` disables Open on four disjuncts:

```
disabled={held || busy || committed.mode !== 'on_demand'
          || (committed.phase !== 'inactive' && committed.phase !== 'running')}
```

- `held` is `link !== null` (`:51`, from the `link` subscription) — the local
  socket object, not any proof of a live stream.
- `Allow desktop on demand` at `:125` is disabled by `!$configure || busy ||
  (selected === committed.mode && !pendingStop)`. The third term is the normal
  post-init state (`session.ts:359-369` auto-commits `on_demand` at revision 0),
  so that button being dim *is* the proof that `on_demand` is already committed —
  and it stays dim, correctly, while nothing is attached.

So the only live question is which of `held` / `phase` holds. Both can, and both
paths are terminal:

| Condition | How it gets stuck | Recovery |
|---|---|---|
| `held` true with a dead-silent stream | `#resolveEnded` only runs from `onclose` (`desktop-link.ts:61-69`), which only fires if the socket actually closes. A guest that stalls mid-write (`desktop_stream.rs:43-54`, no timeout) or stops reading (`:73-93` `read_exact_shared` waits on `readable()` forever) leaves the socket open and `hold` awaiting a frame that never comes. | none — `session.openDesktop` refuses a second socket while one is held (`session.ts:428`) |
| `phase === 'attached'` | `attached` is projected from *in-memory* capacity (`desktop_capacity.rs:291-296`, set at `:435-444`), not from the mount; it is written back only by `set_mode`, `publish_attachment` (`runtime_desktop.rs:537-551`) or a release (`:633-646`). | none from the surface — the repair is the same-mode `set_mode` behind the disabled button; the auto gate also accepts only `inactive`/`running` (`session.ts:308-313`) |

Three things make it silent rather than failing:

1. The release back to `running` exists (`runtime_desktop.rs:633`,
   `Release::into_update` `:246-253`, `state_of` `:175-189`) but it runs only
   after `binding.closed()` (`:621`) — which is exchange-closed / lease-ended /
   detached (`runtime_fuse/desktop.rs:255-265`), i.e. after the **guard** closes.
   Socket death alone does not reach it. A silent-but-live socket keeps the guard
   open, so `phase` can stay `attached`. **[INFERENCE: the control flow is
   source-verified; that no other writer exists is a whole-tree grep, and the
   survival itself is unobserved — F.]**
2. Even when the guard does close, the release can be skipped: it requires
   `mark_attached(false) || self.ready.is_some()` (`:633`) and then a successful
   readback equal to the in-memory policy (`:642-645`). `mark_attached` already
   mutated memory (`desktop_capacity.rs:435-444`), so a skipped publication
   leaves the committed phase at `attached` with nothing to retry it.
   **[INFERENCE: both skip conditions are visible; neither is observed taken.]**
3. Nothing beats. `Display::Ping` exists as a decoded record
   (`desktop_wire.rs:121`, `:391-398`) with a client reply
   (`desktop-link.ts:179-181`, guarded at `wire.ts:365-366`) but **no production
   producer** — the only other sites are the encode kind (`:427`), its encode
   arm (`:563`) and two unit tests (`:719`, `:831`). There is also no read
   timeout anywhere on the channel (`desktop_stream.rs:73-93`,
  `desktop_socket.rs:149-158`). **[VERIFIED: `grep -rn "Display::Ping" crates/`
   returns exactly those four sites — two match arms, two tests — so no
   production `Display::Ping` is ever constructed.]**

Two writes can still correct `attached`: the guard-close release (below) and any
same-mode `browser_desktop.set_mode`. The second exists already — `decision`
returns `Unchanged` whenever the requested mode equals the committed one
(`desktop_policy.rs:93-94`), and that branch re-reads `attached` from capacity
(`:177`) and publishes the corrected projection (`:236`, `:241`) — so a
same-mode `set_mode` is the manual repair, and it is the call sitting behind the
disabled "Allow desktop on demand" button (`DesktopSettings.svelte:125`).

The surface then actively hides the fault: while `held` is true the "connection
ended" alert is suppressed (`DesktopSettings.svelte:133`), and the status line
prints `Committed desktop is On demand (Attached).` (`:38`), which reads as
healthy. Every remaining escape is blocked:

- automatic: `pending` was consumed at the first successful open
  (`session.ts:309-313`) and the gate never re-fires;
- manual: the button is disabled by both terms above, and the same-mode
  `set_mode` that would republish the phase is the button's own action, so the
  correction is unreachable from the surface;
- programmatic: `openDesktop` returns early because `desktopLinkBox` is non-null
  (`session.ts:428`).

Result: a permanent, error-free dead end. `phase` is one of the only three fields
in the blob (`browser_desktop.rs:38-48`) and nothing carries the attachment
generation, so the UI cannot distinguish "attached and streaming" from "attached
and silent" — and the mount, which holds the state, is never asked.

**`$configure` is also compiled shut.** `hydrateDesktop` gates on a build-time
variable and three grants (`session.ts:345-350`), then feeds the same boolean to
the revision-0 auto-init (`session.ts:324`). The variable is in no env file —

```
.env.production:3-4          only VITE_OPDBUS_DOOR and VITE_OPDBUS_ISSUER
.env.example:2-5             same two
scripts/publish-op-web.sh:62 loadEnv(..., "VITE_OPDBUS_") — desktop var not even loaded
scripts/publish-op-web.sh:67 validates only the two DOOR/ISSUER keys
```

— so Vite inlines it as absent and its dead-code pass removes the whole
expression. The built artifact proves it: `dist/assets/immutable/nodes/2.C1G8fVss.js`
contains no `VITE_DESKTOP_ON_DEMAND_PRINCIPAL`, and the compiled `hydrateDesktop`
is

```js
let{principal_id:n,held_capabilities:r}=jE(t),i=Array.isArray(r)&&r.includes(`cap.desktop.configure@v1`);
return this.desktopConfigureBox.set(i),!1
```

i.e. it returns literal `false` unconditionally. Two consequences: `$configure`
reduces to the configure grant alone — the principal match and the `view`/`start`
checks are dead code in the deployed bundle — and `initialize.set(allowed)` is
always false, so `initializeDesktop` never runs and a fresh identity stays at
`revision 0` / `mode: off` with nothing auto-opening. `configure` still arrives, so
in the observed state `$configure` is *true* and the settings fieldset is enabled;
the button dimming reported live is therefore the A.5/A.6 gating, not this.

**Ruling: the variable goes away for now.** The desktop loads by default without
it. Instead the default is a model constant, at the place provider and model are
resolved — and it is not a stopgap: Gnoppix provides a set of free open-weight base
models through membership, and we are shipping their evaluation offer, so their
models become our shipped defaults. The constant is therefore **a Gnoppix
open-weight base model, chosen from the bundle they ship with the product** (the
bundle ships; nothing is fetched later for it), and the key arrives with
membership. For the deadline it is pinned concretely to the pair proven live today —
provider `opencode`, model `deepseek-v4.1-flash` — and the picker leaves the load
path for this push; the settings page and its fields stay deferred.

Mode is needed with it: mode is chosen on the chat under the deferred split (A.6)
and **defaults to the render mode** for this shape (`ui_render`), so a desktop turn
needs no mode decision from the user.

The consequence is what matters: **no identity predicate decides whether the canvas
exists.** `hydrateDesktop` keeps the configure grant for what the settings page may
do, and stops feeding a principal match into whether the desktop opens
(`session.ts:324`, `:345-350`). Nothing else may reintroduce a verdict there
without saying why the canvas should be withholdable.

### A.6 What the background waits for that it does not need

The desktop surface member is not taken from `browser_desktop` at all. It is
taken from the *picker* blob's schema frame:

```
container_ui_door.rs:813-817   PICKER_PLUGIN = "threetched"; its ui_surfaces goes first
container_ui_door.rs:1020-1026 one sort, first frame of the initial pass only
container_ui_door.rs:1040-1056 schema frames are sent per plugin in that pass
session.ts:191-193             desktopSurface null "until that blob declares it"
session.ts:549-558             all four surfaces set only inside the threetched schema frame
desktop-surface.ts:27-35       parseDesktopMember requires path '/canvas', name 'browser.desktop'
Desktop.svelte:110          showingDesktop = !!desktopMember && !!ownedLink
Desktop.svelte:230-237      DesktopFrame renders only when showingDesktop
```

There is a second dimension that makes this worse than blob choice: **there are two
3tchedFS surfaces**. `3tched` / `3tchedFS`, with the digit, is our code and our
surface — mount name `3tched_fs`, parse string `3tched` (`namespace.rs:33-61`);
`threetched`, spelled out, is the ZeroClaw-backed surface carrying `threetched`,
`threetched_plugins` and `threetched_skills`, mounted at `/run/mounts/threetched`
or `/run/mounts/threetchedFS` (`mount_door.rs:39`). Both run our engine over the
same catalog. The guest agent pins **our** surface —
`GUEST_UI_MOUNT = "/run/mounts/3tchedFS"`, and `guest_surface` requires
`surface == 3tched` (`mounted.rs:60-70`, reached by `open_desktop_agent` at
`:390-392` and the agent's own identity gate at `:368-376`) — while the purpose
documents live in the `threetched` blob, on the **ZeroClaw** surface. The frame
that tells the shell the desktop exists does not even come from the mount the
desktop runs on.

So a blank background during a slow picker load is a *gating* defect, not a
failure: the desktop's own projection is independent of the picker blob on both
sides —

- private state arrives on its own subscription (`session.ts:300-324`), and
- `set_mode` is a direct mounted write (`fuse_fs.rs:1314-1318`).

The desktop therefore waits on an unrelated blob to arrive, and loses its surface
entirely whenever the picker is re-read (A.7).

**Direction.** The failing dependency was *only* the picker: the chat itself loaded
on every turn. What was called the picker collapses into **two fields** — model and
provider — on the **settings page**, which is its own real destination with room to
grow. There is no picker surface and no picker component of its own; those are two
selects among the other settings. **Mode** belongs to the chat. Four things follow:

- the chat must never wait on settings to be able to answer — its transport sends
  the text and the mode only, and the committed provider/model is resolved
  server-side (`TurnInput` carries `chat_id`/`mode`/`message` and no provider or
  model, `chat_sdk.rs:41-49`; the browser sends the same three plus options,
  `door-chat-http.ts:38-44`);
- model and provider are ordinary fields on that page, alongside whatever else
  accrues there, reached by going to settings — not a gate on the canvas and not a
  per-turn round trip;
- mode lives on the **composer**, chosen per turn (`TurnInput.mode`,
  `chat_sdk.rs:47`), so `require_committed` (`gateway_picker.rs:291-296`) governs
  only the settings page's own fields, which is where it belongs;
- the desktop stays the **home canvas**: a settings visit does not destroy it, and
  returning from settings returns to the same mounted desktop (the catch-all route
  already keeps the shell, A.9).

**Deferred — not on the critical path, and out of this push.** Demo by the 1st: the
hardcoded pair carries it, so the settings page and its picker fields wait — until
things are stable, or for the NVIDIA hackathon. Nothing in the desktop-load work
waits on them: the chat already answers without the settings fields, and the
desktop already opens without them (A.9). The direction above is kept so the deferred work has a target, and the
steps below are ordered so the load work (A.9, steps 13–19) never depends on it.

### A.7 The settings fields must be indexed from SHM, not reloaded

The only index on this system is the state in SHM, which is the blob schema. The
settings fields and every surface declaration must be indexed from that state once,
not loaded per turn or per reconnect. Every place that reloads:

| Reload point | Site | Effect |
|---|---|---|
| surfaces nulled on every reconnect | `session.ts:176-179` (`replacePicker`) | all four surfaces vanish, then must be re-fetched from a fresh first frame |
| member set only from a catalog-wide pass | `session.ts:549-558` | a surface cannot exist outside that pass |
| schema re-shipped every subscription | `container_ui_door.rs:1020-1026`, `:1040-1056` | the picker blob's whole schema crosses the wire per connection |
| reseal forces a full re-read | `session.ts:539-545` (`resealed = true` → break → reconnect) | the index dies with the catalog hash |
| per-request schema HTTP | `container_ui_door.rs:1704-1724`, `:1762-1813` (`/api/schema`, `/api/plugin-schema/:id`) | a fresh mount read per request, no local index |
| catalog per admission | `3tched.com/src/chat/mounted-catalog.ts:12-16` → `fuse get_catalog` | full catalog through a call file to admit one application |

`render_turn` is the contrast and the model: it re-subscribes and re-reads
committed state every turn (`container_ui_door.rs:1425`, `:1003-1013`) because
SHM is the authority, and it never re-fetches a schema to do it.

Correct shape, in this codebase's own terms: **one index keyed by `plugin_id` and
carrying the serving `surface`, each entry holding that blob's own schema and
`schema_hash` plus its declared purposes, taken from SHM through the mount once**,
invalidated only by a `schema_hash`/`catalog_hash` change.

No new structure is needed for it: `FeedState.plugins` already *is* a
`plugin_id → PluginFeed` map whose entry already carries `schema` and `schemaHash`
(`state/reducer.ts:31-37`), and the frame already carries the invalidation signal
(`render-stream.ts:56-72` keeps `schema_hash` and `catalog_hash`). The change is
to populate purposes into that entry and to read surfaces from it instead of from
the frame — not to add an index type. A turn, a rerender or a reconnect then
consults the index; none of them loads a schema.

**The index is tier 2** (§0.1): allowed, and only because it does not copy. It
holds no derived value — the entry *is* the delivered frame's own schema and hash,
and the moment the same blob is read again the entry is replaced rather than
reconciled. It caches no lookup result, computes no projection, and survives only
because the reducer is where the bytes already are. Anything an entry added beyond
the frame's own content would be tier 3 and would have to be justified.

### A.8 Surface membership is a purpose, and a purpose belongs to its blob

A purpose is how a schema extends its own functionality into a surface, and there
are only four. Today all four purpose documents are authored inside the
**threetched** schema (`threetched.rs:195-215`, `:273-296`, `:219-231`, `:237-…`)
and consumed from that one frame (`session.ts:554-557`), while the plugin they
belong to declares only its own capabilities
(`browser_desktop.rs:17-20`: `cap.desktop.view@v1`, `…start@v1`, `…control@v1`,
`…configure@v1`).

| Purpose | Belongs to | Authored in | Read from |
|---|---|---|---|
| `desktop` (`/canvas`, `browser.desktop`, `browser_desktop.frame`) | `browser_desktop` | `threetched.rs:273-296` | `threetched` frame |
| `seals` | `snowball` | `threetched.rs:219-231` | `threetched` frame |
| `livelog` | `livelog` | `threetched.rs:237-249` | `threetched` frame |
| `routing` | `routing` | `threetched.rs:254-265` | `threetched` frame |

The index of A.7 therefore carries `plugin_id → {surface, schema, schema_hash,
purposes}`, an entry may name a purpose the shell does not know (`Unknown` member,
rendered or skipped by its own rule, never an error), and a surface exists iff its
purpose is in the index **and** the caller holds that surface's capability.
Consequence, stated plainly: the desktop surface today is a member of the picker's
delivery, from the other surface, so it waits on
an unrelated blob's frame and dies when the picker is re-fetched; under the purpose
index it exists exactly as long as the `browser_desktop` purpose is present and its
capability is held, independent of picker timing.

Is the cross-surface placement design or accident? **By design.** The `threetched`
surface is a ZeroClaw binary-backed pass-through: the ZeroClaw schema, unmodified,
sealed into blobs, where any ZeroClaw function is callable and each one is a typed
D-Bus method that shells out to `zeroclaw <feature> --flag`. It is not ours to
redesign, so the purpose documents live in a pass-through schema on purpose and
stay there. Nothing about the purpose mechanism moves.

What follows instead: every purpose read crosses surfaces and must name its
surface, our data stays on our surface in our blob (the composition, in
`browser_desktop`), and the reader must **tolerate an unknown purpose** — because a
feature we sit on can change under us, the four purposes are not a closed set. And
`native_plugin`'s split (`mount_door.rs:114-118`, `browser_desktop` asserted off
the `our` projection at `:453`) is the same rule seen from the door: our blob is
ours, the pass-through blob is not.

### A.9 The desktop is the homepage, not a page you navigate to

The **Desktop** component is the interface, and the chatbot renders into it. There
is no gallery-first page and, after the one load, no document: the shell is fetched
once from the door's `/` and every rendered view arrives as stream chunks (D.3).
`Desktop.svelte` owns the whole viewport; `ChatDock` is its only floating layer and
the desktop is the canvas's first content, mounted with the drawer closed.
Everything below is measured against that.

The layers, as built: the canvas owns the viewport and the drawer is the only
floating thing over it — `ChatDock` is `position: fixed; z-index: 6`
(`ChatDock.svelte:58-68`), its pull tab toggles size on click (`:41-43`) and Escape
only minimizes (`:32-37`), and the drawer body is always mounted — `.window` carries
`hidden={size === 'min'}` (`:44`), not an `{#if}` — so opening and closing never
remounts what is underneath. Both belong to `Desktop.svelte`: the canvas is its
content, the dock its one float. What guarantees the thing underneath survives
navigation is the single catch-all route
(`src/container-chat/routes/[...path]/+page.svelte:7`); the canvas sits under the
drawer at `z-index: 0` (`Desktop.svelte:411-415`) and `ChatDock` is one step
above the tools button (`:416-426`, `z-index: 5`).

There is also no static hierarchy to navigate: the server serves the shell once and
**every "page" is a canvas the chatbot renders into it**. Paths are names the chat
renders, not documents. The catch-all is the whole router on purpose, `/` is only
the first rendered canvas — the desktop — and a menu path must re-render the canvas
rather than fetch a document. Two things still behave document-shaped and are
defects of the same family: `path` reaches `ContainerChat` and the container
`ChatCanvas` is route-blind (props are only `session` and `openChat`,
`Desktop.svelte:87`; `ContainerChat.svelte:33` passes nothing else), so a menu
path changes nothing by itself; and the nav row renders a sealed `navSpec`
(`Desktop.svelte:202-211`, `:373-377`) with no route plumbing on the container
route, against a stub that still says "What the menu lists is an open owner
decision" (`NavMenu.svelte:2`). The one deliberate exception is `/compliance`:
`ContainerChat.svelte:24-31` short-circuits to `ComplianceView` before `ChatCanvas`
exists, because that view is not a canvas — it renders the sealed catalog's
component list directly, so it needs the catalog and no session, drawer or route
state.

How a page is entered today, in the container build: `VITE_CONTAINER_CHAT=1`
swaps the route root (`svelte-vite-options.ts:22`, set by `package.json:9`
`build:container`), so the live entry is
`src/container-chat/routes/[...path]/+page.svelte:7` → `ContainerChat.svelte`
(`:33` → `Desktop.svelte`). That route is one catch-all for every menu path, so
the session and canvas persist across navigation instead of remounting;
`ContainerChat` otherwise only short-circuits `/compliance` to `ComplianceView`
(`:24-31`). `openChat` comes solely from the path (`+page.svelte:7`,
`path === 'chat'`) and does one thing — `Desktop.svelte:220` seeds `chatSize`.
It has no bearing on the desktop. (The dashboard build instead routes through
`src/routes/[...path]/+page.svelte:28` → `ChatApp`, which keeps the shell mounted
by the same catch-all argument stated at `:10`.)

`ChatCanvas` has no desktop default. The two states are exclusive branches of the
same `{#if}`:

```
Desktop.svelte:230-237   {#if showingDesktop} <div class="desktop-frame"> <Renderer …/>
Desktop.svelte:238-246   {:else if session} <section class="desktop-landing"> settings
```

and the CSS is still a step behind that model: the frame is `position: fixed;
inset: …; z-index: 0` (`:411-415`) so it occupies the viewport only while it
exists; the landing settings panel is ordinary flow inside `.canvas` (`:404-410`),
which itself keeps document padding (`:384-386`) under a `min-height: 100vh` page
(`:380-383`); and the tools column stops being flow and becomes a second fixed
overlay above the frame (`:428-434`) once attached, opened by the tools button
(`:248-251`, shown whenever `session` is set) with the column `hidden` unless open
(`:253`). So two floats end up over the canvas — the tools column and the dock —
where the model allows only the dock.

Without an attachment, then: **an empty full-bleed canvas plus the drawer** — not a
settings page and not a gallery. The landing panel is merely what the canvas shows
when it has no desktop to show, and the tools column is the second float that
should not be one.

`ea28069` ("land on desktop not gallery") moved in that direction and stopped at
the boundary of the flag: it deleted the always-rendered `DesktopSettings` from
the tools column and made the settings panel the `{:else}` of the frame branch,
demoted provisioning behind its own toggle, renamed the tools button, and made
the column `hidden={!!session && !toolsOpen}`. Its whole diff is that one file
(`Desktop.svelte`, +34/−8). It did **not** touch the flag itself —
`showingDesktop = !!$desktopMember && !!ownedLink` (`:110`) still gates everything,
and every input to it is still a gate.

**The canvas must simply load.** An uncommitted `browser_desktop` — today
`schema_only`, `value: null`, `value.json` returning `EIO` — is not "the desktop is
off". It reads as **on demand and running, and it opens**. `set_mode` is
persistence; it is not the precondition for a canvas existing, and "Desktop settings
unavailable" must never be the home page.

To get that, three things stop:

- `showingDesktop` stops requiring a `desktop` view **and** a `desktopSurface`
  member (`Desktop.svelte:110`) — the canvas exists regardless of either;
- `openDesktop` stops requiring `phase ∈ {inactive, running}`
  (`session.ts:430`) — an absent, unknown or `attached` phase all open;
- the settings surface stops owning the canvas (`Desktop.svelte:238-246`) — it
  becomes its own page, reached from the desktop, where model, provider and anything
  else that accrues can grow as ordinary fields; the desktop underneath is not
  destroyed by the visit.

Once the canvas no longer depends on them, the gates below decide only **what the
settings page shows**, in the order they bind:

| # | Gate (settings-page contents now) | Site |
|---|---|---|
| 1 | the open request is consumed once and never re-arms | `session.ts:309-313` |
| 2 | the surface member only arrives with the picker's schema frame | `session.ts:554-557` (A.6, A.8) |
| 3 | `openDesktop` requires `phase ∈ {inactive, running}`, so `attached` blocks it | `session.ts:430` |
| 4 | revision 0 is never initialized to `on_demand` because the env var is compiled out — the variable is being **removed**, so this one closes by deletion | `session.ts:324`, `:345-350` (A.5) |
| 5 | the container build itself is opt-in: `publish:op-web` runs plain `npm run build` with no `VITE_CONTAINER_CHAT`, so what is published depends on the caller's environment | `publish-op-web.sh:54`, `package.json:9`, `svelte-vite-options.ts:22` |

Without 3 and 4 cleared, the settings page's "Allow desktop on demand" is the only
route and it is disabled; with them cleared the page is merely where settings live.

Target, in one line: **the canvas is mounted at full bleed on load with the desktop
as its current content and the drawer closed or minimal until used, and it stays
mounted across chat turns and rerenders while the drawer toggles over it** — no
click, no gallery first. The catch-all route already supplies the persistence and
`ChatDock`'s `hidden` body already supplies the cheap toggle, so what is missing is
the automatic attach and the removal of the second float, not either mechanism.

---

## B. The 72-blob floor (86 live): what carries the composition, what is still X11-shaped

### B.1 Neither side carries the composition: no blob holds it, and the pipeline reads none

Two separate gaps. Both are now proven. (The shell component is `Desktop.svelte` —
renamed from `ChatCanvas.svelte`; the line numbers below are the pre-rename ones
and may shift by the rename. **Provisional pending the SDK name check** — component
names here are API, not arbitrary: AI SDK / chat SDK components and json-render
exports, several of them previously guessed.)

**Gap 1 — the pipeline reads no blob.** `build_spec`
(`desktop_stream.rs:513-651`) composes the whole spec from three in-process
structs — `DesktopSnapshot` (`:118-125`), `TerminalState` (`:136-144`),
`ViewportSnapshot` (`:127-133`) — filled by subprocesses, not reads. The guest
mount is opened exactly once, for admission, and never read for content:

```
desktop_workspace.rs:614   MountedNamespace::open_desktop_agent()
desktop_agent.rs:507       run_agent(channel, display)   // display is a string ":0"
```

**Gap 2 — no blob carries it either.** The invariant count of 72 is a floor; the
live catalog is **86 blobs** under `/dev/shm/opdbus/plugin-blobs/`. A quoted-key
scan of all 86 for
`window|windows|window_id|workspace|geometry|viewport|panel|launcher|focused|minimized|screen|resolution|tile|frame`
returns 7 blobs, and none of them for a composition reason:

| Blob | Why it matched | Carries composition? |
|---|---|---|
| `json_render`, `chat_sdk` | component prop names | no |
| `oscal_subid_registry`, `ai_sdk` | the word "resolution" | no |
| `cms`, `gemma_brain`, `project` | "workspace" as a category/module name | no |

The near-misses all stop short:

| Site | What is actually there |
|---|---|
| `threetched.rs:258` | `routing.panel` — the *routing* panel, not the desktop |
| `threetched.rs:271-296` | `browser_desktop.frame` declared with `"properties": {}` (`:283`) and `"slots": []` (`:285`) — a slot with a name, no data |
| `identity_sled.rs:621`, `:706` | `desktop_mode` only |
| `login1.rs:168` | a session display string (`pub display: String`) |
| `linux_desktop.rs:207` | `pub struct LinuxDesktopState {}` — the systemd guard |
| `freedesktop.rs` | no state struct at all (zero `pub struct …State`) |

Every composition concept therefore lives only in process, in the producer:
`X11Window` (`desktop_stream.rs:104-115`), `WorkspaceInfo` (`:97-101`),
`ViewportSnapshot` (`:127-133`), assembled at `:517-651` with the launcher list
hardcoded at `:623-629`. Nothing survives the process.

Blob reads already exist, per blob, elsewhere in the same mount — the pattern Gap
1 should adopt:

| Purpose | Site | Per-blob schema used |
|---|---|---|
| live object read | `namespace.rs:687-701` — `object_for_view(...)?.schema`, then `read_public_for_view`, then `pointer` into that blob's value | yes, the blob's own |
| pinned-catalog recheck on read | `source.rs:42-75` | yes (schema hash per plugin) |
| call bind | `fuse_fs.rs:1614-1628` — `source_schema_hashes.get(plugin_id)` → `bind_call(..., schema_hash, &declaration)` | yes |
| authority | `fuse_fs.rs:1250-1295` `authorize_node` on the sealed `required_capability` | yes |
| progress read during a call | `fuse_fs.rs:1861-1870` | — (bus calls only) |

### B.2 What is still X11-pixel / subprocess shaped

| Concern | Site | Shape |
|---|---|---|
| geometry, workspaces, active window, stacked windows, minimize | `desktop_stream.rs:458-463`, `:475` (`xrandr`, `wmctrl -d`, `wmctrl -lGx`, `xprop`) | 4–N subprocesses per tick |
| window pixels | `:493-494` `import … jpg:-` → base64 data URL | subprocess + 53 KiB payload per window |
| actions | `:677`, `:685`, `:696`, `:701`, `:712` `wmctrl` / `spawn` | subprocess, result discarded with `let _` |
| terminal | `:731-763` `/bin/bash -lc` with a `__3TCHED_PWD__` sentinel | subprocess, captured into a string |
| the spec itself | `:513-651` one `Spec` (`:160-164`, `root` + flat `BTreeMap<String, Value>`) | one flat document, no schema/catalog identity |

### B.3 One flat `Spec` is assumed at every hop

| Hop | Site | Missing per-blob identity |
|---|---|---|
| element construction | `desktop_stream.rs:513-651`; keys `win-0x…` (`:568`), `vp-0x…` (`:569`) | no `plugin_id`, `schema_hash`, `object_path` |
| `Spec` type | `:160-164` | no hash fields |
| patch paths | `/elements/<key>` (`:253`, `:264`, `:281`, `:290`, `:295`) | no per-blob namespace, no blob-qualified pointer |
| IPC | `desktop_wire.rs:122-123`, `:428` — `Patch(&[u8])`, raw JSON bytes | frame carries no hash/generation |
| outbound limits | `desktop_wire.rs:40-50`, `:430-433` | cap is size-only |
| committed state | `browser_desktop.rs:38-48` — `mode`/`revision`/`phase` only | nothing names the composition |
| UI apply | `xfce-catalog.ts:118-126` `applyDesktopPatches`, one `Spec` | no hash, no blob key |
| UI registry / catalog | `xfce-registry.ts:9-17`, `xfce-catalog.ts:24` | one catalog, no schema hash |
| UI record | `wire.ts:286-303` `check(this.#phase === "ready" && size > 0)` | patch accepted on phase only |

The one per-blob binding form that already exists is
`{"$state": "/plugins/<plugin_id>/<object_path>"}`
(`json_render_chat_canvas.rs:8-13`), and it is used only by chat canvases, never
by the desktop.

### B.4 Concrete places a per-blob schema kind must be dispatched

1. `desktop_stream.rs:513` — spec builder must take `(plugin_id, schema_hash,
   object_path)` per element instead of a `json!` literal, which first needs
   those fields to exist in the owning blob's schema (B.1, step 1).
2. `desktop_stream.rs:160-164` / `568-569` — element keying and `Spec` fields.
3. `desktop_stream.rs:239-304` — `diff_spec` paths qualified per blob.
4. `desktop_wire.rs:428` (`Display::Patch`) — carry the blob revision/hash with
   the bytes, or add a `Display::PatchBegin { plugin_id, schema_hash, generation }`.
5. `desktop_socket.rs:140-143` — admission gate keyed by blob, not only by phase.
6. `xfce-catalog.ts:118-126` + `wire.ts:286-303` — apply against a per-blob
   subtree with the schema check the reducer already keeps for `data-state`
   (`render-stream.ts:56-72` carries `schema_hash`, `catalog_hash`,
   `state_generation`).
7. `browser_desktop.rs:38-48` — a field that names the composition (or the
   composition is derived, which needs no new field).
8. `namespace.rs:687-701` — already correct; becomes the *only* read the loop
   performs, which is the point.

### B.5 Only catalogued components may render — and the refusal must name the one that did not

Hard rule: only a component registered in the catalog may render, through
json-render. Anything else must be **refused by name**, never rendered blank and
never silently swapped.

Today both halves of that rule are broken, in opposite directions.

**A component the profile admits but no one can draw.** The two sets simply differ:
the sealed profile names **62** components (`json_render_chat_canvas_contract.rs:9`,
the `PROFILE_JSON` one-liner) and the client registry holds **41**
(`canvas/registry/index.ts:44`). 23 are profile-only — lowercase survivors of an
older dashboard UI, `badge container dashboardBarChart … dashboardTree heading
notebookHeader notebookSourceList pageHeader row stat text`; 2 are registry-only,
`CompliancePage` and `ContainerNavigation`, which the shell composes and which the
chat canvas deliberately withholds from the model; 39 are shared. Every render path
narrows the registry to what is both implemented and sealed:

```
Canvas.svelte:22        implemented = comicComponents ∩ sealedNames
Desktop.svelte:166   names.add(name) only if Object.hasOwn(comicComponents, name)
```

So a `pageHeader` or a `dashboardTable` passes the server validator — it is in the
profile — and then simply never gets a registry entry. json-render renders an
element whose type is absent from the registry as nothing, and nothing is reported.
**The profile is the wrong side**: it still carries vocabulary the bundle cannot
execute, and the registry is the deployment truth because it is what the browser can
actually run. The profile must shrink to the registry's set — and the 2 registry
names the canvas withholds stay withheld on purpose, not by omission.

**A component outside everything.** The server does refuse, and it is even named
internally — `json_render_chat_canvas.rs:296-303` yields
`Invalid Canvas component: {name}`, and `runtime_chat.rs:1011-1013` routes it to
`components::NOT_IN_CATALOG`. But the notice the user gets is generic:
`"JEV rejected this answer (not_in_catalog)."` (`runtime_chat.rs:947-948`), and
`CanvasCheck::NotInCatalog` then takes `unchanged(ctx, result)`
(`runtime_chat.rs:340`) — the drawing is dropped and the reason names nothing.

There is a second, quieter drop on the turn path: `turn_view::build` discards any
model canvas that fails the sealed rules (`turn_view.rs:38-40`, `filter`) and
falls back to a tracked-calls-only canvas (`:45-51`) without saying so — the same
tolerance, one layer up.

The three host components are excluded from *authorship* only, and that is a
different rule from renderability: `HOST_COMPONENTS` is
`antigravityChatContainer`, `chatRouterPicker`, `chatMessage`
(`json_render_chat_canvas.rs:24-28`) — the shell's own chat container, router
picker and message bubble, which it composes itself, so a model canvas must not
nest a second one. `DesktopFrame` and `DesktopSettings` are host components too,
yet they render because a **purpose created them** (A.8): the desktop frame comes
from `desktop_surface()`'s purpose (`threetched.rs:273-296`), the settings panel
from the same member as its `{:else}`. Being un-authorable by a model and being
unrenderable are therefore orthogonal.

Fix, at the one place both halves meet: the profile and the registry must be the
same set, checked where the membership test already lives — `self.props.get(name)`
(`json_render_chat_canvas.rs:296-303`) and `components::missing_types`
(`chat_components.rs:72-87`, which compares against `validator.profile().components`
and is called at `runtime_chat.rs:1007`) — and the refusal must carry the name
into the receipt instead of collapsing to `not_in_catalog`. Concretely: refuse with
the offending `type`, in the notice and in `CanvasCheck`, so `:340` can report it.

Two shapes are also declared twice in the UI — tier 1 violations, the same rule one
layer over (§0, "nothing is declared twice"):

- `hostCatalog` (`Desktop.svelte:21-71`) declares eleven host components and
  their prop schemas locally. Every one of them already has a sealed purpose
  carrying exactly that member and `props_schema` (`desktop_surface()`,
  `threetched.rs:273-296`, is the pattern; `gallery`, `seals`, `livelog`,
  `routing` likewise). Derivable: yes — the host registry should be built from the
  purposes in the index, not authored beside them.
- `xfceCatalog` plus `xfce-registry.ts:9-17` is a **second** catalog and registry
  inside the desktop frame, and `xfce-catalog.ts:6-22` re-declares the shapes
  (`workspaceItem`, `panelWindowItem`, `launcherItem`) that `build_spec` emits as
  bare `json!` (`desktop_stream.rs:519-631`). Derivable: yes, once step 1 puts
  workspace/window/launcher on `browser_desktop`'s own schema — then the desktop
  needs no separate registry at all, only the host renderer plus `$state` (step 15).
  Until step 1 lands it cannot be derived from anything, which is exactly why the
  copy exists.

---

## C. The write direction: where it dies

### C.1 What the mount already supports

A call is ordinary local I/O: `open(operations/<plugin>/<method>/call)`,
`write(arguments)`, `fsync`, read the receipt —

```
fuse_fs.rs:1297-1313   run_call; desktop `open` refused unless carrier-bound
fuse_fs.rs:1614-1634   bind_call with the blob's own schema_hash + declaration
fuse_fs.rs:1599-1609   authorize_node against the sealed required_capability
mounted.rs:907-925     execute_descriptor / read_descriptor (write, sync_all, bounded read)
mounted.rs:200-213     DesktopReceipt carries the terminal D-Bus receipt
```

`set_mode` is already exactly this (`fuse_fs.rs:1314-1318` refuses it on any
non-local route; `:1391-1405` `settings_file` gates the ioctl surface).
Refusals are typed (`CallError::Refused`, `:1265`, `:1290`), so a denied write
is a read-able diagnostic, not a silent drop.

### C.2 Where each browser action actually goes

| Action (`xfce-catalog.ts`) | Path today | Dies at |
|---|---|---|
| `focusWindow`, `closeWindow`, `minimizeWindow`, `switchWorkspace`, `launchApp`, `runCommand` | `action-context.ts:3`, `DesktopFrame.svelte:14-16` → `desktop-link.ts:105-111` → `wire.ts:336-375` → `desktop_socket.rs:136-143` → `desktop_stream.rs:662-773` | 5 silent gates, in order: (1) `readyState !== OPEN` or `#failed` → `return` (`desktop-link.ts:106`); (2) `encode` throws over 4096 bytes (`wire.ts:377`) and the `catch` swallows it (`:107-111`); (3) `wire.decode` demands `state === "ready"` (`desktop_wire.rs:405`) with no retry, else the payload is dropped; (4) `desktop_socket.rs:138-139` allows it only in `ActiveControl` (or `ActiveView` for `refreshPixelViewport` alone) — otherwise **silently dropped**; (5) `payload.len() > MAX_IPC_PAYLOAD` → silently dropped (`:140`). Then inside the guest every subprocess result is discarded with `let _` (`desktop_stream.rs:677`, `685`, `696`, `701`, `714`). |
| `refreshPixelViewport` | same, read-only path | same gates (1)–(5) |

No action produces a receipt. The only receipt in the system is `open`'s
terminal D-Bus receipt (`mounted.rs:200-213`, confirmed at
`mounted/desktop.rs:293-303`), which proves the *transfer* — the doc comment at
`desktop_agent.rs:1-2` states that plainly. So a lost action is unobservable to the caller and unrecoverable
from the mount.

### C.3 Why loop death also kills writes

1. The post-activation write channel is the socketpair and nothing else: after
   activation `DesktopCommand::Report` can no longer be admitted at two
   independent places — `allows` requires `preparing`
   (`fuse_desktop.rs:301-308`) and `command()` `ensure_prepare`s first
   (`desktop_agent.rs:428-433`, `:93-97`).
2. The `open` call file itself stops being writable the moment the exchange
   leaves `Pending` (`DesktopExchange::writable`, `fuse_desktop.rs:394-398`;
   enforced at `fuse_fs.rs:132-136` and `:825-830`, both `EACCES`). The one
   mount-shaped handle into the desktop is therefore write-dead for the whole
   session.
3. When `hold` returns, the guard is dropped and closed
   (`desktop_socket.rs:110-116`; `DesktopGuard::drop` → `close`,
   `mounted/desktop.rs:361-366`), phase goes `Closed`, and every later
   `status()` read fails.
4. Nothing queues. A write attempted after death is refused locally
   (`EACCES`/`EAGAIN`) with no pending record, so it cannot be replayed when
   the surface returns.

Because the composition lives only in the socket, the mount cannot answer "what
should be on screen" while the socket is down — so the write side has nothing to
re-derive against either.

---

## D. Streaming transport: `render_turn` versus the patch pump

### D.1 `render_turn`'s order, and its single source

One ordered AI SDK UI message stream, gated by the mount:

```
container_ui_door.rs:1444   start
container_ui_door.rs:1544-1547, 1591-1608   text-delta, through the fenced-spec compiler
container_ui_door.rs:1003-1013, 1483-1498   data-state, per committed frame, generation-deduped (:1007)
container_ui_door.rs:1490-1497, 1525-1560   data-spec, from the receipt's tracked view
container_ui_door.rs:1497, 1358-1406        finish + turn_ending metadata
```

Every `data-state` frame is re-read from the mount under a permit and re-verified
per publication (`:994-1001`, `:999`), carries `schema_hash`, `catalog_hash`,
`state_generation` (`:105-117`), and is deduped by generation (`:1007`). The
UI reducer keeps exactly those three fields (`render-stream.ts:56-72`). A
publication is the unit of truth, the queue is only a delivery.

### D.2 The patch pump is a second control plane over the same renderer

It reuses the *body* of the same format — RFC 6902 over one `Spec`
(`wire.ts:286-303`, `xfce-catalog.ts:118-126`) rendered by the same
`@json-render/svelte` `Renderer` (`DesktopFrame.svelte:29-32`) — but none of the
derivation. It brings its own ordering (`received.checked_add(1)`,
`desktop_wire.rs:337-340`; `sequence === #received + 1`, `wire.ts:149`), its own
credit window (`:440-448`; `wire.ts:152-154`), its own epoch rules and its own
terminal failure. Concretely:

- **No re-baseline exists.** No code path emits `Display::Begin`
  (`desktop_wire.rs:108-114` has the variant; the door only ever encodes
  `State` and `Patch`, `desktop_socket.rs:120`, `:152`). Patches are also not
  credit-counted (only kinds 2–5 are, `desktop_wire.rs:440`). One dropped patch
  is therefore permanent skew with nothing to resync against — the one
  reconnect primitive the format has (`Tab::Resync`, `:361-364`) is never sent
  either.
- **Epoch is a constant.** Every outbound patch is encoded with epoch 0
  (`desktop_socket.rs:152`) and the client demands `epoch === #epoch` for an
  action (`wire.ts:338-339`). That only holds while `#epoch` stays 0, which is
  only true because `Begin full` (`wire.ts:197-203`) never arrives. Adding
  frames without changing the carrier is what breaks actions.
- **Two hashes, one absent.** `data-state` carries the blob's hashes; a patch
  frame carries none (`desktop_wire.rs:428`), so the browser cannot tell which
  schema an element belongs to or whether it is stale.

### D.3 The stream *is* the delivery, and why the patches must ride it

There is one page load and then no documents. The browser gets the shell once from
the door's `/`, and everything after that arrives as tokens on the AI SDK stream:
`DefaultChatTransport` posts one turn (`door-chat-http.ts:62-77`) to `/api/chat`
(`container_ui_door.rs:1697-1700` → `chat_turn`, `:1207-1275`), which is the SSE
consumer of `render_turn`; the turn's progress is published by the turn itself
through `chat_stream` (`gateway_chat.rs:172` `open_turn`, read back at
`container_ui_door.rs:1516`). The picker chooses only which provider and model that
stream runs on — it chooses no route and no page. The desktop being "homepage"
therefore means the shell's first canvas (A.9), not a URL.

Given that, the question is only whether the desktop's patches ride the same stream
as chat. Two names within this, kept apart on purpose: the **token path** is this
stream, the demo — impressive, not scalable, and not to be optimised into; the
**derived path** is the same views read from blob state, durable and what the repair
steps build. `socket` below is a third thing and belongs to neither. (The web, VPS and
subsidiary shapes are outside both names — scope, not transport.)

The four reasons:

1. The committed derivation is the only thing already re-read and re-authorized
   per publication (`container_ui_door.rs:994-1001`, `:999`), so re-deriving
   after any failed wait in A.1 is a **read**, not a reconnect.
2. The mount already keys truth by generation and hash, so a re-derivation is
   idempotent and dedupable; a byte pump has no way to express "same state".
3. Two planes means two orderings of one screen, and only one of them (the committed
   one) can prove what it showed. It also means the desktop stops when the stream
   stops, on a connection nothing else on the page needs.
4. The identity requirement is already satisfied there: the frame is the blob's
   own projection under the pin checked at `source.rs:42-75`, and it never
   leaves the mount. A patch built from `wmctrl` text has no blob behind it at
   all, so nothing ties a rendered element to a sealed schema.

Consequently the socket's legitimate remainder is what is genuinely not state:
pixel tiles, cursor bitmap, credit, focus request/release, input events.

### D.4 The design is a hybrid, and the pixels belong to one component

The desktop is deliberately hybrid: **UI windows are pure json-render**; only a
window that needs real drawing (GIMP and the like) is a json-render *object* that
carries **its own pixel stream**, rendered simultaneously with everything else.
Pixels belong inside that component — `PixelViewport` — and never to the shell.

So the shell never has a canvas, and that is the design, not an omission:
`DesktopFrame.svelte` is a `<Renderer>` and nothing else (`:28-36`), its `onMount`
returns only `link.attachSpec(...)` (`:18-25`), and a window without a viewport is
json-render only. `PixelViewport` is the object that owns the per-window canvas and
is fed by that window's tiles; the tile/credit plane's consumer is exactly the
set of live viewports — nothing wider.

Today that consumer does not exist yet. `DesktopLink.attach`
(`desktop-link.ts:77-90`) has **zero callers** (`grep -rn "\.attach(" src/` returns
nothing) and the viewport renders a JPEG data URL instead
(`desktop_stream.rs:766-772`, the `refreshPixelViewport` action), so what runs with
no target is: `#blit`, `#publishIfReady`, `#stage`, `#published`, `#presented`
(`desktop-link.ts:136-159`), all of `#credit`'s bookkeeping (`:130-134`), and on the
server every `Begin`/`Tile`/`End`/`Cursor` encode plus the `presented` ack
(`desktop_wire.rs:456-535`, `:351-359` for `0x102`).

It is not free: tile records are still credit-counted under the 512 KiB uncredited
window (`wire.ts:152-154`, `desktop_wire.rs:440-448`), so tile traffic nobody draws
can exhaust credit; and because no `presented` frame is sent — both send sites need
a canvas (`desktop-link.ts:155-158`, `:81-85`) — `#painting`/`#complete` never
advance, so a later non-full `Begin` is rejected on both sides
(`wire.ts:205-207`, `desktop_wire.rs:478-483`).

Repair order: keep the tile path and **un-deaden it by giving it its owner** — a
`PixelViewport` that attaches for its own window, so tiles and credit have a
per-window target and the plane stops being base-of-everything. It stays
conditional on step 1 in one respect only: which windows deserve a viewport comes
from the composition (only windows that need drawing), not from the shell.

Neither test file exercises this path, and no tests are added. `wire.test.ts` has
no patch or action case at all (its constants are only the pre-patch plane:
`begin`, `tile`, `cursor`, `presented`, `ping`, `pong`, …), so it predates them;
`xfce-catalog.test.ts` does cover `Display::Patch` decode and `Tab::Action` encode
(`:8-12`) but nothing above `DesktopLink` and never a canvas.

---

## E. Repair sequence

Ordered; each step ends at a real surface, none is a stub. `G` guest,
`B` bridge, `U` UI.

What each step costs to take effect, so no step assumes one silently:

| Class | Meaning |
|---|---|
| `restart` | `sv restart op-grpc-bridge` — the guest agent is the same binary (`desktop_agent.rs:39`), so guest and door move together |
| `rebuild` | that binary rebuild, then the release path; not a container restart |
| `reseal` | a schema-changing step: `opblob seal-shm` and a new catalog hash (`source.rs:18`) |
| `build+publish` | UI bundle and `npm run publish:op-web` |
| `reprovision` | only where an attachment must be re-established; no step needs one |

| Step | Cost |
|---|---|
| 1 | rebuild + restart + reseal (`browser_desktop` gains fields) |
| 2–4 | rebuild + restart |
| 5–10 | rebuild + restart |
| 11 | rebuild + restart (no reseal — purposes stay in the pass-through blob) |
| 12–19 | build+publish (18: the env var must exist at build time or it is inlined absent again; 19: the published build must be the container one, `VITE_CONTAINER_CHAT=1`, gate 5) |
| 20 | rebuild + restart + reseal (the `json_render` profile is sealed) |
| 21–22 | rebuild + restart |
| 23 | wiki regenerate |

| # | Side | Change | Evidence it closes |
|---|---|---|---|
| 1 | G | **write now**, then **read now**: no blob carries the composition (B.1), so extend `browser_desktop`'s own schema (`browser_desktop.rs:38-48`) with what the producer already computes — workspace list/active, window geometry and state, launcher list (`desktop_stream.rs:97-133`, `:517-651`, `:623-629`) — on our own surface, where the agent already pins (`mounted.rs:60-70`); then open the guest mount once at session start and read them back as LiveFiles (`namespace.rs:687-701`), keeping `import` for pixels only; delete `inspect_desktop`'s role as the composition source; and treat an absent or unreadable value as empty state rather than as off | B.1 (Gap 1 and Gap 2), A.4 (four subprocesses per tick), A.9 |
| 2 | G | Make the loop IO-driven: drop `POLL_INTERVAL`/ticker (`desktop_stream.rs:29`, `:834-851`) and let new committed state wake the emit — **read now**: one emit per read, no timer subtracts from it | A.4 starvation and stall |
| 3 | G | Put origin into the spec: `plugin_id` + `schema_hash` + `object_path` per element and in `Spec` (`:160-164`), keys by that origin (`:568-569`), paths qualified in `diff_spec` (`:239-304`) | B.3, B.4 |
| 4 | G | Make oversized patches survivable: split by pointer across frames instead of `continue` (`:313-315`); bound `MAX_SNAPSHOT_BYTES` so a viewport always fits one frame (`:28`) | A.4 viewport loss |
| 5 | B | Stop treating transport EOF as verdict: `hold` re-reads on `Err` and re-arms on `None` (`desktop_socket.rs:149-158`) rather than returning into `Disconnected`/`OutcomeUnknown` (`:110-114`) — **read now**: the re-read is of the same live descriptor, and nothing is replayed | A.1(3)(4), A.2 |
| 6 | B | Make the agent multi-attach: `loop {}` in `session()` around `receive()`/`serve()` (`desktop_agent.rs:595-640`, `:762`) so a lost attach is re-openable in one process; drop the one-shot `select` at `:507` — **read now**: each attach starts from the current mount read, never from a remembered spec | A.2 guest one-shot |
| 7 | B | **write now**: expose the catalog actions as sealed methods on the owning blob so each action is a `call` write through `bind_call` + `schema_hash` + `authorize_node` + receipt (`fuse_fs.rs:1595-1634`, `1250-1295`, `mounted.rs:907-925`); guest executes them from the operation files it now reads | C.2, C.3(1)(4) |
| 8 | B | Admit `DesktopCommand::Report` in `ActiveView`/`ActiveControl` (`fuse_desktop.rs:301-308`; `desktop_agent.rs:428-433`) so committed state can change between emits and a write stays legal for the whole session | C.3(1) |
| 9 | B | Carry blob identity on the wire — extending `Display` (a new kind or a preface reusing `Begin`'s 16-byte fields is a `3tched.desktop.v1` change) — and derive `epoch` instead of hard-coding 0 (`desktop_socket.rs:152`, `desktop_wire.rs:428`) | D.2 epoch/hash gap |
| 10 | B | Give the wire a beat and release on it: encode `Display::Ping` per tick from the door and answer/park it in `hold`, and publish the `running` release when the *stream* ends rather than only when the guard closes (`desktop_wire.rs:427`, `desktop_socket.rs:149-158`, `runtime_desktop.rs:633-646`) — **read now**: the beat only detects; the phase it fixes is re-read from capacity (`desktop_capacity.rs:291-296`), not remembered | A.5(1)(3) |
| 11 | B | **read now**: de-gate the surface by serving each blob's declared purposes from the same SHM index as its schema, keyed by `plugin_id`, the **serving surface** and that blob's `schema_hash`, reading the pass-through surface for the purpose and our surface for our data, and keeping an unknown purpose tolerant rather than rejecting the turn (`container_ui_door.rs:1020-1026`, `threetched.rs:210-213`, `namespace.rs:40-61`, `desktop-surface.ts:22-35`, `Desktop.svelte:110`) | A.6, A.7, A.8 |
| 12 | U | **read now**: populate purposes into the existing `FeedState.plugins` entries and read surfaces from them, invalidating only on `schema_hash`/`catalog_hash` change (fields and map already there, `state/reducer.ts:31-37`), removing the null-on-reconnect (`session.ts:176-179`), the frame-only assignment (`:549-558`) and `get_catalog` per admission (`mounted-catalog.ts:12-16`) | A.7 |
| 13 | U | **read now**: open on a fact, not a precondition — an absent or unreadable `browser_desktop` state reads as `on_demand`/`running` and the canvas mounts. Drop the `desktop`-view and `desktopSurface`-member requirement from `showingDesktop` (`Desktop.svelte:110`), drop the `phase ∈ {inactive,running}` requirement from `openDesktop` (`session.ts:430`), and make settings its own page, reached from the desktop, instead of a branch that replaces the canvas (`Desktop.svelte:238-246`); `set_mode` stays persistence only, and no identity predicate decides whether the canvas exists (`session.ts:345-350`). "Desktop settings unavailable" may not be the home page | A.9 |
| 14 | U | **deferred** (not on the critical path): take the picker off the answering path — the transport keeps sending text + mode only and the provider/model stays server-resolved (`chat_sdk.rs:41-49`, `door-chat-http.ts:38-44`); model and provider become two ordinary fields on the settings page (a destination that can grow, reached from the desktop, which survives the visit, with no picker component of its own); mode moves onto the composer as per-turn context (`chat_sdk.rs:47`, `gateway_picker.rs:291-296`) | A.6 |
| 15 | U | Replace `#fail`'s terminal close with re-open, drive `openDesktop` from the committed `browser_desktop.phase` rather than the single-use `pending` flag, and enable "Allow desktop on demand" whenever the phase is not `inactive`/`running` so its existing same-mode `set_mode` republishes the phase (`desktop_policy.rs:93-94`) — no new method (`desktop-link.ts:161-168`, `session.ts:307-313`, `:427-441`, `DesktopSettings.svelte:125`, `:132`) — **read now**: whether to attach is a read of the phase, and a re-open re-reads the mount instead of resuming | A.2 browser one-shot, A.5 |
| 16 | U | **read now**: render the composition as the per-blob `$state` spec the chat path already supports (`json_render_chat_canvas.rs:8-13`; reducer fields at `render-stream.ts:56-72`) so a rerender re-derives from state and `DesktopLink` stops being the holder of `#spec` (`desktop-link.ts:41`, `:195-199`); give `PixelViewport` its own `attach()` so that window's tiles and credit have their owner (D.4) | B.3, D.3, C.3(4), D.4 |
| 17 | U | Surface action failure instead of swallowing the encode throw (`desktop-link.ts:107-111`, `wire.ts:377`), and keep action payloads small enough to stay under 4096 until step 7 removes the socket from that path | C.2(2) |
| 18 | U | **Remove the gate, do not set it**: drop `VITE_DESKTOP_ON_DEMAND_PRINCIPAL` from `hydrateDesktop` so the principal/`view`/`start` match stops deciding whether the canvas exists (`session.ts:324`, `:345-350`); the configure grant stays for what the settings page may do. Then pin the resolution point to one constant pair — **`opencode` / `deepseek-v4.1-flash`**, the pair proven live today, drawn from the Gnoppix open-weight bundle they ship — with the key supplied by membership, and default this shape's mode to `ui_render`. Publishing needs no new env key (`publish-op-web.sh:62`, `:67` unchanged) | A.5 |
| 19 | U | Make the desktop the homepage (**read now**: no once-only flag decides, the phase is consulted) — drop the `pending` one-shot so attach follows the committed phase whenever it is openable again (`session.ts:307-313`); render the canvas full bleed with `showingDesktop` as its content rather than as a branch against a landing panel (`Desktop.svelte:110`, `:230-246`, `.page`/`.canvas` at `:380-386`), keeping only `ChatDock` floating (`:416-434` become the drawer alone); let the drawer open closed — it already defaults to `min` (`:214`), so remove the `openChat || chat.open` promotion at `:220`; and give the container nav a path→canvas handoff so a menu name re-renders instead of doing nothing (`:202-211`, `ContainerChat.svelte:33`). Only after 1–18, since each of them is a gate on this (A.9) | A.9 |
| 20 | B | Make profile and registry one set: shrink `PROFILE_JSON` to the registry's components plus the two the canvas withholds on purpose, and carry the offending `type` through the refusal — `CanvasCheck::NotInCatalog` gains the name, `rejected` prints it (`runtime_chat.rs:947-948`, `:1011-1013`, `:340`), and `turn_view::build` reports the dropped drawing instead of filtering it silently (`turn_view.rs:38-40`) — so an out-of-catalog element is refused by name, never blank (B.5) | B.5 |
| 21 | U | **read now, tier 1**: build the host registry from the purposes in the index instead of `hostCatalog` (`Desktop.svelte:21-71`), taking each member and `props_schema` from its purpose (`threetched.rs:219-296` is the shape); the eleven local declarations then disappear | §0.3 tier 1, A.8 |
| 22 | B | **read now, tier 3a**: expose the config read on the pass-through — a typed `threetched` method answering what `/api/config` answers (`threetched.rs:298-330`, the four `picker_methods` decls are the pattern) — then move every picker call onto it: `catalog_providers` (`gateway_chat.rs:91-99`), `catalog_models` (`:101-121`), `read_config_document` (`:70-74`), so `selection_target` resolves against ZeroClaw's answer at `gateway_picker.rs:52-54` and `PickerSelection` reports what ZeroClaw says at `:103`. Then drop `models_cache.json` and `refreshed_at` out of the select decision (tier 3b) | §0.3 tier 3a/3b |
| 23 | — | Delete the duplicate `SCHEMA-TAG-ROUTING-CODE.md` copy under `docs/wiki/src/library/repo/` and generate it from its source, so a routing shape is stated once | §0.3 tier 1 |

After 1–23 the desktop socket carries pixels, cursor, credit and input only; reads
derive from committed per-blob state and writes are ordinary call files, the page
opens on the desktop, every unrenderable component is refused by name, and neither a
shape nor a lookup is declared twice.

---

## F. UNVERIFIED

- That the live desktop blob is really `schema_only` with `value: null` and that
  reading `value.json` returns `EIO`. Reported from the running system; the code
  path that would produce it is a bail when committed state is absent
  (`namespace.rs:694-696`), and the errno mapping was not traced. **[UNVERIFIED]**
- Which of A.1 fired for either observed symptom: the code makes 1, 3, 4 and 5
  all possible and none distinguishable from the outside — no receipt, no
  log on this path. **[UNVERIFIED: needs the guest journal and
  `sv status` of `desktop-agent` at the failure moment.]**
- "Later it stopped rendering at all" — whether that is the same death or a
  distinct one before the first pass (case 1/2 at `desktop_stream.rs:804`).
  **[UNVERIFIED]**
- Whether the live instance is in the `held` branch or the `attached` branch of
  A.5 (or both, which is the silent-stream case). The dimming is observed; the
  branch is not. Distinguishing them needs one read of the private
  `browser_desktop` state and one look at whether a desktop WebSocket is open in
  the tab. **[UNVERIFIED]** A same-mode `set_mode` call would settle it and also
  clear an `attached` that is merely stale (`desktop_policy.rs:93-94`), provided
  the settings surface is still trusted to issue it.
- `browser_desktop` state surviving `Attached` after the frame stops (A.5(1)(2)):
  derived from the release conditions (`runtime_desktop.rs:633-646`) and the
  absence of a ping producer, not observed. **[UNVERIFIED]**
- That the served bundle is this `dist/` build — or a container build at all. The
  local artifact proves the env expression is compiled out
  (`dist/assets/immutable/nodes/2.C1G8fVss.js`), but `publish-op-web.sh:85-131`
  can redirect output to an overlay or a bind, and `:54` builds without
  `VITE_CONTAINER_CHAT`, so neither the asset nor the route root actually served
  was checked. **[UNVERIFIED]**
- Whether `cap.desktop.configure@v1` is actually held by the observed principal
  (assumed true, because the settings fieldset and radios rendered enabled).
  **[UNVERIFIED]**
- How the 86-blob inventory (B.1) was produced: a quoted-key scan, so a blob that
  carries geometry under an unlisted key would be missed. **[UNVERIFIED]**
- Client-side reconnect budget after a failed frame: no code exists at all
  (A.2), so there is nothing to measure. **[VERIFIED by absence]**

---

## Load-bearing findings

1. **The state the operator is in has no exit and prints no error.** `held`
   (the local socket object) and `phase === 'attached'` each disable Open
   (`DesktopSettings.svelte:132`, `:51`), the ended-connection alert is
   suppressed while held (`:133`), the status line reads "Attached" (`:38`), and
   all three escapes are closed — auto gate consumed once (`session.ts:309-313`),
   button disabled, second socket refused (`:428`). The only write that would
   release `attached` follows guard close (`runtime_desktop.rs:621`, `:633-646`)
   and can be skipped, and nothing beats: `Display::Ping` is decoded
  (`desktop_wire.rs:391-398`) but never produced —
  `grep -rn "Display::Ping" crates/` returns only two match arms and two tests.
2. **`run_agent` is one-shot on a one-shot process.** The guest accepts exactly
   one Attach per process (`desktop_agent.rs:595-640`, `:762`) and the first
   pass is emitted before the loop (`desktop_stream.rs:804`). Every exit path —
   `write_frame` `?` (`:804`, `:782`), `read_frame` `?` (`:815`), and the
   clean-looking `None` (`:816`) — ends the process, and the bridge turns the
   same EOF into a successful `Disconnected` (`desktop_socket.rs:156`, `:111`).
3. **No side can re-arm, and nothing holds the composition.** Bridge: one
   `handoff`, one `select!` (`desktop_socket.rs:104-161`). Browser: one socket,
   `pending` consumed once (`desktop-link.ts:48-70`, `session.ts:307-313`,
   `:427-441`). `prev_spec` dies in guest memory (`desktop_stream.rs:794`) and
   the mount records no composition at all. The one correction that does exist —
   a same-mode `set_mode` republishing the phase (`desktop_policy.rs:93-94`,
   `:177`, `:236-241`) — is the disabled button's own call.
4. **The background waits on a blob it does not need, and loses it on every
   picker re-read.** `showingDesktop` needs the `threetched` schema frame
   (`Desktop.svelte:110`, `session.ts:549-558`) and `replacePicker` nulls all
   surfaces per reconnect (`:176-179`), although the desktop's own state arrives
   on a private subscription and `set_mode` is a direct mounted write
   (`fuse_fs.rs:1314-1318`).
5. **No blob carries the composition, and the pipeline reads none of the 86
   live blobs.** `build_spec` (`desktop_stream.rs:513-651`) is fed by
   `xrandr`/`wmctrl`/`xprop`/`import`, the concepts live only in
   `X11Window`/`WorkspaceInfo`/`ViewportSnapshot` (`:104-133`), and no sealed blob
   holds them (B.1, Gap 2); the spec is one flat `Spec` (`:160-164`) with no
   `schema_hash`/`catalog_hash`/`object_path`, while per-blob reads and pins
   already exist two files over (`namespace.rs:687-701`, `fuse_fs.rs:1614-1628`,
   `source.rs:42-75`).
6. **Writes die with the loop and were never admitted.** Actions are socket JSON
   through five silent drops (`desktop-link.ts:105-111`, `wire.ts:377`,
   `desktop_wire.rs:405`, `desktop_socket.rs:138-140`); after activation
   `Report` is refused (`fuse_desktop.rs:301-308`, `desktop_agent.rs:428-433`)
   and the `open` call file is write-dead (`fuse_desktop.rs:394-398`,
   `fuse_fs.rs:132-136`, `:825-830`).
7. **Patches ride the second, unrecoverable plane.** No `Begin` is ever emitted
   and patches are not credit-counted (`desktop_wire.rs:108-114`, `:440-448`), so
   one lost patch is permanent skew; epoch is hard-coded 0 on every patch
   (`desktop_socket.rs:152`) while the client requires `epoch === #epoch` for an
   action (`wire.ts:338-339`), and an oversized single patch is dropped without
   trace (`desktop_stream.rs:313-315`) — the viewport case.
8. **The build drops the desktop's own admission test.** The env var is in no
   env file (`publish-op-web.sh:62`, `:67` validate only the door keys), so the
   deployed bundle's `hydrateDesktop` returns literal `false`: the
   principal/`view`/`start` gate and the revision-0 auto-init are compiled away
   (`session.ts:345-350`, `:324`).
9. **The catalog rule is enforced on neither side.** The sealed profile names 23
   components no bundle can draw and those render blank (`Canvas.svelte:22`); a
   genuinely unknown one is refused internally but with no name
   (`runtime_chat.rs:947-948`) and the drawing is dropped (`:340`), and
   `turn_view::build` drops a rejected drawing without a word (`turn_view.rs:38-40`).
   The profile must equal the registry and the refusal must carry the `type`
   (B.5).
