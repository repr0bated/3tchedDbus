# JEV deprecation sweep — 2026-12-24

Read-only sweep. No code edited. Every row below was read in source first, then judged by the
local TypeSafe/System One binary. Model on every answer: **`jev-1.14.0`**.

## How the binary was driven (so these numbers can be reproduced)

- Binary: `/usr/local/libexec/op-dbus/sdk/jev` (constant at `crates/op-plugins/src/state_plugins/jev.rs:21`).
  There is **no `typesafe` executable** on this host and no `--help`: `jev --help` answers
  `unknown command: --help`, `jev help|version|models` likewise. The only subcommand is
  `judge`, and it takes the request JSON as **argv** (`judge --help` → `request is not JSON`;
  `{}` → `state must be an object`).
- Request shape is the plugin's own `JudgeInput` (`jev.rs:41-49`): `{"state": {…}, "questions": {"<id>": {"type": …, "instructions": …, "criteria": …}}}`.
- Env: the key is **`TYPESAFE_API_KEY`** in `~/.bash_secrets` — there is no `*JEV*` variable at all,
  so `env | grep -c JEV` is `0` while `env | grep -c TYPESAFE` is `1`; the binary needs no base URL
  and 401s never appeared. Key never printed.
- Question shapes came from `https://api.typesafe.ai/openapi.json` and
  `.agents/skills/typesafe-ai/SKILL.md`: `noul` (probability the statement is true, `criteria.true` /
  `criteria.false` describe the two situations) and `choice` with named `criteria` (option names are
  sent to the model). The skill's shorthand `options:` is wrong for the live API — it 422s; `criteria:`
  is the real field.
- Reading: `noul` ≥ 0.7 = yes, ≤ 0.3 = no, between = the state does not settle it (skill, "Probabilities
  and thresholds"). All answers batched ≤ 8 questions per call; `usage` returned by the API was ignored.
- **The skill changed three things** in my invocation: (1) one judgment per question instead of the
  compound "current-or-deprecated-and-what-replaces-it", so each item got a separate `deprecated` noul,
  a `replacement` choice, and a `risk` noul; (2) `criteria.true`/`criteria.false` situations on every
  noul, which moved answers off the 0.5 band; (3) state first, question wording second — every `state`
  is a named-field excerpt of the actual source, never the whole file.

## Row 1 is owner-confirmed, not decided by the model

| path:line | thing | JEV verdict | replacement it names | my note if JEV is thin |
| --- | --- | --- | --- | --- |
| `crates/op-grpc-bridge/src/runtime_tunnel.rs:1-12`, `deploy/runit/op-grpc-bridge/run:162-164` | Host-bridge `tunnel` door mux: binds `10.0.0.2:8090`, splices every inbound TCP connection over `/run/opdbus/tunnel/tunnel.sock` into the container's door; no unit exists for the mux | **deprecated — OWNER-CONFIRMED.** Model judged only partly: `deprecated` noul **0.60** (band), `replacement` choice picked *mounted browser carrier* **0.98**, `nothing_supersedes_it` 0.02, `door_on_loopback_with_sni` **0.00** | JEV: the identity-bound mounted browser carrier / per-identity plugins bus. Owner: the door itself on loopback with SNI, and the identity-bound TLS door generally | **yes** — 0.60 sits in the band and the model zeroed the owner's own SNI answer. Owner's naming wins. What it still costs: it holds the address (`tun_bind_blocks` 0.81), the browser entry's health chain still waits on the bridge and therefore on it (`tun_entry_coupled` 0.84), the sealed plugin's `Door::Browser` arm errors from both methods (`tun_browser_arm_risk` 0.90), and `op_tunnel_mux` logs `refused inbound door splice` whenever no container waits (`tun_breaks_now` → *address_held* 0.98). Deleting it wholesale still breaks the live `:8090` splice (`tun_risk` 0.63, band) — this is a migrate-then-delete, not a delete |

## Swept items

| path:line | thing | JEV verdict | replacement it names | my note if JEV is thin |
| --- | --- | --- | --- | --- |
| `crates/op-grpc-bridge/src/desktop_socket.rs:1-3,34`, `desktop_wire.rs:1-10` | `/api/desktop` RFC 6455 plane: tile frames plus SpecStream JSON Patch and catalog actions; "a completed upgrade conveys transport only" | **current** (`deprecated` 0.36; `nothing_supersedes_it` 0.67 vs `mounted_state_reads` 0.25) | nothing supersedes it | risk **0.90** — highest in sweep. Mounted reads exist for committed *plugin* state, but the desktop spec/pixels ride the socket; today's `docs/xfce-render-loop-handoff-20261224.md` builds on it |
| `crates/op-grpc-bridge/src/chat_stream.rs:1-14` | Per-turn live `chat_sdk.Turn` parts + cancel signal, keyed by operation id; served to the caller through the turn's mounted `call` file | **current** (`current` 0.70, at the line) | — | risk **0.88**; 8 call sites (`gateway_chat`, `identity_mcp`, `runtime_fuse`, `runtime_plugin_bus`, `turn_view`, `container_ui_door`). Its name is `chat_*`, not `cha.*` — nothing in the tree uses a `cha.` prefix |
| `crates/op-grpc-bridge/src/chat_response_state.rs:1-5`, `chat_response_dispatch.rs:1-10` | Principal-scoped conversation snapshots and admitted agent responses (OD-90) | **current** (`deprecated` 0.20) | not replaced by `/api/chat`: browser turns go `chat_sdk.Turn` straight off the mount, `chat_response` is the separate agent-answered turn mechanism | risk 0.63 (band); deleting only the *browser* assumption is safe, deleting the modules is not |
| `crates/op-plugins/src/default_registry.rs:37-45`; stale `pub mod chat_router` copies in `SCHEMA-TAG-ROUTING-CODE.md:11095-11162` | `chat_router` mentions | **deprecated** (`deprecated` 0.95) | the `threetched` gateway (named in the registry comment and in `agent_runs.rs`, which imports `ChatInput` from `state_plugins::threetched`) | `risk` 0.30 — dropping it from `RETIRED_PLUGIN_IDS` does not fail a build, it re-admits a leftover blob id. `SCHEMA-TAG-ROUTING-CODE.md` is a stale mirror, not a source |
| `crates/op-grpc-bridge/src/mcp_frontend.rs:1-7` | `/mcp` Streamable HTTP route on the tonic TLS acceptor | **deprecated** (`deprecated` 0.94) | 3tchedFS: the identity reads and calls sealed methods only through its mounted namespace (`AGENTS.md:386`) | `risk` 0.27 — no live client breaks today, but the module is not dead either (overall verdict *retired_but_still_wired* 0.89) |
| `crates/op-grpc-bridge/src/mcp_dbus_dispatch.rs:1-7` | MCP→PluginV1 ingress with a private socket pair per call | **deprecated** (`deprecated` 0.86) | mounted-namespace dispatch into the canonical PluginV1 owner | exists only to carry `/mcp` calls; with the frontend removed it has no caller. Removing all four mcp modules + the route: `risk` 0.21 |
| `crates/op-grpc-bridge/src/mcp_config_dispatch.rs:1-3` | Toolset configuration through the native router owner | **current** (`deprecated` 0.13) | — | the `mcp` plugin still configures external CLI agents; do not delete with the frontend |
| `crates/op-grpc-bridge/src/mcp_policy.rs:1-4` | Audience/toolset policy for the single ingress | **current** (`deprecated` 0.17) | — | reads `/usr/share/op-dbus/etc/opdbus/mcp-audience-policy.json`, which still ships |
| `crates/op-grpc-bridge/src/agent_catalog_dispatch.rs:1-3` | Execution behind sealed cognitive agent methods; catalog picks the implementation, never authority | **current** (`current` 0.89) | — | `risk` 0.82; called from `mutation_engine.rs:7154,7165,7171,7475` |
| `crates/op-grpc-bridge/src/agent_runs.rs:1-14` | Event-triggered agent runs (OD-63) under an agent identity sled | **current** (`current` 0.85) | — | `risk` 0.76; `emqx_hook_provider` spawns its `RunQueue`, `workstack_*` uses `agent_scope` |
| `crates/op-cozo-store/src/identity_transactions/native_creation.rs:44` | `"3tchedCtlChatbot"` alternative in the reservation guard | **current, as a compat guard** (`deprecated` 0.29; overall verdict *compat_guards_keep* 0.97) | `CONTROL_PLANE_NATIVE_NAME = "Malkovich"` / `HISTORICAL_CONTROL_PLANE_NATIVE_NAME = "3tchedCockpitBot"` | `risk` 0.65 — stored reservation rows still validate through the old literal |
| `crates/op-grpc-bridge/src/runtime_creation.rs:103` | same alternation over `recorded_name` in reserved creation | **keep** — band (`deprecated` 0.56) | same constants | `risk` 0.55 (band). Reconciling an instance recorded under the old name is refused without it |
| `crates/op-grpc-bridge/src/runtime_identity_clean.rs:116` | `native_name == "3tchedCtlChatbot"` in clean adoption | **keep** — band (`deprecated` 0.64) | same constants | `risk` 0.57 (band). Same reason as above; the band here reads "back-compat, not dead" |
| `deploy/runit/op-web-entry/run:5-16` | plain-HTTP `:8080` relay unit | **deprecated** (`deprecated` 0.94) | JEV: *nothing — browsers use the door at `https://10.0.0.2:8090` directly* (0.71), with `web-entry-stage.sh` staging as the side channel (0.25) | **yes** — the split matters: `activate.sh:490` stopped installing/enabling it on 2026-12-01, yet `golden.sh` still stages it into every OS snapshot. `risk` 0.26 |
| `deploy/runit/enabled-services:13` | `op-web` listed (comment elsewhere: retired as a browser path) | **deprecated as a browser backend** (`deprecated` 0.94) | the container UI door as the only Axum service browsers use | **yes** — `risk` 0.28 says the line is removable, but it is still an *enabled* service, so check `op-web`'s own unit before dropping the line |
| `deploy/config/threetched-runtime.toml` (whole; no `[agents.ui_render]`) | toml has `dashboard`, `control_plane`, `accountability`, `cp_route_*`, and no `ui_render` agent, while provisioning still accepts it | **misleading as-is** (`toml_ui_render` 0.86) | the agents actually routed: `dashboard` / `control_plane` / `accountability` / `cp_route_*` | `risk` 0.76 — adding `[agents.ui_render]` creates an agent nothing routes to. Note `ui_render_stream.rs` is a *module* (render-stream split), not an agent; `identity-gateway-config.sh:62` still accepts the name |
| `deploy/config/agents/conf/{3tched-fs@,op-identity-egress}.service`, `deploy/decoy/systemd/*.service` | systemd units on an Artix/runit host | **deprecated** (`deprecated` 0.91) | runit units under `deploy/runit/`, via `99-systemd-unit-to-runit.hook` → `op-convert-systemd-units` | `risk` 0.32 — editing only the `.service` is inert; the hook converts on package install, it does not read these files |
| `crates/op-grpc-bridge/src/desktop_stream.rs:596-610`; `3tched.com …/desktop/components/PixelViewport.svelte:1-30` | `PixelViewport` as image props (`imageUrl`, `capturedAt`, refresh action) | **unsettled, leaning current** (`deprecated` 0.50) | itself: it is the only image path left | **yes** — exact band. `DesktopFrame.svelte` renders the spec with no canvas, so this *is* how a window image is shown; `pv_risk` 0.87 says removing it loses the image |
| `3tched.com src/container-chat/app/desktop-link.ts:77-89` | `attach(canvas)` blit path (`#blit`, `#published`, tile decode) | **deprecated / dead** (`deprecated` 0.80) | `attachSpec()` (`:93`), which `DesktopFrame.svelte:21` calls | `risk` 0.23 — no caller of `attach()` in `src`. Keep until someone deliberately re-adds a canvas; deleting it makes `#receive` keep decoding tiles into a canvas nobody sees |
| `3tched.com src/container-chat/app/render-stream.ts:56-73` | `stateFrame()` door `data-state` → feed `Frame` | **current** (`current` 0.81) | — | `risk` 0.87; the door emits exactly this at `container_ui_door.rs:1485`, `ChatPanel.svelte:111` is the only consumer |
| `3tched.com src/chat/door-chat-adapter.ts:8-9` | comment "one POST /api/chat … does not call chat_router or chat_response" | **current, at the line** (`current` 0.67) | the comment is itself the map; `/api/chat` is the only chat route (`container_ui_door.rs:1698`) | **yes** — 0.67 is band-adjacent. Verified: `/api/chat`, `/api/schema`, `/api/plugins`, `/api/plugin-schema/:id`; no second chat route, `chat_router` retired. `risk` 0.34 (nothing breaks; a maintainer loses the map) |

## Says "current" — do not delete these

| path:line | why it stays |
| --- | --- |
| `desktop_socket.rs` + `desktop_wire.rs` | 0.36 / `nothing_supersedes_it` 0.67 / risk 0.90: the live desktop carrier |
| `chat_stream.rs` | 0.70 current, risk 0.88, 8 callers |
| `chat_response_state.rs` + `chat_response_dispatch.rs` | 0.20; separate live mechanism from `/api/chat` |
| `mcp_config_dispatch.rs`, `mcp_policy.rs` | 0.13 / 0.17; MCP *configuration* survives the MCP retirement |
| `agent_catalog_dispatch.rs`, `agent_runs.rs` | 0.89 / 0.85 current; both have live callers |
| `native_creation.rs:44`, `runtime_creation.rs:103`, `runtime_identity_clean.rs:116` | compat guards for already-persisted names (`compat_guards_keep` 0.97); the rename inventory of 20261224 also says `keep` |
| `PixelViewport` (spec element + catalog + component) | the only window-image path once `DesktopFrame` renders a spec without canvas |
| `render-stream.ts` `stateFrame()` | matches the door's live `data-state` chunk |
| `door-chat-adapter.ts:8-9` comment | still accurate; `/api/chat` is the only chat route |
| `crates/op-plugins/src/state_plugins/openflow.rs`, `openflow_methods.rs`, `openflow_permit.rs`, `openflow_canonical_tests.rs` | **0.94 current** — the schema-tag routing mechanism: a routing decision enacts itself as flow writes |
| `crates/op-plugins/src/state_plugins/routing_decision*.rs`, `schema_tag_registry*.rs` | **0.88 current** — the decision record carries `openflow_binding` (`routing_decision_methods.rs:348,422`) and the compliance trail is the point, not a side effect |

## OpenFlow is routing, not legacy network plumbing

**OpenFlow is how a schema-tag routing decision is enacted.** A `routing_decision` record carries
`openflow_binding: Option<OpenFlowBindingRef>` (`routing_decision_methods.rs:348`) and validates it
(`:422`); the tags and policies behind the decision are `schema_tag_registry` state, and the `/routing`
surface lists both (`threetched.rs` `routing_surface`). Flows are written only through the sealed
plugin — `AGENTS.md:199`: *"Flow writes only through sealed plugins (`openflow`, `ovsdb_bridge`,
`rovs_commands`, `rtnetlink`) via zcall. Never `ovs-*` writes."* So `openflow`,
`openflow_obfuscation`, `rovs_commands`, `ovsdb_bridge`, `schema_tag_registry` and `routing_decision`
are **current — do not delete** (`not_legacy` **0.90**).

The compliance coupling is in the schema itself: every `FlowEntry` field carries
`x-oscal-subid = obs.network.openflow.flow.<field>@v1` and the entry carries `x-oscal-category =
network` (`openflow.rs:45,96-106`), with sealed field-context evidence citing NIST SP 800-53 rev4 and
the FedRAMP rev4 HIGH baseline (`oscal-compass/fedramp-automation`, `usnistgov/oscal-content`) —
`of_oscar` **0.95**. `openflow_canonical_tests.rs` exercises the plugin through the engine.

**The `runtime_tunnel`/mux deprecation does not touch this** (`same_layer` choice 1.00, `of_survives`
0.89): the mux splices one door socket over `tunnel.sock`; OpenFlow writes flow entries by
match/action. Different layers.

## Five highest deletion risks

1. `desktop_socket.rs` + `desktop_wire.rs` — risk 0.90, and it is **current**
2. `chat_stream.rs` — risk 0.88, **current**, 8 call sites
3. `render-stream.ts` `stateFrame()` — risk 0.87, **current**, the door emits its exact input
4. `PixelViewport` — risk 0.87, and the verdict is only 0.50 deprecated (nothing replaces the image)
5. `agent_catalog_dispatch.rs` — risk 0.82, **current**, dispatch target from `mutation_engine`

Close behind: `agent_runs.rs` (0.76) and the three `3tchedCtlChatbot` guard lines (0.55-0.65, all keep).

## Item count

22 swept items, every one answered: 8 model-judged deprecated plus the owner-confirmed tunnel row,
10 judged current, 3 left in the band and kept (`runtime_creation.rs:103`,
`runtime_identity_clean.rs:116`, `PixelViewport`); the guard group also answered by its own choice.
All from `model: jev-1.14.0`. 0 refusals, 0 failed calls.
