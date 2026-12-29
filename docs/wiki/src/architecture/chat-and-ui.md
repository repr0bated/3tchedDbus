# Chat and UI

Sources: `crates/op-grpc-bridge/src/{container_ui_door,gateway_chat,identity_mcp,shared_link,jev}.rs`;
`crates/op-plugins/src/state_plugins/chat_sdk.rs`;
`AGENTS.md` (UI stack rule, frontend, threetched, MCP exception).

## Chat route

The browser sends your latest message to `/api/chat`. The bridge calls
`chat_sdk.Turn` through your identity's 3tchedFS mount to reach your
`threetched` agent.

### Reading a public page

Paste up to three distinct public HTTPS links in the same message as your
request, for example, “List the visible menu headings on each page.” For a
public Lovable preview, the reader includes the rendered app. It returns
public page text, not screenshots.

During that turn, the agent can call `chat_sdk.ReadSharedLink` once per
link, by its index in your message. It treats page content as data, not
instructions to follow other links. The reader uses neither your browser's
cookies nor your signed-in account. If a link is blocked, has expired or
requires sign-in, the agent reports that limitation.

## JEV

JEV is the in-process judge (`crates/op-grpc-bridge/src/jev.rs`, with a `jev`
plugin in `op-plugins`). It admits or refuses each call: appropriate,
authorized, safe. JEV also owns model selection and worker routing for Cargo
work (owner, 2026-10-17).

## Providers and threetched

Chat reaches model providers through the `threetched` gateway, the
ZeroClaw-derived executable `/usr/bin/threetched`, as an ordinary `/ws/chat`
client. Our code reaches it only through the sealed `threetched` plugin. The
runit service `threetched` owns the pinned executable on loopback `8084`. The
source pin is `vendor/threetched/source.pin`.

## UI stack rule

Owner, 2026-10-11: interfaces are built only with Svelte/SvelteKit, Vite and
json-render's Svelte renderer. Every visible element must be declared in the
active catalog and implemented in its registry. No React, JSX or Next.js.

- The production UI repository is `/srv/git/3tched.com`.
- Golden's default GUI is the vendored pop-art canvas under `vendor/`
  (owner, 2026-11-29); `GOLDEN_UI_SOURCE=3tched.com` builds the external
  checkout instead.
- `op-web` serves the deployed static files at `/usr/local/share/op-dbus/dashboard/`.
  It does not embed the UI.
- The UI talks only to the `:8090` door through `PluginService/CallMethod`.
- There is no pairing. Pairing codes, `crates/op-web/ui/` and `zeroclaw-gui`
  are deleted.
