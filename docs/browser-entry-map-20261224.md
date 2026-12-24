# Browser entry map — 2026-12-24

Read-only. No code or unit edited. Live facts from `ss -ltnp`, `sv status`, `/proc/<pid>/cmdline`,
`environ` and `curl` against each surface; every surface probed, not assumed. JEV numbers are from
`docs/jev-deprecation-sweep-20261224.md`'s binary/shape (`judge` argv JSON, `noul` + `criteria`,
`model: jev-1.14.0`, thresholds 0.7/0.3). Owner-confirmed items are marked.

## The entry is one shell load, then a stream — not a document

The browser loads the shell **once**. After that nothing on the path is a document: everything shown
arrives as AI SDK UI message stream chunks (`text-delta`, `data-spec`, `data-state`, `finish`). The
delivery chain is:

`browser` ← AI SDK UI message stream ← door `POST /api/chat` (`chat_turn`
`crates/op-grpc-bridge/src/container_ui_door.rs:1207-1275`, which spawns `render_turn` `:1416`) ←
mounted `chat_sdk.Turn` ← the mount; live turn state is `crates/op-grpc-bridge/src/chat_stream.rs`.
The client side is `3tched.com src/chat/door-chat-http.ts:62-77` (`DefaultChatTransport` onto
`/api/chat`), consumed by `ChatPanel.svelte:105-119` (`onData` → `data-state` → `stateFrame`,
`onFinish` → `data-spec`).

So the earlier headline needs its safe-side correction: the shell is staged at
`/usr/local/share/op-dbus/dashboard-release/index.html` (with `assets/`), and the door's `/` +
`/assets` routes are committed in `server.rs:118-129` — but the running host binary (pid 17589,
01:28) predates that source edit (08:40) and answers 404. **The shell load is the only missing hop;
the stream path itself is live and has already served a real completed turn today.** The container's
own door answers the route (`POST /api/chat` with `{}` → 400, not 404); the host door answers 404 for
it while unadmitted.

## 1. Surfaces, what each is for, and whether it is live

| # | surface | file:line | live now | what it is |
| --- | --- | --- | --- | --- |
| 1 | `http://10.0.0.2:8080/` — plain-HTTP relay (`op-web-entry`, pid 16882, `sv run` 74 s) | `deploy/runit/op-web-entry/run:1-62`, `deploy/runit/libexec-3tched/http-entry-relay.py:1-264` | **bound and running**, `/` 404 | **the shell's loader**, not the UI: it forwards to the door on loopback (`DOOR_HOST=127.0.0.1`, `DOOR_PORT=8090`, `DOOR_SNI=10.0.0.2`, CA `/etc/op-dbus/tls/tonic-svc0.crt`). Once `/` answers, this relays the shell too |
| 2 | `https://127.0.0.1:8090/` — the door's loopback tonic listener (pid 17589) | `deploy/runit/op-grpc-bridge/run:165` | **live**, host-local | TLS door; `/compliance/` 200; `/` and `/api/chat` 404 in the running binary |
| 3 | the stream path itself: `/api/chat` → `render_turn` → `chat_sdk.Turn` | `container_ui_door.rs:1207-1275`, `:1416`; `chat_stream.rs` | **live in source and in the container's door** | carries every chunk the browser shows; a `PROVIDER_ERROR` chunk ends it (`gateway_chat.rs:1258`) |
| 4 | `https://127.0.0.1:8443/` — the container's own UI door | `container_ui_door.rs:49-50` (`OP_UI_LISTEN=127.0.0.1:8443`) | **200, container-netns only** | the app itself; no host listener maps to it |
| 5 | `https://10.0.0.2:8090/` — tunnel mux into the container door | `runtime_tunnel.rs:63-74`, `run:166-167` | **bound, dead** | handshake refused: no container holds the `Accept` (no `op-tunnel-door` runs; only `op-grpc-bridge guest-ui`, pid 9783) |
| 6 | `https://100.96.0.9:8090/` — socat alias | `socat … → TCP:10.0.0.2:8090` (pid 7597) | **bound, dead** | inherits 5. `100.96.0.5:8090`, which AGENTS.md still names, is unbound |
| 7 | `http://127.0.0.1:8081/` — `op-web-server` (pid 25533), enabled as `op-web` | `enabled-services:13` | runs, not on the browser path | neither the relay nor the door dials it |
| 8 | `https://100.96.0.5:8443/` — incusd's API | — (`AGENTS.md:172-175`, "Not the UI") | **200** | incusd, not the UI |
| 9 | shell serving from `OP_WEB_STATIC_DIR` | `server.rs:103-130` (uncommitted) | **source only** | the staging that makes 1 retire-able |

## 2. Verdict, risk, and the coupling that decides each

| # | `deprecated` | `risk` | coupling |
| --- | --- | --- | --- |
| 1 relay | **0.93** | **0.61 if unlinked today** | gate is explicit: "the door serves the staged SPA itself and the browser can reach it over TLS" (0.99). Both halves are open on the host right now — 9 is source-only and 2 is loopback-only-until-9 — so removing the relay turns a 404 into connection-refused |
| 2 loopback door | current; the relay's backend | — | nothing else on loopback serves TLS or `/compliance`; the relay's CA pin is to this listener's certificate (`CN=10.0.0.2`, SANs include `127.0.0.1`) |
| 3 stream | current; the delivery itself | — | `chat_sdk.Turn` is reached on the mount, so a stale picker pair (provider/model that upstream no longer serves) surfaces as `PROVIDER_ERROR` and ends the stream |
| 5 mux | **0.66** (owner-confirmed) | **0.25** for the browser | nothing on the browser path crosses it. Kept alive only by the sealed `tunnel` plugin (`Door::Browser` arm errors, `tun_browser_arm_risk` 0.90) and clients still typing `10.0.0.2:8090` |
| 6 socat | inherits 5; *VIP alias of the deprecated mux* 0.59 at only 0.38 confidence | low for browsers | same as 5, plus remote-operator habit |
| 7 op-web | **0.51** (band) | **0.57** if the enable line is dropped | retired as a backend, still enabled for other host functions |
| 8 incusd | not a UI path; "would an agent mistake it for the UI" **0.18** | low | answers 200 on `/`; the port is the trap |
| 9 shell staging | **0.74 current as the fix**, **0.04 live** | — | this is what retires 1, 5, 6 |

## 3. The picker's true role

The picker chooses nothing about the page; it chooses the provider/model **the stream runs on**. That
is why the committed pair is load-bearing: an agent binding that points at a model upstream no longer
serves produces a `PROVIDER_ERROR` chunk and a dead turn. It is also why the picker must read
**ZeroClaw, not the file** — `config.toml` is the binary's artifact (deprecated; see
`docs/copies-caches-polling-20261224.md`), and the read belongs on the pass-through.

## 4. Intended entry, per AGENTS.md

**The container's own `https://127.0.0.1:8443/`, served by that container's `op-grpc-bridge` in
`guest-ui` mode** (`container_ui_door.rs:49-50`; `AGENTS.md:168-170`: "`:8080` is not this UI. Do not
change ports."). One shell load, then the stream. The host door (`127.0.0.1:8090`) is the transport
and TLS/identity boundary in front of it, not a second entry.

## 5. Change list, in order

| order | change | kind | risk | what breaks if skipped |
| --- | --- | --- | --- | --- |
| 1 | mark `AGENTS.md:168-187`: 8443/container is the entry, `127.0.0.1:8090` the transport, `:8080` only the shell loader | keep-but-mark | — | readers rebuild `:8080` in place of the door |
| 2 | keep the relay linked for the shell until the door's `/` serves | keep | **0.61** if removed | a 404 becomes connection-refused |
| 3 | build `server.rs` (shell from `OP_WEB_STATIC_DIR`) and confirm `/` and `/assets` 200 over the loopback door | wait | gate 0.99 | 4-6 become blind deletions |
| 4 | fix `AGENTS.md:174` `socat 100.96.0.5:8090` → `.9` (or delete), then unlink `.9` once an operator confirms no remote-admin use | remove line / unlink | 0.38-0.59 thin | the map keeps naming an unbound address |
| 5 | unlink `op-web` from `enabled-services:13` after listing the host functions it is kept for | remove line | **0.57** | a retired backend gets repaired instead of removed |
| 6 | drop `OP_TUNNEL_DOOR`/`OP_TUNNEL_SOCKET` from `run:166-167`, retire `runtime_tunnel` + `op-tunnel-mux` | remove | **0.25** browsers / 0.90 plugin arm | an address stays bound for nothing |
| 7 | move picker reads onto the pass-through (`config.get`), drop the `/api/config` file read | wiring | **0.82** switch risk | the stream keeps running on a pair validated against a copy |

Rows 1-2 hold today; 3 precedes 4-6; the relay (2) goes only after 3.

## Live evidence, verbatim

```
ss -ltnp (sudo): 10.0.0.2:8080 python3(16882) | 127.0.0.1:8090 op-grpc-bridge(17589)
                 10.0.0.2:8090 op-grpc-bridge(17589) | 127.0.0.1:8081 op-web-server(25533)
                 100.96.0.9:8090 socat(7597) | 100.96.0.5:8443 incusd(2905)
sv status: op-web-entry run 74s; op-web run 25940s; op-grpc-bridge run 25981s
curl: http://10.0.0.2:8080/ 404 | https://127.0.0.1:8090/ 404 | /compliance/ 200
      POST https://127.0.0.1:8090/api/chat {} -> 404 | container POST …:8443/api/chat {} -> 400 (route present)
      https://10.0.0.2:8090/ handshake refused | container 127.0.0.1:8443/ 200 | https://100.96.0.5:8443/ 200 (incusd)
```
