# Browser entry map — 2026-12-24

Read-only. No code or unit edited. Live facts taken with `ss -ltnp`, `sv status`, per-PID
`/proc/<pid>/cmdline` and `environ`, and `curl` against each surface; every surface was probed, not
assumed. JEV numbers are from the same binary/shape as
`docs/jev-deprecation-sweep-20261224.md` (`judge` argv JSON, `noul` + `criteria`, `model: jev-1.14.0`,
thresholds 0.7/0.3). Three items are owner-confirmed and marked so.

**Headline: no surface currently delivers the UI to a browser.** `10.0.0.2:8080` answers 404 for `/`
and `/assets`; `10.0.0.2:8090` refuses the TLS handshake; the only 200 for the app is the container's
own `127.0.0.1:8443`, which no host listener maps.

## 1. Every way a browser can reach the UI or the door, and whether it is live

| # | surface | file:line | live now | what actually answers |
| --- | --- | --- | --- | --- |
| 1 | `http://10.0.0.2:8080/` — plain-HTTP relay (`op-web-entry`, `python3 http-entry-relay.py`, pid 16882, `sv run` 74 s) | `deploy/runit/op-web-entry/run:1-62`, `deploy/runit/libexec-3tched/http-entry-relay.py:1-264` | **bound and running**, delivers a **404 page** | forwards every request to `https://127.0.0.1:8090` with `Host: 10.0.0.2`, `DOOR_SNI=10.0.0.2`, CA `/etc/op-dbus/tls/tonic-svc0.crt` (env of pid 16882). `/compliance/` → 200, `/`, `/assets/*`, `/api/*` → 404 |
| 2 | `https://127.0.0.1:8090/` — the door's loopback tonic listener (host `op-grpc-bridge`, pid 17589) | `deploy/runit/op-grpc-bridge/run:165` (`OP_GRPC_BRIDGE_LISTEN=127.0.0.1:8090`) | **live**, host-local only | TLS door; `/compliance/` 200, `/` 404 in the running binary |
| 3 | `https://10.0.0.2:8090/` — tunnel mux into the container door | `crates/op-grpc-bridge/src/runtime_tunnel.rs:63-74`, `deploy/runit/op-grpc-bridge/run:166-167` | **bound, effectively dead** | TLS handshake refused (curl exit 35): no container holds the `Accept`, so `op_tunnel_mux` logs `refused inbound door splice`. The container runs no `op-tunnel-door` (only `op-grpc-bridge guest-ui`, pid 9783) |
| 4 | `https://100.96.0.9:8090/` — socat alias | `socat TCP-LISTEN:8090,bind=100.96.0.9 → TCP:10.0.0.2:8090` (pid 7597) | **bound, dead** | inherits 3's refusal. `100.96.0.5:8090`, which AGENTS.md still names, has **no listener** |
| 5 | `https://127.0.0.1:8443/` — the container's own UI door | `crates/op-grpc-bridge/src/container_ui_door.rs:49-50` (`OP_UI_LISTEN=127.0.0.1:8443`) | **200, container-netns only** | the app itself. No host listener maps to it |
| 6 | `http://127.0.0.1:8081/` — `op-web-server` (pid 25533), enabled as `op-web` | `deploy/runit/enabled-services:13` | runs, **not on any browser path** | the relay never dials it; the container door never dials it |
| 7 | `https://100.96.0.5:8443/` — incusd's API | — (listed under "Not the UI", `AGENTS.md:172-175`) | **200** | incusd, not the UI |
| 8 | door serving the staged SPA itself from `OP_WEB_STATIC_DIR` | `crates/op-grpc-bridge/src/server.rs:103-130` (uncommitted today) | **source only — not in the running binary** | running binary predates the edit (binary 01:28, source 08:40) |

## 2. JEV verdict, risk, and the coupling that decides whether it can go

| # | `deprecated` | `risk` | coupling that decides it |
| --- | --- | --- | --- |
| 1 relay | **0.93 deprecated** | **0.61 risk if unlinked today** | the gate is explicit: *"the door serves the staged SPA itself and the browser can reach it over TLS"* (choice 0.99 vs 0.01, 0.00). Today that gate is open on **both** halves — source-only SPA (row 8) and no TLS surface a browser can dial. Removing the relay now turns a 404 into connection-refused |
| 2 loopback door | current: the relay's backend, `relay_deprecated`/`relay_gate` are meaningless without it | — | nothing else on loopback serves `/compliance` or TLS, and the relay's CA pin is to this listener's certificate (`CN=10.0.0.2`, SANs `10.0.0.2`, `127.0.0.1`, `localhost`) |
| 3 mux | **0.66 deprecated** (owner-confirmed 2026-12-24, `AGENTS.md:176-180`) | **0.25 — the browser UI does not break without it** | nothing on the browser path crosses it: the entry is loopback, the container app is container-local. What still keeps it alive is the sealed `tunnel` plugin (its `Door::Browser` arm errors; `tun_browser_arm_risk` 0.90 in the sweep) and any external client that typed `10.0.0.2:8090` |
| 4 socat | inherits 3. Classed *WARP-VIP alias of the deprecated mux* (0.59), but only **0.38 confidence** — *remote admin transport* took 0.31 | low for browsers | the same coupling as 3, plus whether any remote operator still uses `.9:8090` by habit |
| 5 container UI | **0.95 current / intended** | host listener free: `8080` and `8443` are the only candidates and `8443` is incusd on the VIP (**0.54** conflict risk) | wrong listener choice collides with incusd; the intended answer needs no new host listener if row 8 lands |
| 6 op-web | **0.51 deprecated** (band, leans deprecated) | **0.57** if the enable line is dropped | it is retired as a backend but still an *enabled* service for its other host functions; drop the line only after naming those functions |
| 7 incusd | not a UI path; *"would an agent mistake it for the UI"* **0.18** | low | it answers 200 on `/` and looks like the app; the port collision is the trap |
| 8 door SPA | **0.74 current as the intended fix**; **0.04 live** | — | this is what makes rows 1-4 retirable; until it is built and serving, everything stays |

Thin: row 4 (0.38 choice confidence) and row 2 — the `loopback_door_role` noul answered **0.29**,
but the relay's own `environ` (`DOOR_HOST=127.0.0.1`, `DOOR_PORT=8090`) and `AGENTS.md:178-180` are
direct proof; the model missed it. Row 7's confusion score (0.18) is lower than the number of people
who would actually try `100.96.0.5:8443`; keep it marked anyway.

## 3. The single intended entry, per AGENTS.md

**The browser UI is the container's own `https://127.0.0.1:8443/`, served by that container's
`op-grpc-bridge` in `guest-ui` mode** (`container_ui_door.rs:49-50`; `AGENTS.md:168-170`: *"`:8080`
is not this UI. Do not change ports."*). The host door (`127.0.0.1:8090`) is the transport and
TLS/identity boundary in front of it — it is not a second entry and must not be widened. Everything
else is either a shim to that pair (the `:8080` relay, 0.93 deprecated) or already retired
(`op-web`, mux, socat). The open work is only *reachability*: either the door serves the staged SPA
itself (`server.rs`, 0.74 current / 0.04 live) and the browser dials TLS, or a host listener maps
container `8443` — with `8443` on the host/VIP already incusd's.

## 4. Change list, in order

| order | change | kind | risk number | what breaks if skipped |
| --- | --- | --- | --- | --- |
| 1 | mark `AGENTS.md:168-187` with this map: 8443/container is the entry, `127.0.0.1:8090` the transport, `10.0.0.2:8080` a shim | keep-but-mark | n/a (doc) | readers keep treating `:8080` as the entry and rebuild it in place of the door |
| 2 | keep the `:8080` relay linked, running and in the golden snapshot | keep | **0.61** if removed now | the only surface a browser can even open starts refusing connections |
| 3 | build the `server.rs` SPA serving and confirm `/` and `/assets` answer 200 over `127.0.0.1:8090` | wait (not an unlink) | gate 0.99 | rows 5-7 below become blind deletions |
| 4 | fix `AGENTS.md:174` `socat 100.96.0.5:8090` → `100.96.0.9:8090` (or delete), and delete `.9` socat once an operator confirms no remote admin uses it | remove line / unlink | 0.38-0.59 thin | the map keeps naming an address that is not bound |
| 5 | unlink `op-web` from `enabled-services:13` and stop it, after listing the "other host functions" it is kept for | remove line | **0.57** | a retired backend is mistaken for live and gets repaired instead of removed |
| 6 | drop `OP_TUNNEL_DOOR`/`OP_TUNNEL_SOCKET` from `run:166-167` and retire `runtime_tunnel` + `op-tunnel-mux` | remove | **0.25** browsers, 0.90 on the sealed plugin's browser arm | an address stays bound by a code path nothing on the browser side uses |
| 7 | keep `100.96.0.5:8443` labelled "incusd API — not the UI" wherever entry ports are listed | keep-but-mark | 0.18 confusion | an agent binds or proxies the UI onto incusd's port |

Rows 1-2 are already true today and only need marking; 3 must precede 4-6, and 5-6 must precede any
final unlink of the relay in row 2 (order 2 → 3 → 6 → then, later, the relay itself).

## Live evidence, verbatim

```
ss -ltnp (sudo): 10.0.0.2:8080 python3(16882) | 127.0.0.1:8090 op-grpc-bridge(17589)
                 10.0.0.2:8090 op-grpc-bridge(17589) | 127.0.0.1:8081 op-web-server(25533)
                 100.96.0.9:8090 socat(7597) | 100.96.0.5:8443 incusd(2905)
sv status: op-web-entry run (pid 16882) 74s; op-web run (pid 25533) 25940s;
           op-grpc-bridge run (pid 17589) 25981s; op-browser-route-adapter run (pid 26492) 25915s
curl: http://10.0.0.2:8080/ 404 | https://127.0.0.1:8090/ 404 | /compliance/ 200
      https://10.0.0.2:8090/ handshake refused | container 127.0.0.1:8443/ 200
      https://100.96.0.5:8443/ 200 (incusd) | https://100.96.0.9:8090/ no listener on .5, refused on .9
```

No `op-tunnel-door` process exists in the container (only `op-grpc-bridge guest-ui`), which is why
row 3 refuses rather than forwards.

## Copies, caches and polling

The copies/caches/polling sweep that touches this map's surfaces is in
`docs/copies-caches-polling-20261224.md` (the `models_cache.json` duplicate, the 60 ms progress
polls, the 650 ms desktop ticker, the UI pending/reconnect bookkeeping, and the stale doc mirrors).
