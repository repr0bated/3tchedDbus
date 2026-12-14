# What this book could not confirm

Written 2026-12-14. Each item is something this book could not check, or where
two sources disagree. Nothing here was changed to make it agree.

## Not checked or not found

1. **The perspective key binding.** The design (signing key bound to the
   container's WireGuard key, signing what the identity says) is not in
   3tchedDbus. It was planned in the Open Agentic Web build work.
2. **Cognitive memory works.** The cognitive operations are published on the
   host mount, but this book did not call them. The owner reported on
   2026-12-13 that memory functions do not work; that is tracked as its own
   task.
3. **The cognitive port to 3tchedFS** (commit `aa96a972` from another task) is
   not in this repository.
4. **The Qdrant change `5ff2b72`** and the "489 documents on chunk v3" status
   of the compliance corpus come from project notes. `5ff2b72` is not a
   3tchedDbus object.
5. **Kiroween work** (streaming through 3tchedFS, `keccak.ts`, `EtchedAnchor`,
   the door/3tchedFS path in the subsidiary repository) is not established,
   per the owner on 2026-12-09.
6. **Service health.** Pages list services that are linked or enabled. None
   were checked for health.
7. **Identity injection.** `AGENTS.md` said on 2026-09-25 that the interceptor
   still minted genesis server-side. Not re-checked.
8. **`op-mcp`, `op-mcp-aggregator` and the cognitive hot-10 on `op-mcp-door`**
   were not checked against the MCP retirement and its one exception.

## Sources that disagree

| Topic | One source | Another source |
| --- | --- | --- |
| Crate count | `README.md`: 31; `AGENTS.md`: 37 | `Cargo.toml` on 2026-12-14: 45 members |
| Cognitive crate | `README.md` lists `op-cognitive-mcp` | The crate is now `op-cognitive` |
| Host OS | `README.md`: antiX | `AGENTS.md` host-service policy: Artix |
| Supervisor | `docs/README.md`: s6, `install/3tched-artix-s6-install.sh`, `service6` | `AGENTS.md`: runit is current, s6 is legacy |
| 3tchedFS service | `deploy/runit/retired-services` lists `3tched-fs` | `3tched-fs` is linked in `/etc/runit/runsvdir/default` |
| Old book | `docs/book.toml` points to `docs/src` with a `SUMMARY.md` | That `SUMMARY.md` was deleted in commit `92152552`; only `docs/src/operations/network.md` remains |
| Old book plugins | `docs/book.toml` needs `mdbook-mermaid` and `mdbook-linkcheck` | Neither is installed on antix1 |
| Old book repo link | `docs/book.toml`: `Factory-AI/odbus` | Repository is 3tchedDbus, local only |
| Getting started | `README.md` and `AGENTS.md` cite `docs/src/getting-started/*.md` | Those files do not exist |
| Architecture doc | `docs/overview/architecture.md` (July 2026) names `op-grpc-adapters`, `op-dbus-mirror`, `op-projection`, `op-mcp-shim`, `op-s6-systemctl`, `op-gemma` | All retired |
| 3tchedFS README | `crates/_3tched-fs` README builds from `/srv/git/odbus-verified` | Repository is now `/srv/git/3tchedDbus` |
| Deployment | `AGENTS.md` (2026-10-14): `activate-golden.sh` runs `build-golden.sh` then `op-release-launch` | `activate-golden.sh` header (2026-11-18): calls `golden.sh`; that flow is no longer invoked |
| Snowball | `AGENTS.md`: a session ledger, no snapshots | The snowball plugin still exposes snapshot and rollback methods |
