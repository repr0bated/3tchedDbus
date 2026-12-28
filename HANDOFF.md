# Handoff to Claude Duet

Written 2026-12-28 12:15 EST at the owner's request. The Live log and session ledger (run `claude-55ddcd18`) are the record; this file is a copy.

- **Session ID:** `a0b15556-7aae-4624-8329-cda455ddcd18` (relay name `claude-55ddcd18`)

## State

HANDOFF to Duet. State at 12:15 EST Dec 28: site up, both containers running, no release in progress. Full session: /home/jeremy/.claude/projects/-srv-git-3tchedDbus/a0b15556-7aae-4624-8329-cda455ddcd18.jsonl (its last compaction summary has every path and command). Read AGENTS.md first. Search all sessions: op-agent-relay recall. Live release is still 549896793dd0; release the tip of origin/dev. Duet starts at the first todo.

## Owner's priority: get the GUI all in line

- Found 2026-12-28 12:30 EST: Gnoppix serves `start.eTuQ9I9e.js`, Malkovich `start.B19GroeD.js`, so they run different GUI builds. The host page answers on `127.0.0.1:8081`; `10.0.0.2:8080` answers 404.
- Releases use the GUI pinned at 4d198aa. The GUI repository is at c7286ca, which registers legacy dashboard element names and is not in the pin. It also has 18 unsaved files from its own session: keep them.
- The container overlay (step 2) is what makes both containers show the same GUI from one release.
- claude-55ddcd18 started the release of origin/dev itself. Check it with the sassysally MCP tool `release_status` (`wait_seconds` up to 50) before starting another.

## Steps

- **done:** Live grants list: only Malkovich and Gnoppix remain, both in $ROOT and $SUPERADMIN (owner). Old control-plane-chatbot, two Jeremy entries and one unnamed entry removed. Root holds all 1085 method capabilities the catalog requires. Backups: /etc/opdbus/capability-grants.json.bak-20261228-*. Gnoppix keeps this access until the owner says Jeremy is provisioned.
- **done:** agents.sync_component_owners works as Malkovich (it failed on every try before the 35 missing capabilities were added).
- **done:** Pushed, compiled, not tested, not live: 743ec357 identity-sled-bind refuses to run without a keep list; 666ff1f5 logs calls refused before execution with principal, method and capability; c6c66cd1 grants file matches live; 527c8a65 container release overlay.
- **done:** Pushed, tried on a throwaway copy, not live: op-grants-materializer generate changes no grant; it writes a root-only script under /var/lib/opdbus/grant-scripts that runs only with two people's signatures. claude-55ddcd18 has stopped.
- **todo:** 1. Release origin/dev with ./dev-release.sh --apply from a clean clone (used so far: /var/tmp/qdrant-dbus, fast-forward it first). Do not edit that folder while it builds: the last release was refused for exactly that. About 20-25 min, 75 s outage. Push any wiki commit it makes.
- **todo:** 2. Publish that release's container volume with deploy/provisioning/15-publish-guest-runtime.sh and select it, then attach it with 19-attach-guest-release.sh. The attach script has never been run. Malkovich first (container stopped, short restart), check services, UI and calls, undo with detach if bad; then Gnoppix. Goal: an overlay on an unmodified Ubuntu or Debian seed.
- **todo:** 3. Send one real agents.submit_request to chatbot as Malkovich. Never tried since the capabilities were added.
- **todo:** 4. After the release, open the desktop and render views as Gnoppix, then look for 'call refused before execution' in the bridge log. Whether missing capabilities caused the desktop and rendering faults is not proven. Known separate fault: renderer reference examples not loaded (log says run scripts/embed-generator-reference-corpus.sh --index); the UI belongs to omp/Astra and omp was offline, so this was not passed on.
- **todo:** 5. Vectorize once, only after the release puts the final labels live: scripts/index-sealed-fields.mjs in /srv/git/compliance-datasets-provenance. Confirm the service uses the new Voyage key first. Then automatic incremental labels on push to dev (Jev direct at TypeSafe, changed fields only).
- **todo:** 6. Make dev releases warn when op-grants-materializer generate reports missing capabilities. Never grant automatically.
- **todo:** 7. Agents' shared container (role builder): the owner issues the identity and runs bind_executor in person. Agents never mint credentials.
- **todo:** 8. Learning parts still open: search learning, the chatbot's Zerolang routine, specialist knowledge, old orchestration features. Spec: .kiro/specs/agent-orchestration-center (another session has unsaved edits there; keep them).
- **todo:** 9. Source still names the old control-plane session b0c777e3 in several files, including identity_sled_dispatch.rs, where the prepare step refuses Malkovich.

## Blocked

The grants script cannot run until /etc/opdbus/grant-approvers holds two people's public keys. sudo is passwordless for jeremy, so agents on this host can bypass that script.

## Needs the owner

The grants script needs one signature while one approver is listed; adding Jeremy's key turns on the two-person rule (owner). Grant approvers will be Gnoppix and Jeremy, once Jeremy is provisioned (owner); their public keys then go in /etc/opdbus/grant-approvers. Provisioning the agents' container identity.

## Next

Release origin/dev, then the container overlay on Malkovich. Rules: one Cargo at a time through op-agent-relay build; commit and push each task to dev with explicit paths; keep other sessions' unsaved edits in the shared checkout; never print SID1, the sled genesis or keys; act as Gnoppix for Gnoppix work, never as Jeremy; tests and lint belong to the idle-time tester agent; results only, in plain words.
