# Memory durability proof — 2026-12-24

Owner question: does memory actually persist here? Every call below was made as
Malkovich, through the identity's own mount
(`deploy/scripts/3tchedfs-invoke.sh` -> `zcall` inside the resident service
container), never by touching a store by hand. All timestamps UTC.

Verdict up front: **the memory content is durable today.** A plugin record, its
Cozo graph node and its Qdrant vector all came back after two `sv restart
op-grpc-bridge` cycles. **The ledger write is durable, but the ledger read is
not**: `snowball.list_seals` returns `{"runs":[],"has_more":false}` for an entry
that is provably on disk (event 12298, `status:"completed"`, one publication).
That read gap — not a shm store — is why memory looks like it does not persist.

## 1. The layers, and where each one physically lives

| Layer | Surface | Physical home | Filesystem | Durable by design? |
|---|---|---|---|---|
| Plugin memory (CRUD) | `memory` plugin, `insert_entry`/`get_entry`/… (`crates/op-plugins/src/state_plugins/memory_plugin.rs`, `memory_methods.rs`) | Cozo/RocksDB, `/var/lib/op-dbus/cognitive-memory.db/data` | ext4 (`/dev/mapper/3tched-3cz`) | yes, disk |
| Graph half (nodes + edges) | `cognitive` `memory_store` -> Cozo relation `memory_entries`; entry `id` is the edge to its vector | same Cozo store | ext4 | yes, disk |
| Vector half (quadrant) | `cognitive` `memory_store` with `semantic:true` -> Qdrant `user_memory` (point id = Cozo entry id), reached over **gRPC 6334** | `/var/lib/qdrant/storage` (qdrant service, `127.0.0.1:6334`) | ext4, **plain directory, not a btrfs subvolume** | yes on the host; not carried by send/receive |
| Session ledger | `snowball` `seal_report`/`seal_tool_call` -> bridge ledger | `<pool>/custom/default_identity-<session>/snowball/bridge-ledger` (`chain/`, `checkpoint.json`), `/var/lib/incus/storage-pools/3tched-pool/...` | btrfs subvolume (`/dev/ublkb3[/3tched-pool]`) | yes, disk |
| Personal activity mirror | `/ledger/current.jsonl` on the same identity volume | btrfs subvolume | yes, disk |
| Human history (separate) | `/home/jeremy/.notebooklm-sources` — see §4 | ext4 home | yes, disk, human-indexed |
| Sealed catalog / live state | `/dev/shm/opdbus/{plugin-blobs,state,capability-grants.json}` | tmpfs | **no** — rebuilt by `opblob seal-shm` at boot |
| Snowball plugin `base_path` | `OPDBUS_SNOWBALL_PATH=/var/lib/opdbus/snowball` | — | **directory does not exist**; plugin state reads `uninitialized` |

Both durable halves are ordinary disk paths. Nothing that matters is stored in
`/dev/shm`; shm carries the sealed catalog and folded live state only.

### Port rule

The vector path is gRPC **6334**. Correct today: `op-cognitive/src/qdrant_shuttle.rs`
(`DEFAULT_QDRANT_URL = http://127.0.0.1:6334`, `COGNITIVE_QDRANT_URL`) and
`deploy/runit/op-grpc-bridge/run:303-304` (`QDRANT_GRPC_URL` default 6334). Wrong
or REST-by-design: `crates/op-plugins/src/state_plugins/qdrant.rs:31` defaults the
plugin's *HTTP* client to 6333 (correct for `list_collections`/snapshots, but the
default reads as if it were the vector endpoint) and `op-mcp-door/src/config.rs`
still names `qdrant_rest_url` 6333 (the MCP door is retired as an interface).
`/etc/op-dbus/env/` holds no 6333 anywhere. The two probes in this doc that used
`:6333` are the collection inventory (`curl /collections`) and nothing else; the
node, edge and vector round-trip all ran through the plugin over 6334.

## 2. Plugin round-trip (durable path)

Marker `memory-proof-20261224T144611Z`, namespace `memory-proof`.

| Step | When | Receipt / read |
|---|---|---|
| namespace first attempts failed | 14:46 | `insert_entry` with no namespace: `stage: outcome_unknown`, `can not find namespace` path — refused before effect, `operation_id=6f5dae7f…`; read confirmed `entry: null` |
| `create_namespace` | 14:47:30 | `completed`, `event_id=12185`, `event_hash=a17cccf9…` |
| `insert_entry` | 14:47:50 | `completed`, `event_id=12199`, `event_hash=012ede2c…`, `entry_count=1` |
| read 1 (immediate) | 14:47:54 | found, `id=e5e31385…`, value identical |
| **`sv restart op-grpc-bridge`** | 14:48:11 | new pid 16749, `authenticated bridge owners are ready … plugins=86` 14:48:45 |
| read 2 (after restart) | 14:49:07 | found, same `id`, same value |
| read 3 (+10 s) | 14:49:35 | found, same `id`, same value |
| **second restart** | 14:59 | — |
| read 4 | 15:00:29 | found, `{"marker":"memory-proof-20261224T144611Z","proof":"durability"}` |

`insert_entry` into a missing namespace is reported as `outcome_unknown` rather
than a clean before-effect refusal — worth one small fix (§6, G4).

## 3. Node + edge + vector round-trip

Marker `memory-proof-vec-20261224T145631Z`, `semantic:true`.

| Step | When | Receipt / read |
|---|---|---|
| `memory_store` | 14:56:31 | `completed`, `event_id=12352`, id `8663bb2b-d7ed-4074-ba61-ca3dcbc56ebc`, `semantic_mirrored:true` |
| node read via Cozo edge target | 14:56:55 | `found:true`, same id, value identical, `access_count` increments |
| vector read **through the edge** (`memory_semantic_query`) | 14:57:11 | `count:1`, point id == `8663bb2b…` (the Cozo entry id), score 0.7655, payload `entry_key` = marker |
| **restart** | 14:59 | — |
| node read | 15:00:1x | `found:true`, same id |
| vector read | 15:00:2x | identical point id, identical score |

Neither half broke, in either order. The link is real: the Qdrant point id *is*
the Cozo entry id, so a vector cannot come back without its edge, and the edge
cannot resolve to a missing vector.

## 4. Human history layer (adjacent, not vectorised)

`~/.notebooklmsync` **does not exist** as a path [VERIFIED: `find / -xdev -name
'*notebooklmsync*'` returns nothing]. The real directory is
`/home/jeremy/.notebooklm-sources`, written by the `notebook-sources-sync` runit
service (`NOTEBOOKLM_SOURCES_DIR`) and `scripts/export-llm-sessions-to-notebooklm-sources.py`.

- Inventory (read-only, as `jeremy`): `combined-20261223-r3/normalized/**` holds
  6447 conversations in `schema_version 1.0.0` JSON (`conversation_uid`, host,
  source CLI, session, messages) with a parallel `manifest.jsonl` (one line per
  conversation: `uid`, `cli`, `sid`, messages, bytes). CLI mix from the manifest:
  chatgpt 2251, codex 932, omp 613, kiro-cli 397, cursor 367, claude 362,
  recovered 313, opencode 259, factory 253, muse 214, … 22 CLIs in total.
- Raw capture and upload history: `.local-capture/chunks` (2 GB of 8 MB txt
  chunks from a 2026-10-12 recovery), `upload-logs/`, `existing-snapshot-20261221`
  (per-notebook exports), `usb-backups/`, `releases/`.
- Newest entries: `incoming/{1424,gnoppix}/…/MANIFEST.json` (09:37), then
  `combined-20261223-r3/upload-logs/final-verified-report.json`,
  `combined-20261223-r3/tmp/nrc-finish/*`.
- How an agent consults it: `grep -r` / `read` under
  `/home/jeremy/.notebooklm-sources/combined-*/normalized/`, then the notebook on
  NotebookLM for the human view. No sync writes from the agent — the service
  owns capture.
- It is deliberately not vectorised; project conversations are vectorised
  separately. It is the only layer a human can re-enter directly (it is plain
  files plus NotebookLM). The Cozo graph and the Qdrant quadrant are
  machine-only; the ledger is human-readable but sealed and append-only.

## 5. What survives what

| Layer | Process restart | Service restart | Host reboot |
|---|---|---|---|
| Plugin memory (Cozo) | survives | survives (verified twice) | survives [INFERENCE: ext4 path, no shm component] |
| Graph node + edge | survives | survives (verified) | survives [INFERENCE] |
| Qdrant vector | survives | survives (verified) | survives [INFERENCE]; lost on a send/receive deploy, it is not in a pool subvolume |
| Ledger record | survives (on disk) | survives; **unreadable** | survives [INFERENCE: btrfs subvolume] |
| `~/.notebooklm-sources` | survives | survives | survives [INFERENCE] |
| `/dev/shm/opdbus` catalog + state | n/a | lost, resealed at boot | lost, resealed at boot |

## 6. Gaps, smallest first step, ordered by hours to first step

The loop is young, not broken: most of it is there and the unfinished parts are
hours old, not design failures. Solid and not to be rebuilt: the Cozo graph, the
sealed-call/receipt path, the ledger append (hash-chained, edges bound to the
event), the plugin store, the Qdrant mirror over 6334 and its id linkage. All of
it survived two restarts.

Corpus status, stated not re-indexed: the **compliance** corpus is complete and
published with the app, so the loop has that material today; the **coding**
corpus does not exist yet (G6), so the loop has no code material of its own.

| # | Gap | Smallest first step | Hours |
|---|---|---|---|
| ~~G1~~ **closed** | `list_seals` returned `[]` for a sealed, on-disk entry. Two causes: `walk_available` started at the newest checkpoint instead of the oldest retained record, and the commit owner stamped every publication with a `bridge-<uuid>` token rather than the operation id, which `completed_publications` and the seal signature both bind to | fixed in `5f1e72d84e` / `b333f53b5c` (`b333f53b5c` stamps the publication, the others make the walk reach the record and tolerate older token-stamped publications) | done |
| G2 | `OPDBUS_SNOWBALL_PATH` (`/var/lib/opdbus/snowball`) does not exist, so snowball state reads `uninitialized`. The reader does **not** need a fallback to the identity sled: `list_seals`/`completed_publications` read the bridge ledger through `bridge_ledger_dir()` (the sled path) and never consult this variable — only the plugin's decorative `SnowballState` (`read_live`) does | create it in `deploy/runit/op-grpc-bridge/run`'s startup (one `install -d`) | ~0.5 |
| G3 | `qdrant.rs:31` HTTP default and `op-mcp-door`'s `qdrant_rest_url` advertise 6333 next to the gRPC path | rename the plugin constant to `DEFAULT_QDRANT_REST_ENDPOINT` so 6333 cannot be mistaken for the vector endpoint | ~0.5 |
| G4 | `insert_entry` into a missing namespace surfaces as `outcome_unknown`, so callers retry a mutation that did not happen | map the `namespace not found` error in `memory_methods.rs::insert_entry` to a before-effect refusal | ~1 |
| G5 | `seal_report` accepts only `done\|blocked\|partial`, but the documented live-progress flow wants `working` | either add `working` to `checked_report`'s match, or correct AGENTS.md | ~1 |
| G6 | Coding vectors do not exist: 11 Qdrant collections holding 10.8 GB, exactly one `repos_lsp_*` (Go), no code corpus for this repo | run `code_index` in `mode='source'` for `/srv/git/3tchedDbus` into `repos_lsp_<lang>_voyage_4_large` | ~2 |
| G7 | Compliance corpus is published with the app (`/usr/local/share/op-dbus/dashboard/compliance`, served at `/compliance/`, API `127.0.0.1:8787` 200, `cc_chunks_compliance` 1.8 GB + `knowledge_vectors`), but `data/corpus` in `/srv/git/compliance-datasets-provenance` is 0 bytes — the served vectors are not reproducible from the checkout | commit the normalized corpus under `data/corpus` | ~2 |
| G8 | Qdrant storage (`/var/lib/qdrant`) is a plain directory, so it is not carried by btrfs send/receive; a deploy arrives with vectors missing | move it to `3tched-pool` (or add snapshot/send of the collection) | ~3 |
| G9 | Nothing rebuilds a lost vector from its edge; recovery is re-embedding by hand | one rebuild method that walks `memory_entries` and re-embeds rows with no reachable point | ~6 |

## 7. Not verified

- Host reboot itself (no reboot performed): every "survives" in the reboot
  column is `[INFERENCE]` from the filesystem the store sits on.
- Deploy behaviour of the ledger across a btrfs send (subvolume, so expected to
  travel) and of Qdrant (not in a pool subvolume, so expected to be lost).

## 8. Method note

`sv` only; `op-grpc-bridge` restarted twice; every mutation carried
`--confirm-side-effects`. Non-root `sudo -n` inside the invoke script flaked once
with the `no new privileges` sudo message; rerunning under `sudo -n` was
deterministic.

## The quadrant is not carried

The defect from §5's G8, read in full. Read-only; nothing moved.

**How Qdrant is supervised and where the path comes from.** Runit longrun
`/etc/sv/qdrant/run` — `nft -f rest-block.nft` first, then
`exec chpst -u qdrant:qdrant -o 65536 nice -n 5 /usr/local/bin/qdrant --config-path
/etc/qdrant/config.yaml --disable-telemetry`, `cd /var/lib/qdrant` (pid 1447, `sv` since 97129 s).
The path is config, not a unit argument: `/etc/qdrant/config.yaml:3-4`
`storage_path: /var/lib/qdrant/storage`, `snapshots_path: /var/lib/qdrant/snapshots`. The same file
ships as `deploy/qdrant-container-config.yaml:2` and `deploy/qdrant-repomix-local.yaml:2`;
`enabled-services:42` carries the note. **The store is 4.8 GB, not 10.8 GB** (`du -sh`); the 10.8 GB
in §5 is the whole 11-collection footprint. It sits on ext4 `/dev/mapper/3tched-3cz` — a plain
directory, so no member of any send set, while the pool `3tched-pool` on `/dev/ublkb3` has 439.98 GiB
unallocated.

**What a move needs.** `btrfs subvolume create /var/lib/incus/storage-pools/3tched-pool/qdrant-vectors`
(and `…/qdrant-snapshots`), `chown qdrant:qdrant`, mode 0755 — no idmap shift, Qdrant is a host user,
not a guest. Then the two config lines change to the subvolume paths, and only then `sv restart qdrant`.
For the send set the members must be named explicitly, for the same nested reason as every other
member: a parent send omits a nested subvolume, so a set that names the root only backs up nothing —
and each member needs its own `.complete`-style receipt so a partial copy is not mistaken for a set.

**The migration, and its order.** Cross-filesystem, so no reflink: `rsync -aHAX --numeric-ids` while
stopped, from the ext4 directory into the new subvolume. Safe order: (1) take a Qdrant snapshot over
gRPC (`snapshots.create`; REST is blocked by `rest-block.nft`) as the rollback artifact; (2) `sv stop
qdrant`; (3) copy; (4) `chown -R qdrant:qdrant` and verify file/point counts against the snapshot;
(5) flip the two config lines; (6) `sv start qdrant` and verify the collection and point counts
through gRPC; (7) only then delete the old directory. Do not copy a running Qdrant's files: RocksDB
WAL and mmaps underneath a copy give a torn store.

**Verdicts.** The plain directory is already a defect, not an accepted design (`is_current` for
"plain directory is fine" — **0.92** against). (a) move the path now closes the gap fully **0.55**
(band — a pool subvolume is sent, but only once it is in the set and receipted) and is risky **0.90**
(service stop, cross-fs copy, ownership change on the live store). (b) leave it and add a copy to the
set another way is low risk **0.23**, but a copy taken underneath the running service is not
consistency-guaranteed unless it comes from a snapshot. (c) accept rebuild-from-Cozo alone covers
**0.57** (band): Cozo holds the entries and their ids, so re-embedding is possible — but G9 shows
nothing walks `memory_entries` to rebuild a lost point, and G7 shows the compliance corpus is not
reproducible from the checkout, so (c) alone loses work today.

**Recommendation. Before the 1st: (b) with a snapshot source — create a Qdrant snapshot over gRPC,
`btrfs send`/rsync that snapshot file into a pool subvolume, and name that subvolume member in the
send set. After the 1st: (a), in a window, following the seven steps above with the snapshot as
rollback.** The model leaned (a) even before the 1st (0.55 vs 0.41) but split; the tiebreak is that
(a) risks a service that must keep answering during a deploy while it only pays off once the member
is in a receipted set, whereas (b) gets the vectors into the quadrant in minutes with the service up.
Never (c) alone. `[UNVERIFIED]` steps 1 and 3-7 have not been run: no move performed.

## 9. G1 fix verification (2026-12-24, release `a52aacdafaa8-601`)

Two root causes, both fixed at the source (`b333f53b5c`, `5f1e72d84e`, `f8714cf8`):
the walk started at the newest checkpoint instead of the oldest retained record,
and the commit owner stamped publications with a `bridge-<uuid>` token instead of
the operation id, which `completed_publications` and the seal signature bind on.

| Probe | Result |
|---|---|
| `list_seals {"run_id":"memory-proof-20261224T145217Z"}` | `event_id 12298`, `operation_id 33f1de0b-…`, status `unsigned` |
| `list_seals {"limit":5}` | 5 runs: `12298, 11624, 11488, 11460, 8683` — seals from before the fix are readable too, so the ledger was never broken, only unread |
| fresh `seal_report` then `list_seals` for that run | sealed `13529`, listed immediately, `operation_id 2f880a80-…` matches the action |

`signature.status: unsigned` on every entry: no perspective key is handed over on
this host, which is the next gap after G2, not a sealing fault. Chain segments
were not touched, nothing was re-sealed, and `OPDBUS_SNOWBALL_PATH` was left as is.
