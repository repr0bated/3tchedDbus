# Btrfs cache with NUMA pinning — mechanism and live state — 2026-12-24

Asked because the owner described a design he could not look up: a **Btrfs cache built from
cache-category subvolumes that puts hot data on a NUMA node, pinned to that node's processors.** It
exists in the tree. It is **not running on this host** — the running release binary predates the code
and the cache root has never been created. Read-only; no storage touched.

## What the storage story is

Everything lives in **SHM**; there is no conventional backup. The durable copy of that SHM is the
**Btrfs subvolume**, and that copy leaves the host by **`btrfs send | receive`** to the **quadrant**.
No dump, no tar, no database export. Three layers, not one:

1. **SHM — the live store.** Volatile. The durable mirror below is the only thing between a reboot and
   loss of what SHM held.
2. **Btrfs subvolumes + `send | receive` to the quadrant — the durable mirror and the off-site copy.**
   Two roles, one mechanism: *transfer* moves a subvolume somewhere it is used; *backup* keeps a copy
   that is not used in place, at the quadrant. Because the mirror is the backup, **a subvolume not
   explicitly sent is not backed up at all.**
3. **A full JSON representation of the system — every setting, every component.** It is vectorised in
   Cozo and Qdrant and is what a recovery is driven from: a disaster is recovered by **reinstalling
   the system over D-Bus / PackageKit**, each install call sealed and receipted like any other.
   **Recovery = rebuild from 3, not restore of 2.** Layer 2 exists so the rebuild need not start from
   zero.

So the cache split follows: a **cache subvolume is a derived, disposable mirror** (rebuildable), while
the **vector and state members are durable** and must be in the send set.

## The mechanism, as found

**Category subvolumes.** `crates/op-cache/src/btrfs_cache.rs:456-464` creates five category
subvolumes — `embeddings`, `blocks`, `queries`, `diffs`, `kv` — and, inside them, plain directories
`embeddings/vectors`, `blocks/by-number`, `blocks/by-hash`. Creation itself is a `mkdir` with a
"kept if it is already a subvolume" check (`:391`), so nothing here creates a subvolume implicitly;
`SnapshotManager::ensure_subvolume` is what insists on Btrfs — `fstatfs` must be `BTRFS_SUPER_MAGIC`
and the inode must be `256` (`crates/op-cache/src/snapshot_manager.rs:127-132`), else
`expected Btrfs subvolume: <path>`.

**How a hot entry is placed.** A block/footprint is written by the snowball writer thread into
`blocks/by-hash`; the three durable members are written by the same thread — `chain_store` is
`OptimizedSnowball` (`crates/op-grpc-bridge/src/mutation_engine.rs:2020-2038`), whose
`add_footprint` writes timing, vector file and cache block together
(`crates/op-snowball/src/btrfs_numa_integration.rs:150-160`).

**How the pin is applied — `sched_setaffinity(2)` + `set_mempolicy(2)`, on one thread.**
`btrfs_numa_integration.rs:109-127`: the placement closure runs **once on the writer thread** and
calls `NumaOptimizer::apply_cpu_affinity_to(&[cpu])` then
`apply_memory_policy(NumaMemoryPolicy::Preferred(node))`. Those are
`libc::sched_setaffinity` (`crates/op-cache/src/numa.rs:761`) and
`libc::syscall(SYS_set_mempolicy, MPOL_PREFERRED, nodemask)` (`numa.rs:854`). Stated intent
(`crates/op-snowball/src/snowball.rs:100-103`): *"where `OptimizedSnowball` applies CPU affinity and
the NUMA memory policy, so the pin lands on the thread that actually performs timing, vector and cache
writes — never on a tokio worker."* The node comes from `NumaOptimizer::get_optimal_node()`
(`OPDBUS_CACHE_PLACEMENT=local|round-robin|most-memory`, `numa.rs:626-680`); the core defaults to the
highest permitted CPU of that node with `OPDBUS_SNOWBALL_WRITER_CPU` as the override
(`btrfs_numa_integration.rs:98-108`); a denied affinity fails the writer open, a denied memory policy
only warns (`:113-123`). The `MemoryPolicy` from `OPDBUS_CACHE_MEMORY_POLICY` (default `default`) is
what transport children get via `Command::pre_exec` (`numa.rs:897-960`,
`btrfs_cache.rs:1538-1561`) — so the process-wide pin is not the cache pin.

**Send/receive is the transfer *and* the backup** (`.complete` marker, read-only check per member):
`btrfs_cache.rs:1410-1470` creates a transport snapshot set, `set_members` returns all six members in
stable order, and for each: `btrfs send <member>` piped into `ssh <host> btrfs receive <remote_set>/`,
then `btrfs subvolume show` plus `btrfs property get -ts …` must answer `ro=true`, then
`sync -f`, then the `.complete` marker is written and read back. The nested caveat is handled in code:
**a snapshot of the parent omits nested subvolumes**, which is exactly why
`CACHE_MEMBERS = ["root","embeddings","blocks","queries","diffs","kv"]`
(`snapshot_manager.rs:19`) enumerates each member and why `set_members` sends them one by one
(`:205-212`) rather than sending the root. A single set is not one atomic instant across writers —
the code says so (`:213-216`).

**Where the vector subvolume lives.** `embeddings/vectors` (`btrfs_cache.rs:464`, written at `:800-815`)
is the cache side. The snowball taxonomy that the send/receive work is named after is
`vectors/` + `timing/` + `state/` with `snapshots/` triples (`crates/op-snowball/DESIGN.md:19-22,
45-47`; `REQUIREMENTS.md:55-63` R5): timing authoritative, vector and state projections that never
rewrite an event hash (`R4`, `R6`). **The prose in R5 names the subvols; the pinning lives in
`op-cache`/`op-snowball` code, not in R5** — R5 never mentions NUMA.

## How a backup of a live subvolume must be restorable

Only if it has: a **read-only snapshot source** (the code sends the snapshot members, never the live
root, and verifies `ro=true` on the far side), **each nested member sent explicitly** (`CACHE_MEMBERS`
+ per-member loop), and **the receipt recorded** (`.complete` written, `sync -f`, then read back and
compared to `COMPLETE_MARKER`). Without all three the copy is just a stream with no identity. This
half **is** documented, in code at `btrfs_cache.rs:1410-1470` and `snapshot_manager.rs:19,205-216`.

## Live state — not deployed here

| check | result |
| --- | --- |
| root filesystem | **ext4** — `/` is `/dev/mapper/3tched-3cz`; `findmnt -t btrfs` shows `/`, `/home`, `/srv/git`, `/opt/op-dbus`, `/mnt` subvols of `/dev/sdb3`, none of them a cache root |
| cache root | `/var/lib/opdbus/cache` — **does not exist** (`/var/lib/opdbus/snowball` also absent) |
| category subvolumes | none (`btrfs subvolume list /` filtered to `cache` is empty) |
| NUMA topology | **one node** — `numactl -H`: 1 node (0), node 0 cpus 0-15, distance table trivial; `/sys/devices/system/node` holds only `node0`. Single-node means the pin is a no-op distinction here |
| process pin | `taskset -pc 17589` → `0-15` (whole mask); `/proc/17589/numa_maps` all `N0=…` — consistent with `numactl --localalloc`, not with a node-narrowed writer |
| binary | the running release `f071b2d934ae-585` contains **neither** `NUMA topology initialized` nor `NUMA-aware Btrfs cache` — it predates the code; `/var/log/op-dbus/op-grpc-bridge-release/current` has no init line |
| env, set but unused | `run:213-215` `OP_DBUS_CACHE_DIR=/var/lib/opdbus/cache`, `OPDBUS_CACHE_PLACEMENT=local`, `OPDBUS_CACHE_MEMORY_POLICY=default`, `OPDBUS_NUMA_POLICY=localalloc`; `:322` preflights `btrfs findmnt numactl taskset`; `:345` `exec numactl --localalloc …` |

Verdicts: the category-subvolume + pin design is `is_current` **0.51** — band, and "leaning current"
is right: source wires it at startup (`mutation_engine.rs:1983-2060`, with a fallback to
`StreamingSnowball` + `warn!` "NUMA-aware Btrfs cache unavailable"), but `live_absent` is **0.26**,
i.e. not exercised here. `what_pins` is unambiguous when the excerpt is exact: **`apply_cpu_affinity_to`
→ `sched_setaffinity` on the writer thread** (choice 1.00 versus `numactl --localalloc` 0.00 — the
wrapper is a separate, process-wide policy, not the cache pin). `send | receive` exists **0.97**; its
backup role **0.66**; the nested-member rule **0.64**. `numa_current` re-asked with the call site:
**0.71**.

## Tier

**Tier 3 (cache / drift) — including a subvolume created to hold a backup.** It is a copy of SHM, and
by the rule copies drift. Tolerated only because **SHM is volatile** — the forcing reason, not a
library — and only while it stays a **faithful, rebuildable mirror of the same content, with no edits
of its own**. Reclassification rule: *same content, disposable, rebuilt by send/receive*. A backup
subvolume that diverges is a defect; detect it by (a) comparing its content against SHM rather than
against its own mtime, (b) a send set that names it **explicitly**, and (c) its receipt
(`.complete` + `ro=true`). Vector and state members are the durable ones; they must be in the send
set, cache categories need not be.

## Layer 3 — recovery by rebuild

Recovery is a rebuild from the JSON representation, not a restore of layer 2. What exists today: a
typed PackageKit plugin with six method declarations over an `org.freedesktop.PackageKit` D-Bus proxy
(`crates/op-plugins/src/state_plugins/packagekit.rs:1-24,677-742`) — install calls are already sealed
and receipted like any other plugin method. A component-graph inventory into Cozo exists
(`crates/op-cozo-store/src/bin/inventory/`, `system_graph_inventory.rs`). `[UNVERIFIED]` the
representation covers *every setting*, that components are addressable as vectors in Qdrant, and that
a whole rebuild is drivable from it end to end — no single artifact describing the system was found,
and `docs/subid-projection-catalog.md:410-411` still marks `packagekit` `packages`/`version` as
**GAP**.

## The exact next step a dev takes to exercise it

1. Create the cache on Btrfs, not ext4: pick a subvolume on `/dev/sdb3` (e.g. `/mnt/@cache`),
   `btrfs subvolume create` the root and a `cache` root under it, then point `OP_DBUS_CACHE_DIR` at
   the `cache` directory. `ensure_subvolume` will refuse anything else.
2. Rebuild `op-grpc-bridge` from a commit whose strings include `NUMA topology detected`; restart and
   read the log for `NUMA topology detected: N nodes` and `durable audit timing, Btrfs cache, and NUMA
   topology initialized`.
3. Confirm the five category subvolumes exist under the cache root with `btrfs subvolume list`,
   and that the writer reported `pinning to CPU <n> on NUMA node <n>` (warn-level, so raise the log
   level for the run).
4. Verify the pin landed where claimed: `taskset -pc <writer tid>` must show exactly that one CPU,
   not `0-15`; `/proc/<pid>/numa_maps` should show `N<node>=…` for the cache file mappings.
5. On a multi-node box, exercise `OPDBUS_CACHE_PLACEMENT=most-memory` (or `round-robin`) and
   `OPDBUS_SNOWBALL_WRITER_CPU` to prove the selection, then `OPDBUS_CACHE_MEMORY_POLICY=preferred:<n>`.
6. Exercise the backup: run the transport to a quadrant host and confirm each of the six members
   arrives `ro=true` with `.complete` read back, then `btrfs receive` one set on a scratch volume and
   diff it against SHM content (step 5 of the tier rule).

`[UNVERIFIED]` steps 2-6 have not been run on this host: single NUMA node, ext4 root, binary without
the code.
