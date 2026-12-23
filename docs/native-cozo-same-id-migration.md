# Native schema-bearing Cozo migration and same-ID storage cutover

## Verified preflight (2026-12-23)

- Native store implementation: `4b96266c`; repository ignore rule omitted
  seven vendored storage modules, corrected in `7563a236`.
- Offline migration command: `e43b9307`. Synthetic catalog test passed one
  exact named test. The command copies native catalog and derived-index
  records exactly, transforms authoritative typed rows into CELLBL02 frames
  before writing the new store, then closes, reopens and compares all keys,
  catalog records, derived records and verified typed cell encodings. It
  rejects legacy target reuse and incompatible or unrecognized rows.
- Real read-only source snapshot rehearsals (not live cutover): Gnoppix
  memory database 49 relations, 210 rows, 2,091 cells verified; pool-wide
  identity store 49 relations, 11,079 rows, 36,311 cells, 51 catalog records.
  The latter took about 87 seconds, 3.7 MiB old and 160 MiB new on ext4;
  actual chunk-backed disk use/latency is not established by this test.
  Header repetition is intentional for independent recovery.
- Same-volume incremental transport (`6b58e1d2`) verified using a received
  original Ubuntu seed and a disposable changed snapshot: 546-byte raw
  stream, 873-byte single blob with parent UUID, exact receive UUID, marker
  and OS-release hash. V2 full stream verification remains compatible.
- Subsidiary staged two cached images and its unattached custom volume with
  verified separate transport blobs. Canonical names under the new
  `lxd-pool` are exact writable/read-only reflink snapshots of verified
  receives. The source custom volume compared byte-for-byte and metadata
  via checksum dry run; packet data and previous backing were retained.
- The attempted live device 4 replacement failed because the kernel stale
  ublk control operation hung. No filesystem UUID was reused or modified.
  The source backing was preserved; LXD had no running instances and
  remains stopped pending reboot. Do not force module unload while other
  ublk devices are mounted. Existing fstab has no ublk entries.

## Planned cutover, not yet executed

1. Complete collection and pause contextual Voyage safely, per operator.
   Cozo/Qdrant compliance data reside on host ext4, not either ublk pool.
2. Receive all static seeds, including read-only mounted golden live slot.
   Their verified received UUIDs supply the parents for incremental root
   streams. Keep source seeds and existing filesystems unchanged.
3. Finish compatible bridge build; quiesce the selected identities and
   bridge, retain old Incus/LXD config and old backing stores. Convert
   fresh offline Cozo copies on ext4 before placement, not the live stores.
   Selected roots and sleds are independent transport blobs; preserve
   ownership/identity payloads. Preserve global identity catalog without
   treating records for excluded old identities as active volume copies.
4. Verify all staged volumes and stop the device servers cleanly; make
   the new backing stores take canonical device IDs 3 and 4 and existing
   mount/pool paths on the next owner-initiated reboot. Preserve distinct
   FS UUIDs and old service configuration; disable only the provisional
   recovery daemons to prevent simultaneous access. Do not reboot while
   collection or staging is still active. The owner initiates reboot.
5. Verify actual mount UUIDs, registered volume reads, selected identity
   boot, bridge readiness and private store access. No compliance
   enforcement or restoration guarantee follows only from these tests.
   Keep original backing stores intact for rollback. No unverified
   zero-copy or batch-dispatch driver change in this migration.

Snapshots here are temporary Btrfs transport artifacts, not an asserted
backup system. Retain verified blobs until acceptance; do not delete old
source volumes. No per-identity memory vectorization is part of this task.
