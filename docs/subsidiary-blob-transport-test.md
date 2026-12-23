# Actual subsidiary image conversion and LXD readback

2026-12-23 01:30 ET, on antix1. This test was the filesystem-transport
half of the recovery architecture, not logical per-cell Cozo conversion.

* Existing read-only LXD cached image:
  `7319fa8d28de39945f689b3979a7a244d462d56ffb31857ade580bd4a804315e`
  (Btrfs UUID `84946bb7-de72-3e49-9e2d-ab589c14b233`).
* `scripts/recovery-btrfs-blobs.sh pack SOURCE NEW_EXT4_BUNDLE` represented
  its 142,199,137-byte Btrfs send stream as 34 independently described
  compressed transport frames of at most 4 MiB raw each. These are not
  logical Cozo cells, nor the underlying 64 KiB device chunks.
* `scripts/recovery-btrfs-blobs.sh verify BUNDLE NEW_EXT4_STREAM`
  verified frame and stream integrity before any receive on the new pool.
  The reassembled stream SHA-256 was
  `9c9bfbc6662c648db1daf36b207d228e1a04da9dc206225dfbb63c7cad18e506`.
  Pack independently byte-compared against the source send stream.
* Received into an isolated scratch subvolume on the new subsidiary
  `/dev/ublkb6` Btrfs pool with matching received UUID and readonly state;
  source and received metadata matched.
* Created a disposable writable snapshot of the recovered image, added
  a unique marker solely to the test copy, and imported the directory
  into LXD. LXD initialized a stopped, no-profile/no-network test instance
  on `lxd-recovery-pool`. The original OS files and unique marker were
  read via `lxc file pull` and compared byte-for-byte. The marker
  demonstrates that this was the recovered image, not a cached original.
* Test-only instance/image/scratch subvolumes removed afterward; original
  untouched and new pool again had zero registered volumes. Verified
  converted bundle retained on ordinary ext4 for repeat recovery.

Neither source image contained a discovered native Cozo database marker.
Do not infer from image readback that an arbitrary live Cozo datastore
has been converted to canonical per-cell blobs. The separate
`cozo-cell-blobs` converter and native Cozo integration test cover
the logical cell recovery path. Production identities and seeds still
require complete coverage, verified conversion and recovery, and
quiesced cutover after vectorization.

