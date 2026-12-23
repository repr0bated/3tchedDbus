# Isolated CBLK recovery storage pools

The recovery services intentionally serve only new, independently initialized
Cozo/RocksDB stores on ext4. They never stop Incus or LXD, access an existing
device's backing database, format a device on service startup, or activate a
container. A service starts its pinned ublk daemon, waits for the locally
verified filesystem UUID, and mounts only that UUID. Before starting a
replacement, unmount the dependent mounts of that device and its verified
top-level mount.

| Purpose | Service | Device | Backing DB | Mount | Volume pool |
|---|---|---|---|---|---|
| Incus | cozo-ublk-recovery | /dev/ublkb5 | /var/lib/op-dbus/ublk-recovery | /mnt/cozo-btrfs-recovery | 3tched-recovery-pool |
| LXD | cozo-ublk-recovery-subsidiary | /dev/ublkb6 | /var/lib/op-dbus/ublk-recovery-subsidiary | /mnt/cozo-btrfs-recovery-subsidiary | lxd-recovery-pool |

The installed `ublk-block-store init` registers the 500 GiB sparse
`pool-default-persist` device for a **new, absent** backing path. Inspect the
initial device and zero block/tombstone counts and generated RocksDB OPTIONS
before starting the new service: every compression setting must be
`kNoCompression`. The pinned daemon uses independent 64 KiB CBLK envelopes,
CRC32C, 4 KiB logical sectors, four queues and 256 MiB write-back cache.
The CBLK payload is compressed once at the block layer; RocksDB and
Btrfs transparent compression must not be enabled for it. Logical capacity is
not reserved physical free space: both new sparse stores share the ext4
backing and must be capacity-monitored.

## Provisioning and validation

1. Check the new backing path, device ID, mount and pool name do not exist
   or belong to any existing workload. Never initialize an existing database.
2. Initialize the new backing DB using the current installed, matching
   `ublk-block-store init`, pointing only at that new path.
3. Install the service and log/check files in runit. Verify the exact live
   daemon backing path, device ID and size, and a wholly blank block device.
4. Only with explicit provisioning authority, format that verified new device
   using `mkfs.btrfs -K` with a **new unique UUID**. Never use force or
   whole-device discard. Place the matching UUID in the service directory
   as root-owned `fs.uuid` (mode 0600); the service verifies before mounting.
5. Create a dedicated subvolume and register the matching Incus or LXD Btrfs
   storage pool. Supply stdin from /dev/null for noninteractive registration
   and verify the pool has no volumes. Do not attach or move existing identities.
6. Independently verify stored CBLK record magic, header lengths, device/chunk
   indexes, CRC and compression flags; verify the storage options and mount.
   A full raw recovery test must reconstruct an independent sparse image,
   check it read-only without mounting a duplicate Btrfs UUID, and compare
   content with the original.

## Scope

This provisions recoverable block-device storage. CBLK includes frame schema
identity on every chunk, and currently inlines the schema description on the
first and every 256th write. It is **not** the separate logical Cozo cell blob
format. Btrfs send/receive transports filesystem operations; an independent
logical per-cell recovery format must be validated before converting live
relational stores. A clean target pool does not by itself migrate any data.

Persist the machine's actual UUIDs and checkpoint inventory in a private
recovery manifest. Never copy the live `fs.uuid` marker to a different device
or register duplicate Btrfs UUIDs. Record static seed send streams and exact
received UUIDs; live identities require a later coordinated write fence.
