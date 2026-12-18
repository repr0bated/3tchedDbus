#!/bin/sh
# Migrate only the managed FUSE transport of an existing STOPPED guest.
#   GUEST_NATIVE_UUID=... GUEST_ROOT_UUID=... 37-browser-receiver.sh <NAME>
# Backups and digests stay in a private operator directory on the guest pool.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset OP_REPO
. "$(dirname -- "$0")/lib.sh"; need_root
[ "$#" = 1 ] || fail 'expected one stopped guest; UI settings and assets must already exist'
N=$1
stopped_guest_root "$N"
offline_guest_layout
offline_guest_clients plan
require_guest_transport
stopped_guest_root "$N"
refresh_guest_transport
echo "  existing guest FUSE transport refreshed; doors, mount paths and settings unchanged"
