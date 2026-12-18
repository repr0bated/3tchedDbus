#!/bin/sh
# Migrate only the managed FUSE transport of an existing STOPPED guest.
#   GUEST_NATIVE_UUID=... GUEST_ROOT_UUID=... 37-browser-receiver.sh <NAME>
# Every replaced file is kept beside the new one as <file>.pre-<stamp>.
. "$(dirname -- "$0")/lib.sh"; need_root
[ "$#" = 1 ] || fail 'expected one stopped guest; UI settings and assets must already exist'
N=$1
stopped_guest_root "$N"
offline_guest_layout
action=plan
offline_guest_clients
stopped_guest_root "$N"
action=refresh
offline_guest_clients
action=apply
offline_guest_clients
echo "  existing guest FUSE transport refreshed; doors, mount paths and settings unchanged"
