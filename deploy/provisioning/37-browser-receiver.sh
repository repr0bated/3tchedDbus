#!/bin/sh
# Refresh both FUSE clients behind an existing STOPPED systemd guest UI.
#   GUEST_NATIVE_UUID=... GUEST_ROOT_UUID=... 37-browser-receiver.sh <NAME>
# Every replaced file is kept beside the new one as <file>.pre-<stamp>.
. "$(dirname -- "$0")/lib.sh"; need_root
[ "$#" = 1 ] || fail 'expected one stopped guest; UI settings and assets must already exist'
N=$1
stopped_guest_root "$N"
offline_guest_layout
units=$R/etc/systemd/system
[ "$(realpath -m "$units/sockets.target.wants")" = "$units/sockets.target.wants" ] ||
  fail 'unsafe guest sockets directory'
# Retire only the superseded socket and receiver. Never replace the UI door.
for old in "$units/multi-user.target.wants/op-browser-receiver.service" \
           "$units/sockets.target.wants/opdbus-shared-lungs.socket" \
           "$units/opdbus-shared-lungs.socket" "$units/op-browser-receiver.service" \
           "$R/usr/local/libexec/op-dbus/browser-receiver-run"; do
  if [ -e "$old" ] || [ -L "$old" ]; then
    guest_backup "$old"
    rm -- "$old"
  fi
done
# Replace the existing units in place, including the single legacy second
# mount at threetchedFS. Never enable another unit or add an fstab entry.
seed=$REPO/deploy/seed/rootfs/etc
for rel in systemd/system/3tchedfs.service systemd/system/threetchedfs.service \
           systemd/system/3tchedfs.service.d/10-fuse-first.conf \
           systemd/system/threetchedfs.service.d/10-fuse-first.conf \
           tmpfiles.d/opdbus-runtime.conf \
           tmpfiles.d/opdbus-sockets.conf; do
  dst=$R/etc/$rel
  [ "$(realpath -m "$dst")" = "$dst" ] || fail "unsafe guest service destination: $rel"
  guest_backup "$dst"
  if [ ! -d "${dst%/*}" ]; then
    install -d -o "$guest_uid" -g "$guest_gid" -m 0755 "${dst%/*}"
  fi
  install -o "$guest_uid" -g "$guest_gid" -m 0644 "$seed/$rel" "$dst"
done
# The only permitted UI unit edit is an already-validated readiness path.
door=$units/op-grpc-bridge.service
if grep -qF /run/mounts/threetchedFS "$door"; then
  guest_backup "$door"
  staged=$(mktemp "$door.XXXXXX")
  sed 's|/run/mounts/threetchedFS$|/run/mounts/threetched|' "$door" >"$staged"
  chown --reference="$door" "$staged"
  chmod --reference="$door" "$staged"
  mv -T "$staged" "$door"
fi
echo "  guest FUSE units refreshed; existing guest-ui and TLS settings unchanged"
