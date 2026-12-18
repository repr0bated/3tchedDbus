#!/bin/sh
# Prepare the mounted browser_carrier guest UI on a STOPPED identity root.
#   GUEST_NATIVE_UUID=... GUEST_ROOT_UUID=... 37-browser-receiver.sh <NAME> [UI_ASSETS_DIR]
# Every replaced file is kept beside the new one as <file>.pre-<stamp>.
. "$(dirname -- "$0")/lib.sh"; need_root
N=${1:?container}; ASSETS=${2:-}
stopped_guest_root "$N"
units=$R/etc/systemd/system
for dir in "$R/etc/op-dbus" "$units" "$units/multi-user.target.wants"; do
  [ "$(realpath -e "$dir")" = "$dir" ] || fail "unsafe or absent guest directory"
done
for dir in "$R/etc/op-dbus/env" "$units/sockets.target.wants" "$R/usr/local/libexec/op-dbus" \
           "$R/usr/local/share/op-browser-ui"; do
  [ "$(realpath -m "$dir")" = "$dir" ] || fail "unsafe guest directory"
done


# The guest's door-tls-init owns the certificate and private key.
for name in OP_UI_LISTEN OP_UI_TLS_CERT_FILE OP_UI_TLS_KEY_FILE CHAT_UI_DIR; do
  file=$R/etc/op-dbus/env/$name
  [ ! -L "$file" ] || fail "unsafe guest setting $name"
  guest_backup "$file"
done
write_guest_bridge_settings "$R" "$guest_uid" "$guest_gid"
if [ ! -d "$R/usr/local/share/op-browser-ui" ]; then
  [ -n "$ASSETS" ] && [ -f "$ASSETS/index.html" ] || fail "$N has no UI assets; pass UI_ASSETS_DIR"
  [ -z "$(find "$ASSETS" ! -type d ! -type f -print -quit)" ] || fail 'unsafe UI assets'
  install -d -o "$guest_uid" -g "$guest_gid" -m 0755 "$R/usr/local/share/op-browser-ui"
  cp -a "$ASSETS/." "$R/usr/local/share/op-browser-ui/"
  chown -R "$guest_uid:$guest_gid" "$R/usr/local/share/op-browser-ui"
  echo "  UI assets installed"
fi
# No second receiver, socket or idle placeholder. The guest door owns TLS.
for old in "$units/multi-user.target.wants/op-browser-receiver.service" \
           "$units/sockets.target.wants/opdbus-shared-lungs.socket" \
           "$units/opdbus-shared-lungs.socket" "$units/op-browser-receiver.service" \
           "$R/usr/local/libexec/op-dbus/browser-receiver-run"; do
  if [ -e "$old" ] || [ -L "$old" ]; then
    guest_backup "$old"
    rm -- "$old"
  fi
done
# Keep the boot clients and the guest-ui invocation in sync. The first
# mount service yields to an existing native projection.
seed=$REPO/deploy/seed/rootfs/etc
for rel in systemd/system/3tchedfs.service systemd/system/threetchedfs.service \
           systemd/system/3tchedfs.service.d/10-fuse-first.conf \
           systemd/system/threetchedfs.service.d/10-fuse-first.conf \
           systemd/system/op-grpc-bridge.service tmpfiles.d/opdbus-runtime.conf \
           tmpfiles.d/opdbus-sockets.conf; do
  dst=$R/etc/$rel
  [ "$(realpath -m "$dst")" = "$dst" ] || fail "unsafe guest service destination: $rel"
  guest_backup "$dst"
  if [ ! -d "${dst%/*}" ]; then
    install -d -o "$guest_uid" -g "$guest_gid" -m 0755 "${dst%/*}"
  fi
  install -o "$guest_uid" -g "$guest_gid" -m 0644 "$seed/$rel" "$dst"
done
for unit in 3tchedfs threetchedfs op-grpc-bridge; do
  link=$units/multi-user.target.wants/$unit.service
  guest_backup "$link"
  ln -sfnT "../$unit.service" "$link"
  chown -h "$guest_uid:$guest_gid" "$link"
done
echo "  guest-ui configured on 127.0.0.1:8443 and mounted browser_carrier"
