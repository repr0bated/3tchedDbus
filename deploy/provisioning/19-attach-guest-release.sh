#!/bin/bash
# Lay the selected guest release over an unmodified distribution root, as
# read-only mounts of the one received payload. Nothing is copied into the
# root. A new release only changes which payload version the mounts show.
#   GUEST_NATIVE_UUID=... GUEST_ROOT_UUID=... 19-attach-guest-release.sh attach NAME
#   19-attach-guest-release.sh update NAME
#   19-attach-guest-release.sh detach NAME RECEIPT_DIR
# The guest must be stopped. `attach` moves this project's own unit copies out
# of the guest's /etc, where they would hide the release's units, and keeps
# them for `detach`. `update` shows the currently selected release; to go back
# one release, select the previous one with 15-publish-guest-runtime.sh first.
# The mounts and their exact shape are approved in
# crates/op-cozo-store/src/identity_transactions/guest_release.rs.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
unset OP_REPO
. "$(dirname -- "$0")/lib.sh"
need_root
[[ $# -ge 2 && $2 =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$ ]] || fail 'see usage'
verb=$1 name=$2
MOUNTS='release-programs usr/local/libexec/op-dbus /usr/local/libexec/op-dbus
release-ui usr/local/share/op-browser-ui /usr/local/share/op-browser-ui
release-units etc/systemd/system /usr/local/lib/systemd/system
release-zcall usr/local/bin/zcall /usr/local/bin/zcall
release-accept usr/local/bin/op-identity-accept /usr/local/bin/op-identity-accept
release-nextdns usr/bin/nextdns /usr/bin/nextdns'

instance() { incus --force-local query "/1.0/instances/$name?project=default"; }
stopped() { [[ $(instance | jq -r .status) == Stopped ]] || fail 'stop the guest through its service first'; }

release() {
  require_guest_payload
  seed_path "$GUEST_PAYLOAD/rootfs"
  [[ -x $GUEST_PAYLOAD/rootfs/usr/local/libexec/op-dbus/threetched/threetched ]] ||
    fail 'the selected release predates read-only guest mounts'
  while read -r _ below _; do
    seed_path "$GUEST_PAYLOAD/rootfs/$below"
    [[ -e $GUEST_PAYLOAD/rootfs/$below ]] || fail "release lacks $below"
  done <<<"$MOUNTS"
}

# All six mounts change in one request on a stopped guest, so it never starts
# with mounts from two versions.
put_devices() {
  local program=$1 mounts current next
  mounts=$(jq -Rn --arg root "${GUEST_PAYLOAD:-}/rootfs/" '
    [inputs | split(" ") | {key:.[0], value:{type:"disk",source:($root+.[1]),path:.[2],readonly:"true",shift:"true"}}]
    | from_entries' <<<"$MOUNTS")
  current=$(incus --force-local query --raw "/1.0/instances/$name?project=default" | jq -c .metadata)
  next=$(jq -c --argjson mounts "$mounts" "{devices:($program)}" <<<"$current")
  incus --force-local query -X PATCH -d "$next" "/1.0/instances/$name?project=default" >/dev/null
}

# PATCH merges device maps, so removal names each device explicitly.
remove_devices() {
  local device
  while read -r device _; do
    if instance | jq -e --arg device "$device" '.devices[$device]!=null' >/dev/null; then
      incus --force-local config device remove "$name" "$device" >/dev/null
    fi
  done <<<"$MOUNTS"
}

shown() {
  instance | jq -e --arg root "$GUEST_PAYLOAD/rootfs/" '
    [.devices|to_entries[]|select(.key|startswith("release-"))] as $all
    | ($all|length)==6 and all($all[]; .value.source|startswith($root))' >/dev/null ||
    fail 'release mounts differ after the change'
}

case $verb in
attach)
  [[ $# == 2 ]] || fail 'see usage'
  release
  stopped_guest_root "$name"
  units=$R/etc/systemd/system
  seed_path "$units"
  receipt=/var/lib/opdbus-release/guest-release-$name-$(date -u +%Y%m%dT%H%M%SZ)
  mkdir -m 0700 -- "$receipt" "$receipt/units"
  # Files this release supplies. The control plane keeps its own disabled
  # tunnel door unit: it is an instance choice, not a release file.
  (cd "$GUEST_PAYLOAD/rootfs/etc/systemd/system" && find . -type f -printf '%P\n') |
    grep -vxF op-tunnel-door.service | sort >"$receipt/release-units"
  while read -r unit; do
    seed_path "$units/$unit"
    if [[ -e $units/$unit ]]; then printf '%s\n' "$unit"; fi
  done <"$receipt/release-units" >"$receipt/moved"
  tar -C "$units" --numeric-owner -cpf "$receipt/units.tar" -T "$receipt/moved"
  tar -C "$receipt/units" -xpf "$receipt/units.tar"
  while read -r unit; do cmp -s -- "$units/$unit" "$receipt/units/$unit" || fail 'unit backup differs'; done <"$receipt/moved"
  sync -f "$receipt"
  while read -r unit; do rm -- "$units/$unit"; done <"$receipt/moved"
  # The desktop projection belongs only to guests with a desktop session.
  if [[ ! -e $R/etc/pam.d/desktop-workspace && ! -e $units/native-3tchedfs.service ]]; then
    ln -s /dev/null "$units/native-3tchedfs.service"
    : >"$receipt/masked-native"
  fi
  put_devices '.devices + $mounts'
  shown
  sync -f "$units"
  printf 'attached release %s to %s; undo with: %s detach %s %s\n' "$GUEST_PAYLOAD" "$name" "$0" "$name" "$receipt"
  ;;
update)
  [[ $# == 2 ]] || fail 'see usage'
  release
  stopped
  instance | jq -e '[.devices|keys[]|select(startswith("release-"))]|length==6' >/dev/null || fail 'attach the release first'
  put_devices '.devices + $mounts'
  shown
  printf '%s now shows release %s\n' "$name" "$GUEST_PAYLOAD"
  ;;
detach)
  [[ $# == 3 && $3 =~ ^/var/lib/opdbus-release/guest-release-$name-[0-9TZ]+$ && -f $3/units.tar ]] || fail 'see usage'
  stopped_volume=$POOL_DIR/containers/$name/rootfs/etc/systemd/system
  require_guest_pool
  seed_path "$stopped_volume"
  stopped
  if [[ -e $3/masked-native && -L $stopped_volume/native-3tchedfs.service ]]; then rm -- "$stopped_volume/native-3tchedfs.service"; fi
  tar -C "$stopped_volume" --numeric-owner -xpf "$3/units.tar"
  remove_devices
  sync -f "$stopped_volume"
  printf 'detached the release from %s; its own copies are in use again\n' "$name"
  ;;
*) fail 'see usage' ;;
esac
