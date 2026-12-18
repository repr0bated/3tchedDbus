#!/bin/bash
# Add the guest layer only to a new writable runit seed from step 10.
# Golden imports and retained snapshots have their own immutable owners.
set -euo pipefail
. "$(dirname -- "$0")/lib.sh"; need_root
. "$HERE/runit-seed.sh"
[[ $SEED_NAME =~ ^@[A-Za-z0-9][A-Za-z0-9-]*$ && $SEED_NAME != @seed && $SEED_NAME != @golden-* &&
   ! -e $SEED_DIR/golden-provenance.json ]] || fail 'select a new, non-Golden writable seed'
require_guest_release
TOOLCHAIN=0; [ "${1:-}" = --toolchain ] && TOOLCHAIN=1
R=$SEED_DIR/rootfs
[ -d "$R" ] || fail "no seed rootfs at $R (run 10-seed-acquire.sh)"
case $(readlink "$R/sbin/init" 2>/dev/null) in *runit*) ;; *) fail "$SEED_NAME is not a runit seed";; esac
seed_path "$R/proc"
if mountpoint -q "$R/proc"; then fail 'seed /proc is already mounted'; fi
seed_uuid=$(seed_uuid_of "$SEED_DIR")
require_unused_seed "$SEED_DIR" "$seed_uuid"
BK=$POOL_DIR/images/$SEED_NAME.pre-overlay-$STAMP
btrfs subvolume snapshot -r "$SEED_DIR" "$BK" >/dev/null; log "backup snapshot $BK"
# Restore the image resolver and unmount only our own /proc on failure.
t=$(mktemp -d)
cleanup() {
  if mountpoint -q "$R/proc"; then umount "$R/proc"; fi
  if [[ -e $t/resolv.saved || -L $t/resolv.saved ]]; then
    rm -f "$R/etc/resolv.conf"; cp -a "$t/resolv.saved" "$R/etc/resolv.conf"
  fi
  rm -rf "$t"
}
trap cleanup EXIT
# Base packages the run scripts use.
missing=
for p in ip:iproute2 openssl:openssl fusermount3:fuse3 mountpoint:util-linux svlogd:runit curl:curl; do
  chroot "$R" sh -c "command -v ${p%%:*}" >/dev/null 2>&1 || missing="$missing ${p#*:}"
done
pkgs=$missing
[ $TOOLCHAIN = 1 ] && pkgs="$pkgs build-essential pkg-config protobuf-compiler libprotobuf-dev libssl-dev clang cmake git"
if [ -n "$(echo $pkgs)" ]; then
  log "installing in seed chroot:$pkgs"
  cp -a "$R/etc/resolv.conf" "$t/resolv.saved" 2>/dev/null || true
  rm -f "$R/etc/resolv.conf"; cp -L /etc/resolv.conf "$R/etc/resolv.conf"
  mount -t proc proc "$R/proc"
  rc=0; chroot "$R" sh -c "export DEBIAN_FRONTEND=noninteractive; apt-get update -q && apt-get install -y -q --no-install-recommends $pkgs" || rc=$?
  umount "$R/proc"; rm -f "$R/etc/resolv.conf"
  [ -e "$t/resolv.saved" ] || [ -L "$t/resolv.saved" ] && cp -a "$t/resolv.saved" "$R/etc/resolv.conf"
  rm -f "$t/resolv.saved" # restored; the EXIT cleanup must not write into the sealed seed
  [ $rc = 0 ] || fail "apt in chroot failed"
fi
if [ $TOOLCHAIN = 1 ] && [ ! -x "$R/root/.cargo/bin/cargo" ]; then
  chroot "$R" sh -c 'curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal' || fail "rustup in chroot failed"
fi
# Install only after the package chroot is done with its temporary resolver.
install_runit_seed
verify_runit_seed
require_unused_seed "$SEED_DIR" "$seed_uuid" "$BK"
btrfs property set -ts "$SEED_DIR" ro true
log "seed $SEED_NAME sealed read-only; rollback: $BK"
