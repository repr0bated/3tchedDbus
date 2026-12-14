#!/bin/sh
# Make a Gnoppix identity seed in the shared pool: the Gnoppix 26 OS
# underneath, the same 3tched guest layer as the pinned Ubuntu user seed on top,
# sealed read-only. A new seed beside the others; never touches an existing
# seed, a container or an identity volume.
#
#   make-gnoppix-seed.sh ROOTFS [SEED_NAME]
# ROOTFS     headless Gnoppix root, from deploy/lxd/prepare-gnoppix-template.sh
#            (<workdir>/img/rootfs). Copied, never modified.
# SEED_NAME  images/<name> on the pool (default @gnoppix-26-<YYYYMMDD>)
#
# The guest layer follows deploy/seed/ubuntu-seeds-adjust.sh: unit and config
# files from git HEAD of deploy/seed/rootfs, binaries byte-identical with the
# pinned user seed (OP_GUEST_SEED, default @ubuntu-user-20261201b, HANDOFF),
# the same op units enabled. Then 30-provision-container.sh with
# SEED_NAME=<name> takes a writable leaf from it, as for any seed.
set -eu
REPO=$(cd "$(dirname -- "$0")/../.." && pwd)
P=/var/lib/incus/storage-pools/${OP_CONTAINER_POOL:-3tched-pool}/images
SRC=${1:?usage: $0 ROOTFS [SEED_NAME]}
NAME=${2:-@gnoppix-26-$(date +%Y%m%d)}
PIN=${OP_GUEST_SEED:-@ubuntu-user-20261201b}
D=$P/$NAME; R=$D/rootfs; G=$P/$PIN/rootfs
log() { echo "[$(date +%H:%M:%S)] $*"; }
fail() { echo "gnoppix-seed: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root"
[ -d "$SRC/etc" ] || fail "$SRC is not a root filesystem"
. "$SRC/etc/os-release"; [ "$ID" = gnoppix ] || fail "$SRC is $ID, not gnoppix"
[ -e "$D" ] && fail "$D exists; pick another name"
[ "$(btrfs property get -ts "$P/$PIN" ro | cut -d= -f2)" = true ] || fail "guest seed $PIN is not sealed"
# glibc: the host-built guest binaries need it (provisioning README)
need=$(objdump -T "$G/usr/local/libexec/op-dbus/bin/op-grpc-bridge" | grep -o 'GLIBC_2\.[0-9]*' | sort -t. -k2 -n | tail -n1)
have=$(strings "$SRC/lib/x86_64-linux-gnu/libc.so.6" | grep -o 'GLIBC_2\.[0-9]*' | sort -t. -k2 -n | tail -n1)
[ "${need#GLIBC_2.}" -le "${have#GLIBC_2.}" ] || fail "Gnoppix libc $have is older than the bridge needs ($need)"
log "Gnoppix $VERSION_ID, libc $have (bridge needs $need)"

btrfs subvolume create "$D" >/dev/null
trap 'echo "gnoppix-seed: failed; $D left writable for inspection" >&2' EXIT
cp -a --reflink=auto "$SRC" "$R"
log "rootfs copied into $D"

# 1. topology files from git HEAD (deploy/seed/rootfs)
git -C "$REPO" ls-files -s deploy/seed/rootfs | while read -r mode _ _ path; do
  dst=$R/${path#deploy/seed/rootfs/}
  install -d -m 0755 "$(dirname "$dst")"
  tmp=$(mktemp); git -C "$REPO" show "HEAD:$path" >"$tmp"
  install -m "${mode#100}" "$tmp" "$dst"; rm -f "$tmp"
done
install -m 0755 "$REPO/deploy/provisioning/runit/op-tunnel-door/run" "$R/usr/local/libexec/op-dbus/tunnel-door-run"
log "seed topology files from $(git -C "$REPO" rev-parse --short HEAD)"

# 2. guest binaries, byte-identical with the pinned seed
for f in usr/local/libexec/op-dbus/bin/3tched-fs usr/local/libexec/op-dbus/bin/op-grpc-bridge \
         usr/local/libexec/op-dbus/bin/op-tunnel-door usr/local/bin/op-identity-accept \
         usr/local/bin/zcall usr/share/bash-completion/completions/zcall usr/bin/nextdns; do
  [ -e "$G/$f" ] || fail "$PIN lacks $f"
  install -d -m 0755 "$(dirname "$R/$f")"; rm -f "$R/$f"; cp -a "$G/$f" "$R/$f"
  log "bin /$f $(sha256sum "$R/$f" | cut -c1-16)"
done
[ -d "$G/usr/local/libexec/op-dbus/helpers" ] && cp -a "$G/usr/local/libexec/op-dbus/helpers" "$R/usr/local/libexec/op-dbus/"
cp -a "$G/etc/op-dbus/bridge.env" "$R/etc/op-dbus/bridge.env"

# 3. the same op units as the pinned seed; nothing else of ours
W=$R/etc/systemd/system/multi-user.target.wants; install -d -m 0755 "$W"
for u in 3tchedfs threetchedfs opdbus-lo door-tls-init op-grpc-bridge op-tunnel-door nextdns; do
  [ -e "$R/etc/systemd/system/$u.service" ] || fail "unit $u.service missing"
  ln -sfn "/etc/systemd/system/$u.service" "$W/$u.service"
done
log "enabled the seven op units"
install -m 0644 "$REPO/deploy/config/profile.d/op-dbus-env.sh" "$R/etc/profile.d/op-dbus-env.sh"
install -d -m 0755 "$R/etc/op-dbus/env"
printf '%s\n' 'localhost,127.0.0.1,::1,10.0.0.2' >"$R/etc/op-dbus/env/no-proxy"
printf '%s\n' '/etc/ssl/certs/ca-certificates.crt' >"$R/etc/op-dbus/env/ssl-cert-file"
rm -f "$R/etc/op-dbus/env/http-proxy" "$R/etc/op-dbus/env/https-proxy"

# 4. container base, as the user seed
ln -sfn /lib/systemd/system/multi-user.target "$R/etc/systemd/system/default.target"
rm -f "$R/etc/initrd-release"; : >"$R/etc/hostname"
grep -E '^tmpfs[[:space:]]+/tmp[[:space:]]' "$R/etc/fstab" >"$R/etc/fstab.new" 2>/dev/null || :
mv "$R/etc/fstab.new" "$R/etc/fstab"
awk -F: 'length($2)>3{print "password set: "$1; b=1}END{exit b}' "$R/etc/shadow" || fail "a password is set in the root"
cat >"$D/metadata.yaml" <<M
architecture: x86_64
creation_date: $(date +%s)
properties:
  description: op-dbus identity seed ($NAME, Gnoppix $VERSION_ID, guest layer from $PIN)
  os: gnoppix
  release: "$VERSION_ID"
M

# 5. seal
btrfs property set -ts "$D" ro true
trap - EXIT
echo "$D ro=$(btrfs property get -ts "$D" ro | cut -d= -f2) uuid=$(btrfs subvolume show "$D" | awk '/^[[:space:]]*UUID:/{print $2}')"
log "done"
