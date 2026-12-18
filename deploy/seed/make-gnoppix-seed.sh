#!/bin/bash
# Compose a NEW user image from the approved, never-booted Gnoppix 26 base.
# No Incus instance, identity volume, retained image or host service is edited.
# See deploy/seed/README.md for the independent source and release pins.
set -euo pipefail
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
REPO=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
. "$REPO/deploy/provisioning/lib.sh"
need_root
[[ $# == 2 && $2 =~ ^@gnoppix-26-[A-Za-z0-9-]{1,60}$ ]] || fail 'expected approved base ROOTFS and new @gnoppix-26-NAME'
[[ $POOL == 3tched-pool && -z ${OP_GUEST_SEED:-} && $(findmnt -rn -M "$POOL_DIR" -o UUID) == b6a13d79-ed2d-4057-8d0c-252fb7947f94 ]] || fail 'expected the native pool without a secondary guest layer'
src=$1
base=${src%/rootfs}
seed=$POOL_DIR/images/$2
seed_path "$src"
seed_path "$seed"
[[ -d $src && ! -e $seed && $src == "$base/rootfs" ]] || fail 'expected a canonical source rootfs and a fresh destination'
if [[ ${base%/*} == "$POOL_DIR/images" && ${base##*/} =~ ^@gnoppix-26-[0-9]+$ ]]; then
  : "${GNOPPIX_BASE_UUID:?approved clean image UUID required}" "${GNOPPIX_BASE_GENERATION:?approved clean image generation required}"
  [[ $(findmnt -rn -T "$src" -o TARGET) == "$POOL_DIR" && $(btrfs property get -ts "$base" ro) == ro=true ]] || fail 'expected an immutable image on the native pool'
  info=$(btrfs subvolume show "$base")
  [[ $(awk '$1=="UUID:" {print $2}' <<<"$info") == "$GNOPPIX_BASE_UUID" &&
     $(awk '$1=="Generation:" {print $2}' <<<"$info") == "$GNOPPIX_BASE_GENERATION" &&
     $(awk '$1=="Parent" && $2=="UUID:" {print $3}' <<<"$info") == - &&
     -z $(btrfs subvolume list -o "$base") ]] || fail 'not the approved standalone Gnoppix image'
  for entry in "$base"/* "$base"/.[!.]* "$base"/..?*; do
    [[ -e $entry || -L $entry ]] || continue
    [[ $entry == "$src" || $entry == "$base/metadata.yaml" ]] || fail 'unexpected image wrapper'
  done
else
  # The other accepted input is an unbooted, exclusive workspace produced
  # by prepare-gnoppix-template.sh, never an instance, retained image or home.
  work=${base%/img}
  [[ $base == "$work/img" && $work != /var/lib/incus/* && $work != /var/lib/lxd/* && $work != /home/* &&
     ${GNOPPIX_ISO_SHA256:-} =~ ^[0-9a-f]{64}$ && ${GNOPPIX_TEMPLATE_SHA256:-} =~ ^[0-9a-f]{64}$ ]] ||
    fail 'expected a pinned clean image or authorized headless preparation'
  for file in "$work/iso.sha256" "$work/image.receipt" "$src/usr/local/libexec/op-dbus/template-build-receipt.json"; do
    seed_path "$file"
    [[ -f $file && $(stat -c %u:%a "$file") =~ ^0:[0-7][0145][0145]$ ]] || fail 'untrusted preparation evidence'
  done
  dir=$src
  while [[ $dir != / ]]; do
    [[ $(stat -c %u:%a "$dir") =~ ^0:[0-7][0145][0145]$ ]] || fail 'unprotected workspace'
    dir=$(dirname -- "$dir")
  done
  [[ $(awk 'NR==1 {print $1}' "$work/iso.sha256") == "$GNOPPIX_ISO_SHA256" &&
     $(sha256sum <"$src/usr/local/libexec/op-dbus/template-build-receipt.json") == "$GNOPPIX_TEMPLATE_SHA256  -" ]] &&
    grep -qx 'phase=image_prepared' "$work/image.receipt" || fail 'template preparation evidence differs'
fi
findmnt -rn -o TARGET | awk -v p="$base" '$0==p || index($0,p"/")==1 {bad=1} END {exit bad}' || fail 'mounted source subtree'
for rel in metadata.yaml rootfs/usr/lib/os-release rootfs/etc/shadow rootfs/etc/hostname rootfs/etc/machine-id rootfs/etc/fstab; do
  seed_path "$base/$rel"
  [[ -f $base/$rel && $(stat -c %u:%h "$base/$rel") == 0:1 ]] || fail 'unsafe distro metadata'
done
# /etc/os-release is authoritative. Gnoppix 26 retains an older vendor
# VERSION_ID in /usr/lib/os-release. Never source either guest file.
os=$src/usr/lib/os-release
grep -qx 'ID=gnoppix' "$os" || fail 'expected Gnoppix vendor base'
if [[ -L $src/etc/os-release ]]; then
  [[ $(readlink "$src/etc/os-release") == ../usr/lib/os-release ]] || fail 'unsafe distro metadata link'
elif [[ -e $src/etc/os-release ]]; then
  os=$src/etc/os-release
  [[ -f $os && $(stat -c %u:%h "$os") == 0:1 ]] || fail 'unsafe distro metadata'
fi
grep -qx 'ID=gnoppix' "$os" && grep -Eq '^VERSION_ID="?26([.][0-9]+)*"?$' "$os" || fail 'expected Gnoppix 26'
[[ ! -s $src/etc/hostname && ! -s $src/etc/machine-id ]] || fail 'booted image refused'
awk -F: 'length($2)>3 {exit 1}' "$src/etc/shadow" || fail 'distro contains an enabled password'
awk '!/^[[:space:]]*#/ && NF && ($2=="/run" || $2 ~ /^\/run\// || $3 ~ /^fuse/) {exit 1}' "$src/etc/fstab" || fail 'competing guest runtime mount'
for rel in agent/user etc/op-dbus/secrets var/lib/op-dbus var/lib/opdbus root/.ssh etc/wireguard etc/NetworkManager/system-connections var/lib/NetworkManager; do
  seed_path "$src/$rel"
  [[ ! -e $src/$rel || ( -d $src/$rel && -z $(find "$src/$rel" -mindepth 1 -print -quit) ) ]] || fail 'image contains identity, runtime or network state'
done
seed_path "$src/etc/ssh"
[[ -z $(find "$src" -xdev \( -name 'ssh_host_*_key*' -o -name sealed_id -o -name issued_identity.iid1 -o -name identity_sled.json -o -name door.key -o -name .ssh -type l -o -type s \) -print -quit) ]] || fail 'personalized image or runtime socket refused'
for rel in usr/lib/systemd/systemd usr/lib/systemd/system/dbus.service usr/lib/x86_64-linux-gnu/libc.so.6 etc/ssl/certs/ca-certificates.crt usr/bin/{dbus-daemon,openssl,ip,mountpoint,fusermount3,test,install}; do
  seed_path "$src/$rel"
  [[ -f $src/$rel && -s $src/$rel ]] || fail "missing guest prerequisite: $rel"
done
seed_path "$src/usr/sbin"
[[ $(readlink "$src/usr/sbin/ip") == ../bin/ip ]] || fail 'unexpected iproute2 layout'
require_guest_release
commit=$(jq -er .source_commit "$GUEST_RECEIPT")
runner=$(jq -er '.artifacts["op-guest-backend"] | select(test("^[a-f0-9]{64}$"))' "$GUEST_RECEIPT")
[[ -f $GUEST_ARTIFACTS/op-guest-backend && ! -L $GUEST_ARTIFACTS/op-guest-backend && $(sha256sum <"$GUEST_ARTIFACTS/op-guest-backend") == "$runner  -" ]] || fail 'unverified native guest runner'
libc=$(strings "$src/usr/lib/x86_64-linux-gnu/libc.so.6" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -Vu | tail -n1)
need=$(objdump -T "$GUEST_ARTIFACTS"/{3tched-fs,op-grpc-bridge,op-identity-accept,op-tunnel-door,zcall,op-guest-backend} | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -Vu | tail -n1)
[[ -n $libc && -n $need && $(printf '%s\n%s\n' "$libc" "$need" | sort -V | head -n1) == "$need" ]] || fail 'incompatible distro libc'

# Copy the approved distro only into a new private candidate, with reflinks
# on the native pool. Never reopen an image or copy an instance wrapper.
btrfs subvolume create "$seed" >/dev/null
trap 'echo "unsealed candidate left for inspection; do not provision it" >&2' EXIT
R=$seed/rootfs
cp -a --reflink=auto -- "$src" "$R"
awk '$1=="tmpfs" && $2=="/tmp" && $3=="tmpfs"' "$src/etc/fstab" >"$R/etc/fstab"
units=$R/etc/systemd/system
wants=$units/multi-user.target.wants
for dir in "$wants" "$R/etc/tmpfiles.d" "$R/etc/sysusers.d" "$R/etc/profile.d" "$R/usr/local/libexec" "$R/usr/local/share" "$R/usr/local/bin" "$R/usr/share/bash-completion/completions"; do seed_path "$dir"; done
rm -rf -- "$R/etc/op-dbus" "$R/usr/local/libexec/op-dbus" "$R/usr/local/share/op-browser-ui"
rm -f -- "$R/usr/share/bash-completion/completions/zcall" "$R/etc/initrd-release" "$R/etc/resolv.conf"
services=(3tchedfs threetchedfs opdbus-lo door-tls-init op-grpc-bridge nextdns)
for unit in "${services[@]/%/.service}" op-tunnel-door.service opdbus-shared-lungs.socket; do
  rm -rf -- "$units/$unit.d"
  rm -f -- "$units/$unit" "$wants/$unit"
done
# Only loopback is configured in this NIC-less image. Do not let a distro
# network manager replace the local resolver or tear down the door address.
for unit in NetworkManager.service systemd-networkd.service systemd-resolved.service; do
  rm -f -- "$wants/$unit"
  ln -sfnT /dev/null "$units/$unit"
done
ln -sfnT /lib/systemd/system/multi-user.target "$units/default.target"
# Units and helper programs come from the release commit, not a dirty checkout.
git_seed() { git -c safe.directory="$REPO" -C "$REPO" "$@"; }
git_seed ls-tree -r "$commit" -- deploy/seed/rootfs deploy/provisioning/runit/op-tunnel-door/run |
while read -r mode type oid path; do
  [[ $type == blob && $mode =~ ^100(644|755)$ ]] || fail 'unexpected guest template type'
  case $path in
    deploy/seed/rootfs/*) dest=$R/${path#deploy/seed/rootfs/};;
    deploy/provisioning/runit/op-tunnel-door/run) dest=$R/usr/local/libexec/op-dbus/tunnel-door-run;;
    *) fail 'unexpected guest template';;
  esac
  seed_path "$dest"
  case $dest in "$R/usr/local/libexec/op-dbus/"*) mode=100755;; esac
  install -DT -m "${mode#100}" /dev/null "$dest"
  git_seed cat-file blob "$oid" >"$dest"
done
install_seed_clients "$R"
install -m 0755 "$GUEST_ARTIFACTS/op-guest-backend" "$R/usr/local/libexec/op-dbus/op-guest-backend"
install_seed_nextdns "$R"
printf '%s\n' 'localhost,127.0.0.1,::1,10.0.0.2' >"$R/etc/op-dbus/env/no-proxy"
printf '%s\n' '/etc/ssl/certs/ca-certificates.crt' >"$R/etc/op-dbus/env/ssl-cert-file"
for unit in "${services[@]}"; do
  [[ -s $units/$unit.service ]] || fail "missing $unit.service"
  ln -s "/etc/systemd/system/$unit.service" "$wants/$unit.service"
done
for helper in nextdns-run door-tls-init tunnel-door-run; do
  [[ -x $R/usr/local/libexec/op-dbus/$helper ]] || fail "missing executable $helper"
done
for unit in 3tchedfs threetchedfs; do
  grep -q '^ExecStart=.* --bus /run/mounts/' "$units/$unit.service" &&
    grep -qxF 'ExecStartPre=/usr/bin/test -S /run/opdbus/bus/plugins.sock' "$units/$unit.service.d/10-fuse-first.conf" || fail 'missing bus transport'
done
grep -qxF 'ExecStart=/usr/local/libexec/op-dbus/bin/op-grpc-bridge guest-ui' "$units/op-grpc-bridge.service" &&
  grep -qE '^L[[:space:]]+/run/opdbus .* /run/mounts/opdbus$' "$R/etc/tmpfiles.d/opdbus-sockets.conf" &&
  grep -qxF 'ExecStart=/usr/sbin/ip addr replace 10.0.0.2/32 dev lo' "$units/opdbus-lo.service" &&
  grep -qxF 'nameserver 127.0.0.1' "$R/etc/resolv.conf" && grep -qxF 'nameserver 127.0.0.2' "$R/etc/resolv.conf" || fail 'guest network or UI boot layout incomplete'
[[ -z $(find "$units" -iname '*lungs*' -o -iname '*rust-network-mgr*') && ! -L $wants/op-tunnel-door.service && ! -e $R/etc/op-dbus/env/OP_TUNNEL_CONTROL_LEGACY ]] || fail 'obsolete or control-only service in user image'
if grep -Eqs -- 'opdbus/lungs|--lungs-socket|rust-network-mgr' "$units"/{3tchedfs,threetchedfs,op-grpc-bridge,op-tunnel-door}.service "$R/usr/local/libexec/op-dbus/"{nextdns-run,tunnel-door-run}; then fail 'obsolete guest transport'; fi
[[ $(sha256sum <"$R/usr/local/libexec/op-dbus/op-guest-backend") == "$runner  -" ]] || fail 'installed runner differs'
cat >"$seed/metadata.yaml" <<META
architecture: x86_64
creation_date: $(date +%s)
properties:
  description: Gnoppix 26 identity seed ($2)
  os: gnoppix
  release: "26"
  opdbus.source.commit: "$commit"
  opdbus.execution.sha256: "$(sha256sum "$GUEST_RECEIPT" | cut -d' ' -f1)"
META
sync -f "$seed"
btrfs property set -ts "$seed" ro true
trap - EXIT
[[ $(btrfs property get -ts "$seed" ro) == ro=true ]] || fail 'candidate did not seal'
log "sealed $2; no identity selected or started"
