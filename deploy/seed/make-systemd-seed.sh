#!/bin/bash
# Deployment operator only. Never accept a base, pin or OS choice from a
# guest, account, identity or UI. No Incus, guest execution or host mounts.
set -euo pipefail
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
REPO=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
. "$REPO/deploy/provisioning/lib.sh"
need_root
[[ $# == 3 && $1 =~ ^(check|publish|compose)$ && $2 =~ ^@[A-Za-z0-9][A-Za-z0-9.-]{0,80}$ && $3 =~ ^@[a-z0-9][a-z0-9-]{0,60}$ ]] || fail 'usage: make-systemd-seed.sh check|publish|compose @approved-base @new-name'
mode=$1; label=$3
: "${BASE_UUID:?approved native base UUID required}" "${BASE_GENERATION:?approved immutable generation required}"
[[ $POOL == 3tched-pool && $(findmnt -rn -M "$POOL_DIR" -o UUID) == b6a13d79-ed2d-4057-8d0c-252fb7947f94 ]] || fail 'not the approved native image pool'
images=$POOL_DIR/images
stage=$POOL_DIR/guest-staging
base=$images/$2
if [[ $2 == @import-* ]]; then base=$stage/$2; fi
src=$base/rootfs
seed=$stage/$label
out=$images/$label
seed_path "$src"; seed_path "$seed"; seed_path "$out"
[[ -d $src && ! -e $seed && ! -e $out && $(stat -c %u "$src") == 0 && $(findmnt -rn -T "$src" -o TARGET) == "$POOL_DIR" ]] || fail 'expected a cold native source and fresh output'
info=$(btrfs subvolume show "$base")
children=$(btrfs subvolume list -o "$base")
parent=$(awk '$1=="Parent" && $2=="UUID:" {print $3}' <<<"$info")
[[ -z $children && $(btrfs property get -ts "$base" ro) == ro=true &&
   $(awk '$1=="UUID:" {print $2}' <<<"$info") == "$BASE_UUID" &&
   $(awk '$1=="Generation:" {print $2}' <<<"$info") == "$BASE_GENERATION" ]] || fail 'wrong base, generation, read-only state or nested volume'
findmnt -rn -o TARGET | awk -v p="$base" '$0==p || index($0,p"/")==1 {bad=1} END {exit bad}' || fail 'mounted source subtree'
for entry in "$base"/* "$base"/.[!.]* "$base"/..?*; do
  [[ -e $entry || -L $entry ]] || continue
  [[ $entry == "$src" || $entry == "$base/metadata.yaml" ]] || fail 'not a distro-only image wrapper'
done
seed_path "$base/metadata.yaml"
[[ -f $base/metadata.yaml && $(stat -c %u:%h "$base/metadata.yaml") == 0:1 ]] || fail 'unsafe base wrapper'

# Read data only. /etc takes precedence; never source os-release or resolve
# the distro's absolute symbolic links against the operator's host.
field() { awk -F= -v key="$1" '$1==key {gsub(/^"|"$/, "", $2); print $2}' "$os"; }
os=$src/usr/lib/os-release
if [[ -L $src/etc/os-release ]]; then
  [[ $(readlink "$src/etc/os-release") == ../usr/lib/os-release ]] || fail 'unsafe os-release link'
elif [[ -e $src/etc/os-release ]]; then os=$src/etc/os-release; fi
seed_path "$os"
[[ -f $os && $(stat -c %u:%h "$os") == 0:1 ]] || fail 'unsafe distro declaration'
distro=$(field ID); version=$(field VERSION_ID); family=$(field ID_LIKE)
[[ $distro =~ ^[a-z][a-z0-9-]*$ && $version =~ ^[0-9]+([.][0-9]+)*$ ]] || fail 'invalid distro identity'
case " $distro $family " in *' debian '*|*' ubuntu '*|*' gnoppix '*) ;; *) fail 'Debian or Ubuntu family required';; esac
[[ $label == "@$distro-"* ]] || fail 'label must identify the approved distro'
if [[ $distro == gnoppix ]]; then
  # Personal APT credentials must never enter a snapshot. Check names only,
  # including dangling links and linked parents; never open a member file.
  for rel in ssl/amu.key ssl/amu.crt apt.conf.d/90gnoppix-repo; do
    seed_path "$src/etc/apt/$rel"
    [[ ! -e $src/etc/apt/$rel ]] || fail 'remove member APT credentials and configuration from the offline import'
  done
  # The ISO and the AI suite have separate upstream approvals. Inspect the
  # offline database as data; never execute guest tools or package scripts.
  [[ ${GNOPPIX_AI_VERSION:-} =~ ^[0-9][A-Za-z0-9.+:~-]*$ ]] || fail 'approved GNOPPIX_AI_VERSION required'
  status=$src/var/lib/dpkg/status
  seed_path "$status"
  [[ -f $status && $(stat -c %u:%h "$status") == 0:1 ]] || fail 'unsafe offline package database'
  awk -v approved="$GNOPPIX_AI_VERSION" '
    BEGIN {
      RS=""; FS="\n"
      remaining["gnoppix-ai"]=remaining["gnoppix-ollama"]=remaining["gnoppix-llm"]=remaining["n8n-local-stack"]=1
    }
    {
      package=state=version=""
      for (i=1; i<=NF; i++) {
        if ($i ~ /^Package: /) package=substr($i,10)
        if ($i ~ /^Status: /) state=substr($i,9)
        if ($i ~ /^Version: /) version=substr($i,10)
      }
      if (!(package in remaining)) next
      if (state!="install ok installed" || version !~ /^[0-9][A-Za-z0-9.+:~-]*$/) exit 1
      if (package=="gnoppix-ai" && ("v" version)!=("v" approved)) exit 1
      remaining[package]--
    }
    END {for (name in remaining) if (remaining[name]!=0) exit 1}
  ' "$status" || fail 'incomplete Gnoppix AI suite or unapproved version'
  grep -qxF '  edition: "AI"' "$base/metadata.yaml" || fail 'operator-verified Gnoppix AI edition required'
  if [[ $mode == compose ]]; then
    [[ ${ISO_SHA256:-} =~ ^[0-9a-f]{64}$ ]] &&
      grep -qxF "  gnoppix_ai_version: \"$GNOPPIX_AI_VERSION\"" "$base/metadata.yaml" &&
      grep -qxF "  iso_sha256: \"$ISO_SHA256\"" "$base/metadata.yaml" || fail 'Gnoppix AI provenance mismatch'
  fi
fi
if [[ $mode == compose ]]; then
  grep -qx '  distro_only: "true"' "$base/metadata.yaml" || fail 'compose requires a verified distro-only image'
elif [[ $2 =~ ^@ubuntu-user[.]as-imported-[0-9]{8}-[0-9]{6}$ ]]; then
  seed_path "$images/@ubuntu-user"
  [[ $distro == ubuntu && $version == 26.04 && $(field VERSION_CODENAME) == resolute &&
     $(btrfs property get -ts "$images/@ubuntu-user" ro) == ro=true &&
     $parent == "$(btrfs subvolume show "$images/@ubuntu-user" | awk '$1=="UUID:" {print $2}')" ]] || fail 'wrong Ubuntu import or parent'
else
  # Independently authenticated upstream media is extracted offline into a
  # new standalone, root-controlled wrapper, not a running-root successor.
  [[ $2 == @import-* && $parent == - && ${ISO_SHA256:-} =~ ^[0-9a-f]{64}$ &&
     $(stat -c %u:%a "$stage") == 0:700 ]] || fail 'expected an approved independent upstream import'
  grep -qxF "  iso_sha256: \"$ISO_SHA256\"" "$base/metadata.yaml" || fail 'upstream media pin mismatch'
fi

for rel in etc etc/{ssh,skel,ssl/private,ssl/certs,systemd/system,systemd/network,tmpfiles.d,sysusers.d,profile.d,apt,network,NetworkManager,op-dbus} \
           usr/{bin,sbin,local/bin,local/libexec,local/share,share,lib/systemd/system,lib/x86_64-linux-gnu} \
           var/{lib,lib/systemd,lib/dpkg,lib/apt,lib/dbus,cache,cache/apt} opt agent; do seed_path "$src/$rel"; done
[[ $(readlink "$src/sbin") == usr/sbin && $(readlink "$src/usr/sbin/init") == ../lib/systemd/systemd ]] || fail 'systemd PID 1 required; runit roots not supported'
for rel in agent/user etc/op-dbus/secrets var/lib/op-dbus var/lib/opdbus; do
  seed_path "$src/$rel"
  [[ ! -e $src/$rel || ( -d $src/$rel && -z $(find "$src/$rel" -mindepth 1 -print -quit) ) ]] || fail 'identity-bearing base'
done
for rel in etc/{shadow,gshadow,passwd,group} usr/lib/systemd/{systemd,system/multi-user.target} usr/share/dbus-1/system.conf etc/ssl/certs/ca-certificates.crt \
           usr/bin/{dbus-daemon,dbus-send,openssl,ip,mountpoint,fusermount3,test,install,mkdir,chown,env,bash}; do
  f=$src/$rel
  if [[ $rel == usr/bin/* && -L $f && $(readlink "$f") == ../lib/cargo/bin/coreutils/"${rel##*/}" ]]; then f=$src/usr/lib/cargo/bin/coreutils/${rel##*/}; fi
  seed_path "$f"
  [[ -s $f && -f $f && $(stat -c %u "$f") == 0 ]] || fail "missing guest prerequisite: $rel"
done
[[ $(readlink "$src/usr/sbin/ip") == ../bin/ip && -x $src/usr/lib/systemd/systemd && -x $src/usr/bin/dbus-daemon ]] || fail 'missing native init or networking'
readelf -h "$src/usr/lib/systemd/systemd" | grep -q 'Machine:.*X86-64' || fail 'x86_64 systemd required'
for f in "$src/etc/"{passwd,group}; do grep -q '^messagebus:' "$f" || fail 'missing system bus account'; done
awk -F: '$3>=1000 && $3<60000 && ($1!="gnoppix" || $6!="/home/"$1) {exit 1}' "$src/etc/passwd" || fail 'personal account in approved media'
marker=$(find "$src" -xdev \( -name sealed_id -o -name issued_identity.iid1 -o -name identity_sled.json -o -name door.key -o -type s \) -print -quit)
[[ -z $marker ]] || fail 'identity marker or runtime socket'

# Validate runtime ABI without ldd or executing any guest file.
guest_library() {
  local lib=$src/usr/lib/x86_64-linux-gnu/$1 link
  if [[ -L $lib ]]; then
    link=$(readlink "$lib")
    [[ $link =~ ^[A-Za-z0-9+._-]+$ && $link != .* ]] || fail 'unsafe distro library link'
    lib=${lib%/*}/$link
  fi
  [[ -f $lib && ! -L $lib && -s $lib ]] || fail "missing guest library $1"
}
require_guest_payload
runtime=$GUEST_PAYLOAD/rootfs
bins=("$runtime/usr/local/libexec/op-dbus/bin/"{3tched-fs,op-grpc-bridge,op-tunnel-door} "$runtime/usr/local/libexec/op-dbus/op-guest-backend" "$runtime/usr/local/bin/"{op-identity-accept,zcall})
libs=$(objdump -p "${bins[@]}" | awk '$1=="NEEDED" {print $2}' | sort -u)
while read -r lib; do guest_library "$lib"; done <<<"$libs"
libc=$(strings "$src/usr/lib/x86_64-linux-gnu/libc.so.6" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -Vu | tail -n1)
need=$(objdump -T "${bins[@]}" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -Vu | tail -n1)
[[ -n $libc && -n $need && $(printf '%s\n%s\n' "$libc" "$need" | sort -V | head -n1) == "$need" ]] || fail 'incompatible distro libc'
vendor=$src/usr/lib/systemd/system
for file in "$vendor"/dbus.{service,socket}; do seed_path "$file"; done
grep -q '^ExecStart=.*dbus-daemon .*--systemd-activation' "$vendor/dbus.service" &&
  grep -qxF 'ListenStream=/run/dbus/system_bus_socket' "$vendor/dbus.socket" || fail 'missing distro system D-Bus service/socket'
log "$distro $version: pinned offline systemd base and received runtime accepted"
[[ $mode != check ]] || exit 0

# Only descendants created here may be written. Verification always uses
# another child; neither a successful nor a failed build changes its base.
if [[ ! -d $stage ]]; then mkdir -m 0700 -- "$stage"; fi
[[ $(stat -c %u:%a "$stage") == 0:700 && $(findmnt -rn -T "$stage" -o TARGET) == "$POOL_DIR" ]] || fail 'unsafe private seed staging area'
exec 9<"$stage"; flock -n 9 || fail 'another seed assembly is active'
probe=
cleanup() {
  if [[ -n $probe ]]; then
    [[ ${probe%/*} == "$stage" && $(btrfs subvolume show "$probe" | awk '$1=="UUID:" {print $2}') == "$probe_uuid" ]] || fail 'temporary child changed; refusing deletion'
    btrfs subvolume delete "$probe" >/dev/null
  fi
}
trap cleanup EXIT

# Strip the previous guest layer and accumulated machine state on this new
# private image only. No package scripts, guest programs or login sessions.
clean_distro() {
  local R=$1 entry db filtered user uid gid
  rm -rf -- "$R/"{agent,opt/run-mounts,etc/op-dbus,usr/local/libexec/op-dbus,usr/local/share/op-browser-ui,usr/share/op-dbus,var/lib/op-dbus,var/lib/opdbus}
  find "$R/etc" "$R/usr/local/bin" "$R/usr/share/bash-completion" "$R/var/lib/apt" "$R/var/lib/dpkg" "$R/var/cache/apt" -xdev \
    \( -name 'opdbus*' -o -name 'op-dbus-env.sh*' -o -name 'op-grpc-bridge*' -o -name 'op-tunnel-door*' -o -name 'op-identity-accept*' -o -name 'op-guest-backend*' \
       -o -name '3tchedfs*' -o -name 'threetchedfs*' -o -name '3tched-fs*' -o -name 'rust-network-mgr*' -o -name 'door-tls-init*' -o -name 'zcall*' -o -name '*nextdns*' \) \
    -prune -exec rm -rf -- {} +
  rm -f -- "$R/usr/bin/nextdns" "$R/var/cache/apt/"{pkgcache,srcpkgcache}.bin
  # Ubuntu's imported root records NextDNS as package-managed. Remove its
  # registration alongside the old init hooks; never run those maintainer scripts.
  for db in "$R/var/lib/dpkg/status" "$R/var/lib/dpkg/available"; do
    [[ -e $db ]] || continue
    seed_path "$db"
    if grep -qx 'Package: nextdns' "$db"; then
      filtered=$(mktemp "$R/var/lib/dpkg/filtered.XXXXXXXX")
      awk 'BEGIN{RS="";ORS="\n\n"} !/^Package: nextdns\n/' "$db" >"$filtered"
      chmod 0644 "$filtered"
      mv -T -- "$filtered" "$db"
    fi
  done
  rm -rf -- "$R/"{run,root,home,tmp,var/tmp,var/log,var/backups,var/lib/cloud,var/lib/NetworkManager,var/lib/connman,var/lib/dhcp,var/lib/iwd,var/lib/bluetooth,var/lib/systemd/{random-seed,credential.secret},etc/{initrd-release,netplan,wireguard,openvpn,systemd/network,NetworkManager/system-connections,skel/.ssh,skel/.gnupg,apt/auth.conf,apt/auth.conf.d},var/lib/dpkg/status-old}
  install -d -m 0700 "$R/root"
  install -d -m 0755 "$R/"{run,home,var/log}
  install -d -m 1777 "$R/"{tmp,var/tmp}
  while read -r user uid gid; do
    install -d -m 0700 -o "$uid" -g "$gid" "$R/home/$user"
  done < <(awk -F: '$3>=1000 && $3<60000 {print $1,$3,$4}' "$R/etc/passwd")
  rm -f -- "$R/etc/"{hostname,hosts,machine-id,machine-info,shadow-,gshadow-,passwd-,group-,fstab,resolv.conf} "$R/var/lib/dbus/machine-id" \
    "$R/etc/ssh/"ssh_host_* "$R/etc/ssl/private/"* "$R/etc/ssl/certs/ssl-cert-snakeoil.pem"
  for entry in "$R/etc/"{shadow,gshadow}; do
    # Replace password fields, not just prefix their old contents with '!'.
    sed -i -E 's/^([^:]+):[^:]*:/\1:!:/' "$entry"
  done
  install -m 0444 /dev/null "$R/etc/machine-id"
  install -m 0644 /dev/null "$R/etc/hostname"
  printf '127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n' >"$R/etc/hosts"
  ln -sfnT /usr/lib/systemd/system/multi-user.target "$R/etc/systemd/system/default.target"
  for entry in ssh.service ssh.socket display-manager.service; do ln -sfnT /dev/null "$R/etc/systemd/system/$entry"; done
}

verify_distro() {
  local R=$1 marker units=$1/usr/lib/systemd/system
  marker=$(find "$R" -xdev \( -name 'opdbus*' -o -name '*op-dbus*' -o -iname '*3tched*' -o -iname '*threetched*' -o -name '*nextdns*' -o -name 'zcall*' -o -name 'op-grpc-bridge*' -o -name 'op-tunnel-door*' -o -name 'op-identity-accept*' -o -name 'op-guest-backend*' -o -name '*lungs.sock*' -o -name '*rust-network-mgr*' -o -name 'door-tls-init*' -o -name 'ssh_host_*_key*' -o -name authorized_keys -o -name id_rsa -o -name id_ed25519 -o -type s \) -print -quit)
  [[ -z $marker && ! -s $R/etc/machine-id && ! -s $R/etc/hostname && ! -e $R/var/lib/dbus/machine-id ]] || fail 'runtime, machine or credential residue'
  awk -F: '$2!="!" {exit 1}' "$R/etc/"{shadow,gshadow} || fail 'password field retained'
  grep -q '^ExecStart=.*dbus-daemon .*--systemd-activation' "$units/dbus.service" &&
    grep -qxF 'ListenStream=/run/dbus/system_bus_socket' "$units/dbus.socket" &&
    [[ $(readlink "$units/multi-user.target.wants/dbus.service") == ../dbus.service &&
       $(readlink "$units/sockets.target.wants/dbus.socket") == ../dbus.socket ]] || fail 'distro system bus is not enabled'
}

compose() {
  local R=$1 units=$1/etc/systemd/system wants=$1/etc/systemd/system/multi-user.target.wants unit
  local services=(3tchedfs threetchedfs opdbus-lo door-tls-init op-grpc-bridge nextdns)
  seed_path "$wants"
  install_guest_payload "$R"
  for unit in NetworkManager.service NetworkManager-wait-online.service systemd-networkd.service networkd-dispatcher.service \
              systemd-resolved.service systemd-resolved-monitor.socket systemd-resolved-varlink.socket connman.service \
              dnscrypt-proxy.service dnscrypt-proxy.socket dnscrypt-proxy-resolvconf.service avahi-daemon.service avahi-daemon.socket; do
    find "$units" -mindepth 2 -type l -name "$unit" -delete
    ln -sfnT /dev/null "$units/$unit"
  done
  mkdir -p -- "$wants"
  for unit in "${services[@]}"; do
    [[ -s $units/$unit.service ]] || fail "missing $unit.service"
    ln -s "/etc/systemd/system/$unit.service" "$wants/$unit.service"
  done
  for unit in 3tchedfs threetchedfs; do
    grep -q '^ExecStart=.* --bus /run/mounts/' "$units/$unit.service" &&
      grep -qxF 'ExecStartPre=/usr/bin/test -S /run/opdbus/bus/plugins.sock' "$units/$unit.service.d/10-fuse-first.conf" || fail 'missing bus transport'
  done
  grep -qxF 'ExecStart=/usr/local/libexec/op-dbus/bin/op-grpc-bridge guest-ui' "$units/op-grpc-bridge.service" &&
    grep -qE '^L[[:space:]]+/run/opdbus .* /run/mounts/opdbus$' "$R/etc/tmpfiles.d/opdbus-sockets.conf" &&
    grep -qxF 'ExecStart=/usr/sbin/ip addr replace 10.0.0.2/32 dev lo' "$units/opdbus-lo.service" &&
    grep -qxF 'nameserver 127.0.0.1' "$R/etc/resolv.conf" && grep -qxF 'nameserver 127.0.0.2' "$R/etc/resolv.conf" || fail 'guest network or UI boot layout incomplete'
  [[ ! -L $wants/op-tunnel-door.service && ! -e $R/etc/op-dbus/env/OP_TUNNEL_CONTROL_LEGACY ]] || fail 'control-only listener enabled'
  verify_guest_payload "$R"
}

btrfs subvolume snapshot "$base" "$seed" >/dev/null
[[ $(btrfs subvolume show "$seed" | awk '$1=="Parent" && $2=="UUID:" {print $3}') == "$BASE_UUID" ]] || fail 'base changed before snapshot'
if [[ $mode == compose ]]; then
  verify_distro "$seed/rootfs"
  compose "$seed/rootfs"
  sed -i 's/^  distro_only: "true"$/  distro_only: "false"/' "$seed/metadata.yaml"
  printf '  runtime_manifest_sha256: "%s"\n' "$GUEST_PAYLOAD_SHA256" >>"$seed/metadata.yaml"
  log 'verified private runtime child; no image published or identity provisioned'
  exit 0
fi
clean_distro "$seed/rootfs"
verify_distro "$seed/rootfs"
cat >"$seed/metadata.yaml" <<META
architecture: x86_64
creation_date: $(date +%s)
properties:
  description: "$distro $version systemd distro base"
  os: "$distro"
  release: "$version"
  distro_only: "true"
META
if [[ $2 == @import-* ]]; then printf '  iso_sha256: "%s"\n' "$ISO_SHA256" >>"$seed/metadata.yaml"; fi
if [[ $distro == gnoppix ]]; then
  printf '  edition: "AI"\n  gnoppix_ai_version: "%s"\n' "$GNOPPIX_AI_VERSION" >>"$seed/metadata.yaml"
fi
btrfs property set -ts "$seed" ro true
[[ $(btrfs property get -ts "$seed" ro) == ro=true ]] || fail 'candidate did not seal'
temp=$seed-runtime-check
seed_path "$temp"; [[ ! -e $temp ]] || fail 'private runtime check path busy'
btrfs subvolume snapshot "$seed" "$temp" >/dev/null
probe_uuid=$(btrfs subvolume show "$temp" | awk '$1=="UUID:" {print $2}')
probe=$temp
compose "$probe/rootfs"
cleanup; probe=
[[ ! -e $temp && ! -e $out && ! -L $out ]] || fail 'unexpected staging or publication collision'
# Do not rename or reopen a read-only subvolume. Publish another read-only
# snapshot and retire only our private staging parent after proving ancestry.
staged_uuid=$(btrfs subvolume show "$seed" | awk '$1=="UUID:" {print $2}')
btrfs subvolume snapshot -r "$seed" "$out" >/dev/null
[[ $(btrfs property get -ts "$out" ro) == ro=true &&
   $(btrfs subvolume show "$out" | awk '$1=="Parent" && $2=="UUID:" {print $3}') == "$staged_uuid" &&
   $(btrfs subvolume show "$seed" | awk '$1=="UUID:" {print $2}') == "$staged_uuid" ]] || fail 'unexpected published seed ancestry'
btrfs subvolume delete "$seed" >/dev/null
log "published $label: distro only; verified and removed transient runtime child"
