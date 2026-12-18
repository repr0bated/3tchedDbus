#!/bin/bash
# Prepare a distribution once. Runtime composition belongs to the native
# storage owner at provisioning/upgrade, never to an image publication.
set -euo pipefail
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
. "$(dirname -- "$0")/../provisioning/lib.sh"
need_root
[[ $# == 3 && $1 =~ ^(check|publish)$ && $2 =~ ^@[A-Za-z0-9][A-Za-z0-9.-]{0,80}$ && $3 =~ ^@[a-z0-9][a-z0-9.-]{0,80}$ ]] ||
  fail 'usage: make-systemd-seed.sh check|publish @approved-base @new-name'
mode=$1; label=$3
: "${BASE_UUID:?approved native base UUID required}" "${BASE_GENERATION:?approved immutable generation required}"
[[ $BASE_UUID =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ && $BASE_GENERATION =~ ^[1-9][0-9]*$ ]] || fail 'invalid source pins'
require_guest_pool
images=$POOL_DIR/images
stage=$POOL_DIR/guest-staging
base=$images/$2
if [[ $2 == @import-* ]]; then base=$stage/$2; fi
src=$base/rootfs
seed=$stage/$label
out=$images/$label
for dir in "$images" "$stage"; do
  seed_path "$dir"
  [[ -d $dir && $(stat -c %u:%g:%a "$dir") == 0:0:700 && $(findmnt -rn -T "$dir" -o TARGET) == "$POOL_DIR" ]] || fail 'unsafe image or staging directory'
done
exec 9<"$stage"; flock -n 9 || fail 'another seed assembly is active'
seed_path "$src"; seed_path "$seed"; seed_path "$out"
[[ -d $src && ! -e $seed && ! -e $out && $(stat -c %u:%g "$src") == 0:0 && $(findmnt -rn -T "$src" -o TARGET) == "$POOL_DIR" ]] || fail 'expected a cold native source and fresh output'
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
metadata=$base/metadata.yaml
seed_path "$metadata"
[[ -f $metadata && $(stat -c %u:%h "$metadata") == 0:1 ]] || fail 'unsafe base wrapper'

# Preflight every ancestor used for removal or creation on the clone. A
# symlink at a leaf such as resolv.conf is unlinked, never opened for writing.
for rel in etc etc/{ssh,skel,skel/.local,skel/.config,ssl/private,ssl/certs,systemd/system,systemd/network,tmpfiles.d,sysusers.d,profile.d,apt,network,NetworkManager,op-dbus,sudoers.d} \
           usr/{bin,sbin,local/bin,local/libexec,local/share,share,share/bash-completion,lib/systemd/system} \
           var/{lib,lib/systemd,lib/dpkg,lib/apt,lib/dbus,cache,cache/apt} opt agent; do seed_path "$src/$rel"; done
guest_release "$src"
distro=$(guest_release_field ID); version=$(guest_release_field VERSION_ID); family=$(guest_release_field ID_LIKE)
[[ $distro =~ ^[a-z][a-z0-9._-]*$ && $version =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail 'invalid distro identity'
case " $distro $family " in *' debian '*|*' ubuntu '*|*' gnoppix '*) ;; *) fail 'Debian or Ubuntu family required';; esac
[[ $label == "@$distro-"* ]] || fail 'label must identify the approved distro'
# No member repository credentials in generic media, including dangling links.
for rel in ssl/amu.key ssl/amu.crt apt.conf.d/90gnoppix-repo; do
  seed_path "$src/etc/apt/$rel"
  [[ ! -e $src/etc/apt/$rel ]] || fail 'member APT credentials or configuration on source'
done
media_sha=$(sed -n 's/^  iso_sha256: "\([0-9a-f]\{64\}\)"$/\1/p' "$metadata")
media_release=$(sed -n 's/^  release: "\([A-Za-z0-9._-]\+\)"$/\1/p' "$metadata")
if [[ $2 =~ ^@ubuntu-user[.]as-imported-[0-9]{8}-[0-9]{6}$ ]]; then
  seed_path "$images/@ubuntu-user"
  [[ $distro == ubuntu && $version == 26.04 && $(guest_release_field VERSION_CODENAME) == resolute &&
     $(btrfs property get -ts "$images/@ubuntu-user" ro) == ro=true &&
     $parent == "$(btrfs subvolume show "$images/@ubuntu-user" | awk '$1=="UUID:" {print $2}')" ]] || fail 'wrong Ubuntu import or parent'
else
  if [[ $2 == @import-* ]]; then
    [[ $parent == - && -n ${ISO_SHA256:-} ]] || fail 'expected an approved independent upstream import'
  else
    grep -qxF '  distro_only: "true"' "$metadata" || fail 'expected a distro-only raw image'
  fi
  [[ $media_sha =~ ^[0-9a-f]{64}$ && $media_release =~ ^[A-Za-z0-9._-]+$ && $media_sha == "${ISO_SHA256:-}" ]] || fail 'upstream media pin mismatch'
fi
for rel in agent/user etc/op-dbus/secrets var/lib/op-dbus var/lib/opdbus; do
  seed_path "$src/$rel"
  [[ ! -e $src/$rel || ( -d $src/$rel && -z $(find "$src/$rel" -mindepth 1 -print -quit) ) ]] || fail 'identity-bearing base'
done
for rel in etc/{shadow,gshadow,passwd,group} var/lib/dpkg/status; do
  seed_path "$src/$rel"
  [[ -f $src/$rel && -s $src/$rel && $(stat -c %u:%h "$src/$rel") == 0:1 ]] || fail "unsafe offline database: $rel"
done
# Read dpkg paragraphs as data; never source os-release or run guest code.
awk 'BEGIN {RS="";FS="\n"}
  {pkg=state=arch=""; for (i=1;i<=NF;i++) {
    if ($i~/^Package: /) pkg=substr($i,10)
    if ($i~/^Status: /) state=substr($i,9)
    if ($i~/^Architecture: /) arch=substr($i,15)
  }
  if (state~/^(install|hold) ok installed$/ && arch=="amd64") present[pkg]=1}
  END {exit !(present["systemd"] && present["libc6"] && (present["dbus"] || present["dbus-broker"]))}' "$src/var/lib/dpkg/status" || fail 'missing native amd64 systemd, libc or D-Bus package'
guest_file "$src" sbin/init
init=$GUEST_FILE
[[ $init == "$src/usr/lib/systemd/systemd" || $init == "$src/lib/systemd/systemd" ]] && [[ -x $init ]] || fail 'systemd PID 1 required'
readelf -h "$init" | grep -q 'Machine:.*X86-64' || fail 'x86_64 systemd required'
vendor=${init%/*}/system
seed_path "$vendor"
guest_file "$src" "${vendor#"$src/"}/multi-user.target"
boot_target=/${GUEST_FILE#"$src/"}
for rel in usr/share/dbus-1/system.conf etc/ssl/certs/ca-certificates.crt; do guest_file "$src" "$rel"; done
for rel in usr/bin/{openssl,mountpoint,fusermount3,test,install,mkdir,chown,env,bash} bin/sh; do
  guest_file "$src" "$rel"; [[ -x $GUEST_FILE ]] || fail "not executable: $rel"
done
if [[ -L $src/usr/sbin/ip || -e $src/usr/sbin/ip ]]; then ip=usr/sbin/ip
elif [[ -L $src/usr/bin/ip || -e $src/usr/bin/ip ]]; then ip=usr/bin/ip
else ip=sbin/ip; fi
guest_file "$src" "$ip"; [[ -x $GUEST_FILE ]] || fail 'missing iproute2'
for f in "$src/etc/"{passwd,group}; do grep -q '^messagebus:' "$f" || fail 'missing system bus account'; done
guest_file "$src" "${vendor#"$src/"}/dbus.service"
grep -Eq '^ExecStart=.*(dbus-daemon .*--systemd-activation|dbus-broker-launch( |$))' "$GUEST_FILE" || fail 'missing system bus service'
guest_file "$src" "${vendor#"$src/"}/dbus.socket"
grep -qxF 'ListenStream=/run/dbus/system_bus_socket' "$GUEST_FILE" || fail 'missing system bus socket'
for unit in multi-user.target.wants/dbus.service sockets.target.wants/dbus.socket; do
  guest_file "$src" "${vendor#"$src/"}/$unit"
  [[ ! -L $src/etc/systemd/system/${unit##*/} && ! -e $src/etc/systemd/system/${unit##*/} ]] || fail 'competing system bus override'
done
awk -F: -v id="$distro" '$3>=1000 && $3<60000 &&
  (($1!=id && $1!="live" && $1!="user" && $1!="ubuntu" && $1!="debian") || $6!="/home/"$1 || $3!~/^[0-9]+$/ || $4!~/^[0-9]+$/) {exit 1}' "$src/etc/passwd" || fail 'personal account in approved media'
marker=$(find "$src" -xdev \( -name sealed_id -o -name issued_identity.iid1 -o -name identity_sled.json -o -name door.key -o -type s \) -print -quit)
[[ -z $marker ]] || fail 'identity marker or runtime socket'
log "$distro $version: pinned offline systemd source accepted"
[[ $mode != check ]] || exit 0

# From this point on only a new, private writable child is changed. Leave an
# interrupted child for inspection; never resume over a partial preparation.
# Snapshotting can advance even a read-only source's Generation to the new
# child's transaction. Pin the approved generation immediately BEFORE the
# ioctl, then require the exact ancestry and that transaction (or no change).
[[ $(btrfs subvolume show "$base" | awk '$1=="Generation:" {print $2}') == "$BASE_GENERATION" ]] || fail 'base generation changed'
btrfs subvolume snapshot "$base" "$seed" >/dev/null
child=$(btrfs subvolume show "$seed")
staged_uuid=$(awk '$1=="UUID:" {print $2}' <<<"$child")
created=$(awk '$1=="Gen" && $3=="creation:" {print $4}' <<<"$child")
after=$(btrfs subvolume show "$base" | awk '$1=="Generation:" {print $2}')
[[ $(awk '$1=="Parent" && $2=="UUID:" {print $3}' <<<"$child") == "$BASE_UUID" &&
   ( $after == "$BASE_GENERATION" || $after == "$created" ) && $(btrfs property get -ts "$base" ro) == ro=true &&
   $(btrfs property get -ts "$seed" ro) == ro=false ]] || fail 'base changed before snapshot'
chmod 0700 "$seed"
R=$seed/rootfs
rm -rf -- "$R/"{agent,opt/run-mounts,etc/op-dbus,usr/local/libexec/op-dbus,usr/local/share/op-browser-ui,usr/share/op-dbus,var/lib/op-dbus,var/lib/opdbus}
for dir in "$R/"{etc,usr/local/bin,usr/share/bash-completion,var/lib/apt,var/lib/dpkg,var/cache/apt}; do
  [[ -d $dir ]] || continue
  find "$dir" -xdev \( -name 'opdbus*' -o -name 'op-dbus-env.sh*' -o -name 'op-grpc-bridge*' -o -name 'op-tunnel-door*' -o -name 'op-identity-accept*' -o -name 'op-guest-backend*' \
      -o -name '3tchedfs*' -o -name 'threetchedfs*' -o -name '3tched-fs*' -o -name 'rust-network-mgr*' -o -name 'door-tls-init*' -o -name 'zcall*' -o -name '*nextdns*' \) \
    -prune -exec rm -rf -- {} +
done
rm -f -- "$R/usr/bin/nextdns" "$R/var/cache/apt/"{pkgcache,srcpkgcache}.bin
# Old Ubuntu imports registered NextDNS as a package; never execute maintainer scripts.
for db in "$R/var/lib/dpkg/status" "$R/var/lib/dpkg/available"; do
  seed_path "$db"; [[ -e $db ]] || continue
  [[ -f $db && $(stat -c %u:%h "$db") == 0:1 ]] || fail 'unsafe dpkg database'
  if grep -qx 'Package: nextdns' "$db"; then
    filtered=$(mktemp "$R/var/lib/dpkg/filtered.XXXXXXXX")
    awk 'BEGIN{RS="";ORS="\n\n"} !/(^|\n)Package: nextdns(\n|$)/' "$db" >"$filtered"
    chmod 0644 "$filtered"; mv -T -- "$filtered" "$db"
  fi
done
rm -rf -- "$R/"{dev,run,root,home,tmp,var/tmp,var/log,var/backups,var/lib/cloud,var/lib/live,var/lib/NetworkManager,var/lib/connman,var/lib/dhcp,var/lib/iwd,var/lib/bluetooth,var/lib/systemd/{random-seed,credential.secret},etc/{live,initrd-release,netplan,wireguard,openvpn,systemd/network,NetworkManager/system-connections,skel/{.ssh,.gnupg,.Xauthority,.ICEauthority,.cache,.mozilla,.pki,.local/share,.config/chromium},apt/auth.conf,apt/auth.conf.d},var/lib/dpkg/status-old}
install -d -m 0700 "$R/root"
install -d -m 0755 "$R/"{dev,run,home,var/log,etc/systemd/system,usr/sbin}
install -d -m 1777 "$R/"{tmp,var/tmp}
while read -r user uid gid; do
  install -d -m 0700 -o "$uid" -g "$gid" "$R/home/$user"
done < <(awk -F: '$3>=1000 && $3<60000 {print $1,$3,$4}' "$R/etc/passwd")
rm -f -- "$R/etc/"{hostname,hosts,machine-id,machine-info,shadow-,gshadow-,passwd-,group-,fstab,resolv.conf,sudoers.d/10-installer} "$R/var/lib/dbus/machine-id" \
  "$R/etc/ssh/"ssh_host_* "$R/etc/ssl/private/"* "$R/etc/ssl/certs/ssl-cert-snakeoil.pem"
for entry in "$R/etc/"{shadow,gshadow}; do
  sed -i -E 's/^([^:]+):[^:]*:/\1:!:/' "$entry"
done
install -m 0444 /dev/null "$R/etc/machine-id"
install -m 0644 /dev/null "$R/etc/hostname"
install -m 0644 /dev/null "$R/etc/fstab"
printf '127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n' >"$R/etc/hosts"
if [[ $ip != usr/sbin/ip ]]; then ln -sT "/$ip" "$R/usr/sbin/ip"; fi
units=$R/etc/systemd/system
ln -sfnT "$boot_target" "$units/default.target"
for service in live-config live-tools casper ssh sshd display-manager; do ln -sfnT /dev/null "$units/$service.service"; done
ln -sfnT /dev/null "$units/ssh.socket"
find "$units" -mindepth 2 -type l \( -name live-config.service -o -name live-tools.service -o -name casper.service \) -delete
marker=$(find "$R" -xdev \( -name 'opdbus*' -o -name '*op-dbus*' -o -iname '*3tched*' -o -iname '*threetched*' -o -name '*nextdns*' -o -name 'zcall*' -o -name 'op-grpc-bridge*' -o -name 'op-tunnel-door*' -o -name 'op-identity-accept*' -o -name 'op-guest-backend*' -o -name '*lungs.sock*' -o -name '*rust-network-mgr*' -o -name 'door-tls-init*' -o -name 'ssh_host_*_key*' -o -name authorized_keys -o -name id_rsa -o -name id_ed25519 -o -type s -o -type b -o -type c \) -print -quit)
[[ -z $marker && ! -s $R/etc/machine-id && ! -s $R/etc/hostname && ! -e $R/var/lib/dbus/machine-id &&
   $(readlink "$units/default.target") == "$boot_target" && $(readlink "$units/live-config.service") == /dev/null ]] || fail 'runtime, machine or credential residue'
awk -F: '$2!="!" {exit 1}' "$R/etc/"{shadow,gshadow} || fail 'password field retained'
cat >"$seed/metadata.yaml" <<META
architecture: x86_64
creation_date: $(date +%s)
properties:
  description: "$distro $version systemd distro base"
  os: "$distro"
  release: "$version"
  distro_only: "true"
  sanitized: "true"
  source_uuid: "$BASE_UUID"
  source_generation: "$BASE_GENERATION"
META
if [[ -n $media_sha ]]; then
  printf '  iso_sha256: "%s"\n  media_release: "%s"\n' "$media_sha" "$media_release" >>"$seed/metadata.yaml"
fi
sync -f "$seed"
btrfs property set -ts "$seed" ro true
[[ $(btrfs property get -ts "$seed" ro) == ro=true && ! -e $out && ! -L $out ]] || fail 'candidate did not seal or destination changed'
btrfs subvolume snapshot -r "$seed" "$out" >/dev/null
published=$(btrfs subvolume show "$out")
[[ $(btrfs property get -ts "$out" ro) == ro=true && $(stat -c %u:%g:%a "$out") == 0:0:700 &&
   $(awk '$1=="Parent" && $2=="UUID:" {print $3}' <<<"$published") == "$staged_uuid" &&
   $(btrfs subvolume show "$seed" | awk '$1=="UUID:" {print $2}') == "$staged_uuid" ]] || fail 'unexpected published seed ancestry'
btrfs subvolume delete "$seed" >/dev/null
log "published $label: sanitized distribution only, no guest runtime or identity"
awk '$1=="UUID:" || $1=="Generation:" || ($1=="Subvolume" && $2=="ID:")' <<<"$published"
sha256sum "$out/metadata.yaml"
