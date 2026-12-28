#!/bin/bash
# Build once from explicitly approved artifacts. Send only the common systemd
# guest files, never a distribution root, source checkout or running identity.
#   15-publish-guest-runtime.sh ARTIFACT_ROOT EXECUTION_SHA256 SEAL_SHA256
#   15-publish-guest-runtime.sh check VERSION MANIFEST_SHA256 @SEED UUID ID METADATA_SHA256
#   15-publish-guest-runtime.sh select VERSION APPROVED_MANIFEST_SHA256
# A successful send or check is not approval. Only the select operation
# changes the operator selection shared by native creation and upgrades.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C GIT_NO_REPLACE_OBJECTS=1
umask 022
[[ ( $# == 3 && $1 != check || $# == 7 && $1 == check ) && $3 =~ ^[0-9a-f]{64}$ ]] || exit 2
unset OP_REPO NEXTDNS_VERSION NEXTDNS_SHA256
. "$(dirname -- "$0")/lib.sh"
need_root
require_guest_pool
require_host_tool "$BIN_OP_CONTAINER"
sha() { sha256sum <"$1" | cut -d' ' -f1; }
runtime_dir=$POOL_DIR/guest-payloads
seed_path "$runtime_dir"
if [[ ! -e $runtime_dir && $1 != select && $1 != check ]]; then mkdir -m 0700 -- "$runtime_dir"; fi
[[ -d $runtime_dir && $(stat -c %u:%g:%a "$runtime_dir") == 0:0:700 &&
   $(findmnt -rn -T "$runtime_dir" -o TARGET) == "$POOL_DIR" ]] || fail 'untrusted runtime parent'
exec 8<"$runtime_dir"; flock -n 8 || fail 'another runtime publication is active'

if [[ $1 == check || $1 == select ]]; then
  [[ $2 =~ ^[0-9a-f]{16}$ ]] || fail 'expected a received version and independently approved manifest digest'
  version=$2
  if [[ $1 == check ]]; then
    stage=$POOL_DIR/guest-staging
    seed_path "$stage"
    [[ -e $stage ]] || mkdir -m 0700 -- "$stage"
    [[ -d $stage && $(stat -c %u:%g:%a "$stage") == 0:0:700 &&
       $(findmnt -rn -T "$stage" -o TARGET) == "$POOL_DIR" ]] || fail 'unsafe private staging area'
    tmp=$(mktemp "$stage/.candidate.XXXXXXXX")
    trap 'rm -f -- "$tmp"' EXIT
    guest_runtime_candidate "$version" "$3" >"$tmp"
    "$BIN_OP_CONTAINER" check-runtime "$4" "$5" "$6" "$7" "$3" <"$tmp"
    exit 0
  fi
  current=$runtime_dir/current.json
  seed_path "$current"
  [[ ! -e $current || ( -f $current && $(stat -c %u:%g:%a:%h "$current") == 0:0:600:1 ) ]] || fail 'unsafe current selection'
  tmp=$(mktemp "$runtime_dir/.current.XXXXXXXX")
  trap 'rm -f -- "$tmp"' EXIT
  guest_runtime_candidate "$version" "$3" >"$tmp"
  pin=$(jq -ce 'del(.phase,.finished_at,.required_libraries,.required_glibc)' "$tmp")
  chmod 0600 "$tmp"
  sync -f "$tmp"; mv -T -- "$tmp" "$current"; sync -f "$runtime_dir"
  trap - EXIT
  selected=$("$BIN_OP_CONTAINER" current-runtime)
  jq -e --argjson pin "$pin" '.==$pin' <<<"$selected" >/dev/null || fail 'selected runtime differs'
  printf 'selected guest runtime %s (manifest %s); no guest changed\n' "$version" "$3"
  exit 0
fi

[[ $2 =~ ^[0-9a-f]{64}$ ]] || exit 2
input=$1 execution=$2 seal_sha=$3
git_seed() { git -c safe.directory="$REPO" -C "$REPO" "$@"; }
seed_path "$input"
[[ $(btrfs property get -ts "$input" ro) == ro=true ]] || fail 'expected an immutable artifact root'
receipt=$input/opt/op-build/execution-receipt.json
seal=$input/opt/op-build/catalog-seal-receipt.json
bins=$input/opt/op-build/target/x86_64-unknown-linux-gnu/release
ui=$input/usr/local/share/op-browser-ui
catalog=$input/usr/share/op-dbus/plugin-blobs
archive=/var/cache/op-dbus/provisioning/nextdns_${NEXTDNS_VERSION}_linux_amd64.tar.gz
for file in "$receipt" "$seal" "$bins" "$ui" "$catalog" "$archive"; do seed_path "$file"; done
[[ $(sha "$receipt") == "$execution" && $(sha "$seal") == "$seal_sha" && $(sha "$archive") == "$NEXTDNS_SHA256" ]] || fail 'input checksum mismatch'
jq -e --slurpfile seal "$seal" --arg dir "${bins#"$input"}" '
  .exit==0 and .artifact_dir==$dir and (.source_commit|test("^[a-f0-9]{40}$")) and
  (.source_digest|test("^[a-f0-9]{64}$")) and (.plugin_bus["op-session-bus/run"]|test("^[a-f0-9]{64}$")) and
  .ui.format=="opdbus.3tched-ui-repo.v2" and .ui.application=="container-chat" and
  $seal[0].exit==0 and $seal[0].source_commit==.source_commit and $seal[0].source_digest==.source_digest and
  $seal[0].staged_catalog_dir=="/usr/share/op-dbus/plugin-blobs" and $seal[0].opblob_sha256==.artifacts.opblob
' "$receipt" >/dev/null || fail 'unmatched ABI, catalog seal or guest SPA'
commit=$(jq -er .source_commit "$receipt")
git_seed cat-file -e "$commit^{commit}"
for dir in "$ui" "$catalog"; do
  [[ -d $dir && -z $(find "$dir" -mindepth 1 \( ! -type f ! -type d -o -name $'*\n*' \) -print -quit) ]] || fail 'invalid runtime tree'
done
[[ -f $ui/index.html && -d $ui/assets && ! -e $ui/compliance ]] || fail 'not a guest container UI'
ui_sha=$(cd "$ui" && find . -type f -print | sort | while read -r path; do sha256sum -- "$path"; done | sha256sum | cut -d' ' -f1)
catalog_sha=$(sha "$catalog/.manifest.json")
[[ $ui_sha == "$(jq -er .ui.tree_sha256 "$receipt")" && $catalog_sha == "$(jq -er .catalog_manifest_sha256 "$seal")" ]] || fail 'guest SPA or catalog differs'
jq -e '.plugins|type=="object" and length>0 and all(to_entries[]; (.key|test("^[a-zA-Z0-9_-]+$")) and (.value|test("^[0-9a-f]{64}$")))' "$catalog/.manifest.json" >/dev/null
expected=$(jq -r '".manifest.json", (.plugins|to_entries[] | (.key+"."+.value[:16]) as $p | $p+".blob",$p+".idx")' "$catalog/.manifest.json" | sort)
actual=$(find "$catalog" -mindepth 1 -printf '%P\n' | sort)
[[ $actual == "$expected" ]] || fail 'incomplete or unexpected catalog members'

# Only these destination directories are created, outside selectable images.
version=${execution:0:16}
send=/mnt/@upper/guest-payloads/$version
receive=$runtime_dir/$version
for dir in "$send" "$receive"; do
  seed_path "$dir"
  [[ ! -e $dir ]] || fail "runtime version already exists: $dir"
  if [[ ! -e ${dir%/*} ]]; then mkdir -m 0700 -- "${dir%/*}"; fi
  [[ $(stat -c %u:%g:%a "${dir%/*}") == 0:0:700 ]] || fail 'untrusted runtime parent'
  mkdir -m 0700 -- "$dir"
done
# A failed run leaves neither half behind, so the next attempt can reuse the
# version; the received payload is read-only and cannot be removed by rm.
cleanup() {
  [[ $? == 0 ]] && return
  btrfs subvolume delete "$receive/payload" >/dev/null 2>&1 || true
  rm -rf -- "$send" "$receive"
}
trap cleanup EXIT
stage=$send/staging
btrfs subvolume create "$stage" >/dev/null
R=$stage/rootfs
install -d -m 0755 "$R" "$R/usr/bin" "$R/usr/local/share" "$R/usr/share/op-dbus"
# Source-authorized units only. No filesystem walk of a dirty checkout, no
# host environment, identity, resolver credentials, trust store or hostname.
git_seed ls-tree -r "$commit" -- deploy/seed/rootfs deploy/provisioning/runit/op-tunnel-door/run |
while read -r mode type oid path; do
  [[ $type == blob && $mode =~ ^100(644|755)$ ]] || fail 'unexpected template type'
  case $path in
    deploy/provisioning/runit/op-tunnel-door/run) rel=usr/local/libexec/op-dbus/tunnel-door-run;;
    deploy/seed/rootfs/*)
      rel=${path#deploy/seed/rootfs/}
      case $rel in
        etc/op-dbus/env/no-proxy|etc/op-dbus/env/ssl-cert-file|etc/profile.d/op-dbus-env.sh|etc/resolv.conf|etc/pam.d/desktop-workspace|etc/systemd/system/*.service|etc/systemd/system/*.service.d/10-fuse-first.conf|etc/sysusers.d/opdbus.conf|etc/tmpfiles.d/opdbus-*.conf|usr/share/dbus-1/system.d/desktop-agent.conf|usr/local/libexec/op-dbus/guest-env|usr/local/libexec/op-dbus/nextdns-run|usr/local/libexec/op-dbus/door-tls-init) ;;
        *) fail 'unexpected guest template path';;
      esac;;
    *) fail 'unrecognized template';;
  esac
  seed_path "$R/$rel"
  install -DT -m "${mode#100}" /dev/null "$R/$rel"
  git_seed cat-file blob "$oid" >"$R/$rel"
done
for binary in 3tched-fs op-grpc-bridge op-identity-accept op-tunnel-door zcall op-guest-backend; do
  case $binary in
    zcall|op-identity-accept) dest=$R/usr/local/bin/$binary;;
    op-guest-backend) dest=$R/usr/local/libexec/op-dbus/$binary;;
    *) dest=$R/usr/local/libexec/op-dbus/bin/$binary;;
  esac
  [[ -f $bins/$binary && -x $bins/$binary && ! -L $bins/$binary ]] || fail "missing $binary"
  install -DT -m 0755 "$bins/$binary" "$dest"
  [[ $(sha "$dest") == "$(jq -er --arg name "$binary" '.artifacts[$name]' "$receipt")" ]] || fail "unverified $binary"
done
# A guest sees this tree through a read-only mount, so the pinned threetched
# program has to be inside it. Take the host's copy that its manifest proves.
threetched=/usr/local/libexec/op-dbus/threetched/threetched
threetched_manifest=/usr/share/op-dbus/threetched-manifests/threetched.json
threetched_sha=$(jq -er '.artifact | select(.name=="threetched") | .sha256 | select(test("^[0-9a-f]{64}$"))' "$threetched_manifest") ||
  fail 'no pinned threetched manifest'
install -DT -m 0755 "$threetched" "$R/usr/local/libexec/op-dbus/threetched/threetched"
[[ $(sha "$R/usr/local/libexec/op-dbus/threetched/threetched") == "$threetched_sha" ]] || fail 'unverified threetched'
tar -xOzf "$archive" nextdns >"$R/usr/bin/nextdns"
[[ -s $R/usr/bin/nextdns ]] || fail 'empty NextDNS payload'
chmod 0755 "$R/usr/bin/nextdns"
cp -R --no-preserve=ownership,mode -- "$ui" "$R/usr/local/share/"
find "$R/usr/local/share/op-browser-ui" -type f -exec chmod 0644 -- {} +
cp -a --no-preserve=ownership -- "$catalog" "$R/usr/share/op-dbus/"
write_guest_bridge_settings "$R"
units=$R/etc/systemd/system
for service in 3tchedfs threetchedfs; do
  grep -q '^ExecStart=.* --bus /run/mounts/' "$units/$service.service" &&
    grep -qxF 'ExecStartPre=/usr/bin/test -S /run/opdbus/bus/plugins.sock' "$units/$service.service.d/10-fuse-first.conf" || fail 'missing plugins bus'
done
for helper in nextdns-run door-tls-init tunnel-door-run; do [[ -x $R/usr/local/libexec/op-dbus/$helper ]]; done
grep -qxF 'ExecStart=/usr/local/libexec/op-dbus/bin/op-grpc-bridge guest-ui' "$units/op-grpc-bridge.service"
grep -qxF 'ExecStart=/usr/local/libexec/op-dbus/nextdns-run' "$units/nextdns.service"
# Every guest carries the desktop attachment agent. The admitted door starts
# it after Prepare; it is never enabled at boot.
grep -qxF 'ExecStart=/usr/local/libexec/op-dbus/bin/op-grpc-bridge desktop-agent' "$units/desktop-agent.service"
grep -qxF 'BusName=org.opdbus.DesktopAgent1' "$units/desktop-agent.service"
# The session the agent attaches to. Same on-demand rule: the door starts it
# after Prepare, so it is never enabled at boot.
grep -qxF 'ExecStart=/usr/bin/startx /usr/bin/startxfce4 -- /usr/lib/xorg/Xorg -nolisten tcp -config opdbus-desktop.conf' "$units/desktop-workspace.service"
grep -qxF 'PAMName=desktop-workspace' "$units/desktop-workspace.service"
grep -qxF 'session required pam_systemd.so' "$R/etc/pam.d/desktop-workspace"
grep -qF '<allow own="org.opdbus.DesktopAgent1"/>' "$R/usr/share/dbus-1/system.d/desktop-agent.conf"
grep -qxF 'nameserver 127.0.0.1' "$R/etc/resolv.conf"
grep -qxF 'nameserver 127.0.0.2' "$R/etc/resolv.conf"
if grep -rIEq -- 'opdbus/lungs|--lungs-socket|LungsV1|rust-network-mgr' "$R/etc" "$R/usr/local/libexec"; then
  fail 'retired startup input'
else
  [[ $? == 1 ]] || fail 'runtime inspection failed'
fi
[[ -z $(find "$R" \( ! -type f ! -type d -o ! -uid 0 -o ! -gid 0 -o -perm /022 -o -name '*.key' -o -name '*.pem' -o -iname '*lungs*' -o -name 'rust-network-mgr*' \) -print -quit) ]] || fail 'unexpected runtime entry or permissions'

tree=$(guest_payload_tree "$R")
jq -n --arg execution "$execution" --arg seal "$seal_sha" --arg catalog "$catalog_sha" --arg ui "$ui_sha" \
  --arg tree "$tree" --arg commit "$commit" --arg dns "$NEXTDNS_SHA256" '
  {version:1,init:"systemd",source_commit:$commit,execution_sha256:$execution,seal_sha256:$seal,
   catalog_manifest_sha256:$catalog,ui_tree_sha256:$ui,nextdns_archive_sha256:$dns,tree_sha256:$tree,
   hostname:"native-uts-at-admission",guest_readiness_verified:false}' >"$stage/manifest.json"
sync -f "$stage"
btrfs subvolume snapshot -r "$stage" "$send/payload" >/dev/null
[[ $(btrfs property get -ts "$send/payload" ro) == ro=true ]] || fail 'unsealed sender'
payload=$receive/payload
manifest=$(sha "$send/payload/manifest.json")
require_guest_pool
[[ $(findmnt -rn -T "$receive" -o TARGET) == "$POOL_DIR" ]] || fail 'receive destination changed'
btrfs send "$send/payload" | btrfs receive "$receive"
source_uuid=$(btrfs subvolume show "$send/payload" | awk '$1=="UUID:" {print $2}')
[[ $source_uuid =~ ^[0-9a-f-]{36}$ && $(btrfs subvolume show "$payload" | awk '$1=="Received" && $2=="UUID:" {print $3}') == "$source_uuid" &&
   $(btrfs property get -ts "$payload" ro) == ro=true && $(sha "$payload/manifest.json") == "$manifest" ]] || fail 'received payload mismatch'
umask 077
jq -n --arg path "$payload" --arg sha "$manifest" --arg source "$source_uuid" \
  --arg id "$(btrfs inspect-internal rootid "$payload")" --arg at "$(date -u +%FT%TZ)" \
  '{phase:"received",payload:$path,manifest_sha256:$sha,source_uuid:$source,received_id:$id,finished_at:$at}' >"$receive/receipt.json.new"
sync -f "$receive/receipt.json.new"; mv -T "$receive/receipt.json.new" "$receive/receipt.json"; sync -f "$receive"
guest_runtime_candidate "$version" "$manifest" >/dev/null
btrfs subvolume delete "$stage" >/dev/null
printf 'received guest runtime %s (manifest %s); not selected\n' "$version" "$manifest"
