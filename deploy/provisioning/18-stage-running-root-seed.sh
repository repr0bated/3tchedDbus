#!/bin/bash
# Prepare a crash-consistent successor for ONE approved native root. Never
# edit the original, stop a guest or perform an exchange.
# Usage as root:
#   18-stage-running-root-seed.sh ROLE INSTANCE NATIVE_UUID ROOT_UUID NEW_SEED RECEIPT_DIR [--prepare-on-demand-desktop] [--gnoppix-member-key]
# ROLE is human or control-plane. These are operator pins, not proof: only
# identity_sled.upgrade_own_native_root can authorize the bound self-upgrade.
# NEW_SEED must be fresh; RECEIPT_DIR is /var/lib/opdbus-release/<fresh-name>.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
(( $# >= 6 )) || { echo 'usage: see header' >&2; exit 2; }
. "$(dirname -- "$0")/lib.sh"
need_root
role=$1 instance=$2 native_uuid=$3 root_uuid=$4 new_seed=$5 receipt_dir=$6
shift 6
prepare_desktop=false
member_key=false
for flag in "$@"; do
  case "$role/$flag" in
    human/--prepare-on-demand-desktop) prepare_desktop=true ;;
    human/--gnoppix-member-key) member_key=true ;;
    *) fail 'unsupported private successor option' ;;
  esac
done
case $role in
  human) authority=human_self ;;
  control-plane) authority=control_plane_service_self ;;
  *) fail 'expected human or control-plane role' ;;
esac
uuid_re='^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
[[ $instance =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$ &&
   $native_uuid =~ $uuid_re && $root_uuid =~ $uuid_re &&
   $new_seed =~ ^@[A-Za-z0-9][A-Za-z0-9-]{0,100}$ && $new_seed != @golden-* &&
   $receipt_dir =~ ^/var/lib/opdbus-release/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || fail 'invalid argument'

pool_fsid=${POOL_FSID:-af3c13af-6a50-4b36-8651-f039772dd970}
source_root=$POOL_DIR/containers/$instance
stage=$POOL_DIR/guest-staging/$new_seed
seed=$POOL_DIR/images/$new_seed
uuid_of() { btrfs subvolume show "$1" | awk '$1=="UUID:" {print $2}'; }

[[ $POOL == 3tched-pool && $(findmnt -rn -M "$POOL_DIR" -o UUID) == "$pool_fsid" &&
   $(stat -c %u:%g:%a "$POOL_DIR") =~ ^0:0:7[0145][0145]$ &&
   $(stat -c %u:%g:%a "$POOL_DIR/containers") == 0:0:711 ]] || fail 'not the approved native pool layout'
for dir in "${stage%/*}" "${seed%/*}"; do
  seed_path "$dir"
  [[ -d $dir && $(stat -c %u:%g:%a "$dir") == 0:0:700 && $(findmnt -rn -T "$dir" -o TARGET) == "$POOL_DIR" ]] ||
    fail 'expected private staging and images directories on the native pool'
done
exec 9<"${stage%/*}"; flock -n 9 || fail 'another assembly is active'
seed_path "$receipt_dir"
[[ ! -e $stage && ! -L $stage && ! -e $seed && ! -L $seed && ! -e $receipt_dir ]] || fail 'stage, seed or receipt already exists'
seed_path "$source_root/rootfs"
[[ -d $source_root/rootfs && $(findmnt -rn -T "$source_root/rootfs" -o TARGET) == "$POOL_DIR" &&
   $(uuid_of "$source_root") == "$root_uuid" && $(btrfs property get -ts "$source_root" ro) == ro=false ]] ||
  fail 'source is not the approved writable native root'
nested=$(btrfs subvolume list -o "$source_root")
[[ -z $nested ]] || fail 'nested subvolume would be omitted by the snapshot'
require_guest_payload

parent=${receipt_dir%/*}
[[ -d $parent ]] || mkdir -m 0700 -- "$parent"
[[ $(stat -c %u "$parent") == 0 && $(stat -c %a "$parent") =~ ^[0-7]*[0145][0145]$ ]] || fail 'untrusted release receipt directory'
mkdir -m 0700 -- "$receipt_dir"
phase=prepared
finish() {
  rc=$?
  jq -n --argjson exit "$rc" --arg phase "$phase" --arg at "$(date -u +%FT%TZ)" \
    '{exit:$exit,phase:$phase,finished_at:$at}' >"$receipt_dir/completion.json.new"
  sync -f "$receipt_dir/completion.json.new"
  mv -T "$receipt_dir/completion.json.new" "$receipt_dir/completion.json"; sync -f "$receipt_dir"
}
trap finish EXIT

# This does not quiesce the guest. Refuse known package transactions and
# retain the entire old volume at cutover, including later writes.
command -v fuser >/dev/null || fail 'package lock inspection unavailable'
for lock in var/lib/dpkg/lock-frontend var/lib/dpkg/lock var/lib/apt/lists/lock; do
  file=$source_root/rootfs/$lock
  seed_path "$file"
  if [[ -e $file ]]; then
    [[ -f $file ]] || fail 'invalid package lock file'
    if fuser -s "$file" 2>/dev/null; then fail "guest holds /$lock"; fi
  fi
done
snapshot_at=$(date -u +%FT%TZ)
btrfs subvolume snapshot "$source_root" "$stage" >/dev/null
phase=snapshotted
stage_uuid=$(uuid_of "$stage")
[[ $stage_uuid =~ $uuid_re && $(btrfs subvolume show "$stage" | awk '$1=="Parent" && $2=="UUID:" {print $3}') == "$root_uuid" ]] ||
  fail 'snapshot parent is not the approved root'

# The exchange owner carries Incus metadata from the actual stopped instance.
# The private successor retains the guest's data, settings and identity files.
for entry in "$stage"/* "$stage"/.[!.]* "$stage"/..?*; do
  [[ -e $entry || -L $entry ]] || continue
  case ${entry##*/} in
    metadata.yaml|rootfs) ;;
    backup.yaml) rm -f -- "$entry" ;;
    credentials) rmdir -- "$entry" || fail 'expected empty credentials directory' ;;
    *) fail 'unexpected instance wrapper entry' ;;
  esac
done
seed_path "$stage/rootfs"; seed_path "$stage/metadata.yaml"
[[ -f $stage/metadata.yaml && $(stat -c %u:%h "$stage/metadata.yaml") == 0:1 &&
   -d $stage/rootfs && $(stat -c %u:%g "$stage/rootfs") == 0:0 ]] || fail 'expected an unshifted idmapped root and private metadata'
chown root:root "$stage"; chmod 0700 "$stage"
# The SPA belongs entirely to the release. Older guests have a developer-owned
# copy that the installer cannot trust. Drop it only from this private snapshot
# so the installer recreates every asset from the selected received runtime.
ui=$stage/rootfs/usr/local/share/op-browser-ui
seed_path "$ui"
if [[ -e $ui ]]; then
  [[ -d $ui && $(stat -c %d "$ui") == "$(stat -c %d "$stage")" &&
     $(findmnt -rn -T "$ui" -o TARGET) == "$POOL_DIR" ]] || fail 'unexpected staged UI tree'
  findmnt -rn -o TARGET | awk -v tree="$ui" '
    $0 == tree || index($0, tree "/") == 1 { mounted=1 }
    END { exit mounted ? 1 : 0 }
  ' || fail 'mount in staged UI tree'
  rm -rf --one-file-system -- "$ui"
fi
installed=$("$BIN_OP_CONTAINER" install-runtime "$new_seed" "$stage_uuid" "$root_uuid" 0 "$GUEST_PAYLOAD_SHA256" "$role")
jq -e --argjson selected "$GUEST_RUNTIME_PIN" '. == $selected' <<<"$installed" >/dev/null || fail 'runtime selection changed'
if [[ $prepare_desktop == true ]]; then
  # The packaged cold launcher owns its PAM session for gnoppix (uid 1000).
  # Linger at boot creates a competing user manager before the first open.
  unit=etc/systemd/system/desktop-workspace.service
  seed_path "$stage/rootfs/$unit"
  cmp -s -- "$GUEST_PAYLOAD/rootfs/$unit" "$stage/rootfs/$unit" || fail 'desktop launch unit differs from selected runtime'
  passwd=$stage/rootfs/etc/passwd
  seed_path "$passwd"
  [[ -f $passwd && $(stat -c '%u:%g' "$passwd") == 0:0 && $(stat -c %s "$passwd") -le 1048576 ]] ||
    fail 'invalid staged desktop account file'
  awk -F: '$1=="gnoppix" || $3==1000 {count++; if ($1!="gnoppix" || $3!=1000) exit 1} END {if (count!=1) exit 1}' "$passwd" ||
    fail 'managed desktop account differs'
  marker=$stage/rootfs/var/lib/systemd/linger/gnoppix
  seed_path "$marker"
  if [[ -e $marker ]]; then
    [[ -f $marker && $(stat -c '%u:%g:%h:%s' "$marker") == 0:0:1:0 &&
       $(findmnt -rn -T "$marker" -o TARGET) == "$POOL_DIR" ]] || fail 'unexpected linger marker'
    rm -- "$marker"
    printf 'Prepared on-demand desktop boot in the private successor\n'
  fi
fi
if [[ $member_key == true ]]; then
  [[ $instance == Gnoppix && $(incus --force-local config get Gnoppix volatile.uuid) == "$native_uuid" ]] ||
    fail 'member key requires the enrolled Gnoppix guest'
  key=/etc/op-dbus/secrets/gnoppix-api-key
  seed_path "$key"
  [[ -f $key && -s $key && $(stat -c '%u:%a:%G' "$key") =~ ^0:(400:.*|600:.*|640:opdbus-secrets)$ ]] ||
    fail 'protected Gnoppix member key missing'
  private=$stage/rootfs/etc/op-dbus/secrets
  seed_path "$private/gnoppix-api-key"
  install -d -o root -g root -m 0700 -- "$private"
  temp_key=$(mktemp "$private/.member.XXXXXXXX")
  install -o root -g root -m 0600 -- "$key" "$temp_key"
  mv -T -- "$temp_key" "$private/gnoppix-api-key"
  cmp -s -- "$key" "$private/gnoppix-api-key" || fail 'private member key installation failed'
fi
phase=runtime-installed

# This pool rejects renaming a sealed subvolume (EROFS). A second snapshot
# would lose the direct parent UUID. Rename the private writable wrapper
# without replacement, then seal it before publishing any authority receipt.
sync -f "$stage"
[[ $(uuid_of "$stage") == "$stage_uuid" && $(uuid_of "$source_root") == "$root_uuid" &&
   $(stat -c %u:%g:%a "$stage") == 0:0:700 && $(btrfs property get -ts "$stage" ro) == ro=false ]] ||
  fail 'source or private staging root changed'
mv -T --no-copy --update=none-fail -- "$stage" "$seed"
phase=renamed
[[ $(uuid_of "$seed") == "$stage_uuid" && $(stat -c %u:%g:%a "$seed") == 0:0:700 ]] || fail 'renamed seed changed'
btrfs property set -ts "$seed" ro true
[[ $(btrfs property get -ts "$seed" ro) == ro=true &&
   $(btrfs subvolume show "$seed" | awk '$1=="Parent" && $2=="UUID:" {print $3}') == "$root_uuid" ]] ||
  fail 'successor is not a sealed direct snapshot of the approved root'
phase=sealed
seed_id=$(btrfs inspect-internal rootid "$seed")
[[ $seed_id =~ ^[0-9]+$ ]] && (( seed_id >= 256 )) || fail 'seed is not a subvolume'
metadata_sha=$(sha256sum <"$seed/metadata.yaml" | cut -d' ' -f1)
sync -f "$seed"
jq -n --arg authority "$authority" --arg instance "$instance" --arg native_uuid "$native_uuid" \
  --arg source_root_uuid "$root_uuid" --arg snapshot_at "$snapshot_at" --argjson runtime "$installed" \
  --arg seed "$seed" --arg name "$new_seed" --arg uuid "$stage_uuid" --argjson id "$seed_id" \
  --arg metadata_sha "$metadata_sha" --arg pool_fsid "$pool_fsid" \
  '{version:1,phase:"staged",kind:"guest-runtime-successor",authority:$authority,instance:$instance,native_uuid:$native_uuid,
    source_root_uuid:$source_root_uuid,snapshot_at:$snapshot_at,crash_consistent:true,guest_runtime:$runtime,
    seed:$seed,seed_id:$id,seed_uuid:$uuid,seed_metadata_sha256:$metadata_sha,pool_fsid:$pool_fsid,
    seed_location:{incus_dir:"/var/lib/incus",pool:"3tched-pool",seed_dir:"images",seed_name:$name}}' >"$receipt_dir/receipt.json.new"
sync -f "$receipt_dir/receipt.json.new"
mv -T "$receipt_dir/receipt.json.new" "$receipt_dir/receipt.json"; sync -f "$receipt_dir"
phase=staged
receipt_sha=$(sha256sum <"$receipt_dir/receipt.json" | cut -d' ' -f1)
printf 'release_receipt_sha256 %s\n' "$receipt_sha"
