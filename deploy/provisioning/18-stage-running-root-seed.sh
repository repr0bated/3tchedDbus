#!/bin/bash
# Stage a private, read-only seed from a snapshot of one RUNNING human guest's
# own native root, with only the receipted guest runner replaced. The seed is
# the source for that guest's `identity_sled.upgrade_own_native_root` cutover;
# this script never stops, starts, swaps or edits the running guest or its
# root, writes no upgrade plan, grant or policy, and changes no other file.
#
# The receipt is the upgrade's seed authority: the guest's own session calls
# upgrade_own_native_root with release_receipt_sha256 = the digest printed
# last. The bridge binds it to INSTANCE and ROOT_UUID and never reads the
# bridge-wide OP_IDENTITY_GOLDEN_* seed policy for it.
#
# Usage (root):
#   18-stage-running-root-seed.sh INSTANCE ROOT_UUID NEW_SEED RECEIPT_DIR [BUILD]
# INSTANCE     native instance name, e.g. Gnoppix
# ROOT_UUID    btrfs UUID of containers/INSTANCE, read just before approval
# NEW_SEED     new images/ name, e.g. @gnoppix-successor-20261217 (never @golden-*)
# RECEIPT_DIR  new /var/lib/opdbus-release/<name> directory for receipt.json
# BUILD        Golden build root holding execution-receipt.json and
#              target/x86_64-unknown-linux-gnu/release/op-guest-backend
#              (default /mnt/@opdbus-system-a/opt/op-build)
#
# The snapshot is crash-consistent: it captures the root as at a power loss.
# It refuses while the guest's dpkg/apt locks are held. Guest state written
# after the snapshot stays in the old root, which the upgrade retains.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
[[ ( $# == 4 || $# == 5 ) && $(id -u) == 0 ]] || { echo 'usage: see header; run as root' >&2; exit 2; }
instance=$1 root_uuid=$2 new_seed=$3 receipt_dir=$4 build=${5:-/mnt/@opdbus-system-a/opt/op-build}
[[ $instance =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$ &&
   $root_uuid =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ &&
   $new_seed =~ ^@[A-Za-z0-9][A-Za-z0-9-]{0,100}$ && $new_seed != @golden-* &&
   $receipt_dir =~ ^/var/lib/opdbus-release/[A-Za-z0-9._-]{1,128}$ ]] || { echo 'invalid argument' >&2; exit 2; }
. "$(dirname -- "$0")/lib.sh"
POOL_FSID=b6a13d79-ed2d-4057-8d0c-252fb7947f94
RUNNER_PATH=/usr/local/libexec/op-dbus/op-guest-backend
source_root=$POOL_DIR/containers/$instance
seed=$POOL_DIR/images/$new_seed
uuid_of() { btrfs subvolume show "$1" | awk '$1=="UUID:" {print $2}'; }

[[ $(findmnt -rn -M "$POOL_DIR" -o UUID) == "$POOL_FSID" ]] || fail 'pool is not the pinned 3tched pool'
[[ ! -e $seed && ! -e $receipt_dir ]] || fail 'seed or receipt directory already exists'
[[ -d $source_root && ! -L $source_root && $(uuid_of "$source_root") == "$root_uuid" ]] ||
  fail 'instance root is absent or its UUID differs from the approved value'
[[ -z $(btrfs subvolume list -o "$source_root") ]] || fail 'nested subvolume would be omitted by the snapshot'

# Same-source receipted runner, as finish-resolute-template.sh installs it.
jq -e '.exit == 0 and (.source_commit | test("^[0-9a-f]{40}$"))' "$build/execution-receipt.json" >/dev/null ||
  fail 'Golden build receipt is not a successful build'
commit=$(jq -er .source_commit "$build/execution-receipt.json")
runner_sha=$(jq -er '.artifacts["op-guest-backend"] | select(test("^[0-9a-f]{64}$"))' "$build/execution-receipt.json")
runner=$build/target/x86_64-unknown-linux-gnu/release/op-guest-backend
printf '%s  %s\n' "$runner_sha" "$runner" | sha256sum -c --quiet - || fail 'runner differs from its build receipt'

# Refuse a snapshot during package changes in the guest.
for lock in var/lib/dpkg/lock-frontend var/lib/dpkg/lock var/lib/apt/lists/lock; do
  [[ ! -e $source_root/rootfs/$lock ]] || ! fuser -s "$source_root/rootfs/$lock" 2>/dev/null ||
    fail "guest holds /$lock"
done

install -d -m 0700 "$receipt_dir"
exec 9>"$receipt_dir/lock"; flock -n 9
phase=prepared
finish() {
  rc=$?
  jq -n --argjson exit "$rc" --arg phase "$phase" --arg at "$(date -u +%FT%TZ)" \
    '{exit:$exit,phase:$phase,finished_at:$at}' >"$receipt_dir/completion.json.new"
  sync -f "$receipt_dir/completion.json.new"
  mv -T "$receipt_dir/completion.json.new" "$receipt_dir/completion.json"; sync -f "$receipt_dir"
}
trap finish EXIT

snapshot_at=$(date -u +%FT%TZ)
btrfs subvolume snapshot "$source_root" "$seed" >/dev/null
phase=snapshotted
[[ $(btrfs subvolume show "$seed" | awk '$1=="Parent" && $2=="UUID:" {print $3}') == "$root_uuid" ]] ||
  fail 'snapshot parent is not the approved root'
R=$seed/rootfs
old_runner_sha=$(sha256sum "$R$RUNNER_PATH" | cut -d' ' -f1)
# A seed is metadata.yaml plus rootfs. Instance-owned wrapper files are
# rewritten by the upgrade from the live instance, never taken from the seed.
for entry in "$seed"/* "$seed"/.[!.]* "$seed"/..?*; do
  [[ -e $entry || -L $entry ]] || continue
  case ${entry##*/} in
    metadata.yaml|rootfs) ;;
    backup.yaml) rm -f -- "$entry" ;;
    credentials) [[ -d $entry && ! -L $entry && -z $(find "$entry" -mindepth 1 -print -quit) ]] ||
                   fail 'instance credentials directory is not empty'
                 rmdir -- "$entry" ;;
    *) fail "unexpected root entry ${entry##*/}" ;;
  esac
done
[[ -f $seed/metadata.yaml && ! -L $seed/metadata.yaml && -d $R && ! -L $R ]] || fail 'seed lacks metadata.yaml or rootfs'
chown root:root "$seed"; chmod 0755 "$seed"

# The only content change: the receipted runner at its existing path and mode.
[[ -f $R$RUNNER_PATH && ! -L $R$RUNNER_PATH ]] || fail 'guest runner absent or not a regular file'
install -m 0755 -o 0 -g 0 "$runner" "$R$RUNNER_PATH.new"
mv -T "$R$RUNNER_PATH.new" "$R$RUNNER_PATH"
printf '%s  %s\n' "$runner_sha" "$R$RUNNER_PATH" | sha256sum -c --quiet - || fail 'installed runner digest differs'
phase=runner-installed

sync -f "$seed"
btrfs property set -ts "$seed" ro true
[[ $(btrfs property get -ts "$seed" ro) == ro=true ]] || fail 'seed is not read-only'
seed_uuid=$(uuid_of "$seed")
seed_id=$(btrfs inspect-internal rootid "$seed")
[[ $seed_id =~ ^[0-9]+$ ]] && (( seed_id >= 256 )) || fail 'seed is not a subvolume'
metadata_sha=$(sha256sum "$seed/metadata.yaml" | cut -d' ' -f1)
phase=staged
jq -n --arg instance "$instance" --arg source_root_uuid "$root_uuid" --arg snapshot_at "$snapshot_at" \
  --arg seed "$seed" --arg name "$new_seed" --arg uuid "$seed_uuid" --argjson id "$seed_id" \
  --arg metadata_sha "$metadata_sha" --arg pool_fsid "$POOL_FSID" --arg commit "$commit" \
  --arg runner_path "$RUNNER_PATH" --arg runner_sha "$runner_sha" --arg old_runner_sha "$old_runner_sha" \
  '{version:1,phase:"staged",kind:"running-root-successor",instance:$instance,
    source_root_uuid:$source_root_uuid,snapshot_at:$snapshot_at,crash_consistent:true,
    seed:$seed,seed_id:$id,seed_uuid:$uuid,seed_metadata_sha256:$metadata_sha,pool_fsid:$pool_fsid,
    seed_location:{incus_dir:"/var/lib/incus",pool:"3tched-pool",seed_dir:"images",seed_name:$name},
    source_commit:$commit,
    changed:{($runner_path):{from_sha256:$old_runner_sha,sha256:$runner_sha}},
    removed:["backup.yaml","credentials (empty)"]}' >"$receipt_dir/receipt.json.new"
sync -f "$receipt_dir/receipt.json.new"
mv -T "$receipt_dir/receipt.json.new" "$receipt_dir/receipt.json"; sync -f "$receipt_dir"
cat "$receipt_dir/receipt.json"
printf 'release_receipt_sha256 %s\n' "$(sha256sum "$receipt_dir/receipt.json" | cut -d' ' -f1)"
