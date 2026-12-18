#!/bin/bash
# Finalize an unused private writable seed only AFTER the fresh source build
# and explicit opblob seal completed. Never reseals or edits an existing guest.
# Usage: NAME UUID ARTIFACT_DIR BRIDGE_SHA256 CATALOG_DIR MANIFEST_SHA256 RECEIPT_DIR
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
[[ $# == 7 && $(id -u) == 0 ]] || exit 2
name=$1 uuid=$2 artifacts=$3 bridge_sha=$4 catalog=$5 catalog_sha=$6 receipt_dir=$7
[[ $name =~ ^@golden-[a-zA-Z0-9-]+$ && $bridge_sha =~ ^[a-f0-9]{64}$ && $catalog_sha =~ ^[a-f0-9]{64}$ && $receipt_dir == /var/lib/opdbus-release/* ]] || exit 2
seed=/var/lib/incus/storage-pools/3tched-pool/images/$name
pool=/var/lib/incus/storage-pools/3tched-pool
uuid_of() { btrfs subvolume show "$1" | awk '$1=="UUID:" {print $2}'; }
[[ $(findmnt -rn -M "$pool" -o UUID) == b6a13d79-ed2d-4057-8d0c-252fb7947f94 && $(uuid_of "$seed") == "$uuid" ]] || exit 1
[[ $(btrfs property get -ts "$seed" ro) == ro=false && -z $(btrfs subvolume list -o "$seed") ]] || exit 1
case $artifacts in /mnt/@opdbus-system-a/opt/op-build/target/release|/mnt/@opdbus-system-a/opt/op-build/target/x86_64-unknown-linux-gnu/release) ;; *) exit 1;; esac
[[ $(findmnt -rn -T "$artifacts" -o UUID) == 69ee351a-e4a4-44db-a318-b4574a2439ae ]] || exit 1
[[ $(sha256sum "$artifacts/op-grpc-bridge" | cut -d' ' -f1) == "$bridge_sha" && -f $catalog/.manifest.json && ! -L $catalog/.manifest.json && $(sha256sum "$catalog/.manifest.json" | cut -d' ' -f1) == "$catalog_sha" ]] || exit 1
die() { printf 'golden seed finalize: %s\n' "$*" >&2; exit 1; }
golden_lib=$(dirname -- "$(readlink -f -- "$0")")/../lib/golden
source "$golden_lib/ui-stage.sh"
work=${artifacts%%/opt/op-build/target/*}
ui_require_container_ui "$work"
verify_ui_stage "$work"
ui_validate_guest_tree "$work$UI_GUEST_STAGE"
ui_manifest=$(ui_release_manifest "$work")
ui_tree_sha=$(jq -er .artifact.tree_sha256 "$ui_manifest")
build_receipt=$work/opt/op-build/execution-receipt.json
seal_receipt=$work/opt/op-build/catalog-seal-receipt.json
[[ -f $build_receipt && ! -L $build_receipt && -f $seal_receipt && ! -L $seal_receipt ]] ||
  die 'regular Golden execution and seal receipts required'
artifact_pins=$(jq -e --arg bridge "$bridge_sha" --arg catalog "$catalog_sha" --arg dir "${artifacts#"$work"}" --slurpfile build "$build_receipt" '
  .exit == 0 and .catalog_manifest_sha256 == $catalog
  and $build[0].exit == 0 and $build[0].artifact_dir == $dir
  and .source_commit == $build[0].source_commit and .source_digest == $build[0].source_digest
  and (.source_commit | test("^[0-9a-f]{40}$")) and (.source_digest | test("^[0-9a-f]{64}$"))
  and $build[0].artifacts["op-grpc-bridge"] == $bridge
  | select(.) | $build[0].artifacts
' "$seal_receipt") || die 'bridge, catalog and container UI must come from the same receipted Golden build'
declare -A abi_sha=()
for binary in 3tched-fs op-grpc-bridge op-tunnel-door op-identity-accept zcall; do
  abi_sha[$binary]=$(jq -er --arg name "$binary" '.[$name] | select(test("^[0-9a-f]{64}$"))' <<<"$artifact_pins")
  [[ -f $artifacts/$binary && -x $artifacts/$binary && ! -L $artifacts/$binary &&
     $(sha256sum "$artifacts/$binary" | cut -d' ' -f1) == "${abi_sha[$binary]}" ]] ||
    die "$binary does not match the same Golden execution receipt"
done

# A seed already referenced by any retained native root must never be changed.
for instance in $(incus --force-local list --format csv -c n); do
  root=$pool/containers/$instance
  [[ ! -d $root ]] || [[ $(btrfs subvolume show "$root" | awk '$1=="Parent" && $2=="UUID:" {print $3}') != "$uuid" ]] || exit 1
done
install -d -m 0700 "$receipt_dir"
exec 9>"$receipt_dir/lock"; flock -n 9
R=$seed/rootfs
[[ -f $R/usr/share/op-dbus/golden-runtime.json ]] || exit 1
id=$(btrfs inspect-internal rootid "$seed")
[[ $id =~ ^[0-9]+$ ]] && (( id >= 256 )) || die 'seed is not a native identity subvolume'
[[ $(realpath -e "$R/usr/local/bin") == "$R/usr/local/bin" ]] || exit 1
manifest='{}'
for binary in 3tched-fs op-grpc-bridge op-tunnel-door op-identity-accept zcall; do
  [[ -f $artifacts/$binary && -x $artifacts/$binary && ! -L $artifacts/$binary ]] || exit 1
  case $binary in op-identity-accept|zcall) path=/usr/local/bin/$binary;; *) path=/usr/local/libexec/op-dbus/bin/$binary;; esac
  install -m 0755 "$artifacts/$binary" "$R$path.new"
  sha=${abi_sha[$binary]}
  [[ $(sha256sum "$R$path.new" | cut -d' ' -f1) == "$sha" ]] || exit 1
  mv -T "$R$path.new" "$R$path"
  manifest=$(jq -c --arg name "$binary" --arg path "$path" --arg sha "$sha" '. + {($name):{path:$path,sha256:$sha}}' <<<"$manifest")
done
# Copy only the authored sealed catalog files. opblob remains the sole sealer.
staged=$R/usr/share/op-dbus/plugin-blobs
[[ ! -e $staged ]] || { echo 'catalog staging exists; reconcile exact prior attempt' >&2; exit 1; }
install -d -m 0755 "$staged"
while IFS= read -r -d '' file; do
  [[ -f $file && ! -L $file ]] || exit 1
  case ${file##*/} in .manifest.json|*.blob) install -m 0644 "$file" "$staged/";; *) echo 'unexpected catalog member' >&2; exit 1;; esac
done < <(find "$catalog" -mindepth 1 -maxdepth 1 -print0)
[[ $(sha256sum "$staged/.manifest.json" | cut -d' ' -f1) == "$catalog_sha" ]] || exit 1
# The same receipted canonical SPA is mandatory for every new guest seed.
ui_dest=$R$UI_GUEST_STAGE
[[ $(realpath -m "$ui_dest") == "$ui_dest" ]] || die 'unsafe guest UI destination'
install -d -m 0755 "$ui_dest" "$(dirname -- "$R$UI_MANIFEST_PATH")"
ui_sync_tree "$work$UI_GUEST_STAGE" "$ui_dest"
ui_validate_guest_tree "$ui_dest"
[[ $(ui_tree_sha256 "$ui_dest") == "$ui_tree_sha" ]] || die 'guest UI tree differs from the Golden receipt'
install -m 0644 "$ui_manifest" "$R$UI_MANIFEST_PATH"
printf '%s\n' "$UI_GUEST_STAGE" >"$R/etc/op-dbus/env/CHAT_UI_DIR"
chmod 0600 "$R/etc/op-dbus/env/CHAT_UI_DIR"
# A private successor can inherit the old runner from its base seed.
rm -f -- "$R/usr/local/bin/chat-route" "$R/usr/local/bin/chat-route.new"
jq --argjson binaries "$manifest" --arg catalog_sha "$catalog_sha" --arg at "$(date -u +%FT%TZ)" \
  --arg ui_tree "$ui_tree_sha" --arg ui_format "$UI_MANIFEST_FORMAT" \
  '.binaries=$binaries | .catalog_manifest_sha256=$catalog_sha | .runtime_staged=true | .payload_prepared=true | .finalized_at=$at | .guest_readiness_verified=false
   | .ui={format:$ui_format,guest_browser_ui:"/usr/local/share/op-browser-ui",tree_sha256:$ui_tree}
   | del(.chat_route)' \
  "$R/usr/share/op-dbus/golden-runtime.json" >"$R/usr/share/op-dbus/golden-runtime.json.new"
mv -T "$R/usr/share/op-dbus/golden-runtime.json.new" "$R/usr/share/op-dbus/golden-runtime.json"
sync -f "$seed"
btrfs property set -ts "$seed" ro true
[[ $(btrfs property get -ts "$seed" ro) == ro=true ]] || exit 1
jq -n --arg name "$name" --arg path "$seed" --arg uuid "$uuid" --argjson id "$id" \
  --arg manifest_sha "$(sha256sum "$R/usr/share/op-dbus/golden-runtime.json" | cut -d' ' -f1)" --arg catalog_sha "$catalog_sha" --arg metadata_sha "$(sha256sum "$seed/metadata.yaml" | cut -d' ' -f1)" --argjson binaries "$manifest" \
  --arg ui_tree "$ui_tree_sha" \
  '{phase:"finalized",seed:$path,seed_id:$id,seed_uuid:$uuid,seed_metadata_sha256:$metadata_sha,pool_fsid:"b6a13d79-ed2d-4057-8d0c-252fb7947f94",seed_location:{incus_dir:"/var/lib/incus",pool:"3tched-pool",seed_dir:"images",seed_name:$name},runtime_staged:true,runtime_manifest_sha256:$manifest_sha,catalog_manifest_sha256:$catalog_sha,binaries:$binaries,ui_tree_sha256:$ui_tree,guest_readiness_verified:false}' >"$receipt_dir/receipt.json"
sync -f "$receipt_dir/receipt.json"; sync -f "$receipt_dir"
cat "$receipt_dir/receipt.json"
