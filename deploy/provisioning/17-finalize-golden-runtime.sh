#!/bin/bash
# Validate and seal only the unused private leaf prepared by step 16.
# Usage: NAME UUID ARTIFACT_DIR BRIDGE_SHA256 CATALOG_DIR MANIFEST_SHA256 RECEIPT_DIR
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
[[ $# == 7 && $(id -u) == 0 ]] || exit 2
name=$1 uuid=$2 artifacts=$3 bridge_sha=$4 catalog=$5 catalog_sha=$6 receipt_dir=$7
[[ $name =~ ^@golden-[a-zA-Z0-9-]+$ && $bridge_sha =~ ^[a-f0-9]{64}$ && $catalog_sha =~ ^[a-f0-9]{64}$ &&
   $receipt_dir =~ ^/var/lib/opdbus-release/[A-Za-z0-9][A-Za-z0-9._-]*$ && $(realpath -e "$receipt_dir") == "$receipt_dir" &&
   $(stat -c %u:%g:%a "$receipt_dir") == 0:0:700 ]] || exit 2
. "$(dirname -- "$0")/lib.sh"
. "$HERE/runit-seed.sh"
die() { fail "$@"; }
. "$REPO/deploy/lib/golden/ui-stage.sh"
exec 9<"$receipt_dir/lock"; flock -n 9
seed=$POOL_DIR/images/$name
R=$seed/rootfs
receipt=$receipt_dir/receipt.json
runtime=$R/usr/share/op-dbus/golden-runtime.json
seed_path "$runtime.new"
seed_path "$receipt.new"
require_unused_seed "$seed" "$uuid"
[[ -f $receipt && ! -L $receipt && $(realpath -e "$runtime") == "$runtime" &&
   -f $seed/metadata.yaml && ! -L $seed/metadata.yaml ]] || fail 'missing private stage or metadata'
id=$(btrfs inspect-internal rootid "$seed")
[[ $id =~ ^[0-9]+$ ]] && (( id >= 256 )) || fail 'not a native seed'
parent=$(btrfs subvolume show "$seed" | awk '$1=="Parent" && $2=="UUID:" {print $3}')
jq -e --arg seed "$seed" --arg uuid "$uuid" --arg id "$id" --arg parent "$parent" \
  --arg sha "$(sha256sum "$runtime" | cut -d' ' -f1)" '
  .phase=="payload-prepared" and .runtime_staged==false and .seed==$seed and .seed_uuid==$uuid
  and .seed_id==$id and .parent_uuid==$parent and .runtime_manifest_sha256==$sha' "$receipt" >/dev/null ||
  fail 'not the original step 16 private candidate'
base=$(jq -er .base_seed "$runtime")
[[ $base == "$POOL_DIR/images/"@golden-* && $(realpath -e "$base") == "$base" && $(seed_uuid_of "$base") == "$parent" ]] || fail 'wrong imported base'
require_golden_import "$base"
cmp -- "$base/metadata.yaml" "$seed/metadata.yaml"
cmp -- "$base/golden-provenance.json" "$seed/golden-provenance.json"
[[ $artifacts == "$GUEST_ARTIFACTS" && $catalog == "$GUEST_RELEASE/usr/share/op-dbus/plugin-blobs" &&
   $(realpath -e "$catalog") == "$catalog" ]] || fail 'artifacts and catalog must be in the same live release'
seal=$GUEST_RELEASE/opt/op-build/catalog-seal-receipt.json
jq -e --arg bridge "$bridge_sha" --arg catalog "$catalog_sha" --slurpfile b "$GUEST_RECEIPT" '
  .exit==0 and .catalog_manifest_sha256==$catalog and .staged_catalog_dir=="/usr/share/op-dbus/plugin-blobs"
  and .source_commit==$b[0].source_commit and .source_digest==$b[0].source_digest
  and .opblob_sha256==$b[0].artifacts.opblob and $b[0].artifacts["op-grpc-bridge"]==$bridge' "$seal" >/dev/null ||
  fail 'release seal and execution receipt disagree'
for file in execution-receipt.json catalog-seal-receipt.json; do
  cmp -- "$GUEST_RELEASE/opt/op-build/$file" "$R/opt/op-build/$file"
done
# Btrfs already transported the authoritative catalog. Verify exact names
# and bytes including the generation-addressed opblob indexes, not just JSON.
staged=$R/usr/share/op-dbus/plugin-blobs
[[ $(realpath -e "$staged") == "$staged" && $(sha256sum "$catalog/.manifest.json" | cut -d' ' -f1) == "$catalog_sha" &&
   -z $(find "$staged" -mindepth 1 ! -type f -print -quit) ]] || fail 'unsafe or stale catalog'
jq -e '.plugins|type=="object" and length>0 and all(to_entries[]; (.key|test("^[a-zA-Z0-9_-]+$")) and (.value|test("^[0-9a-f]{64}$")))' "$catalog/.manifest.json" >/dev/null
expected=$(jq -r '".manifest.json", (.plugins|to_entries[] | (.key+"."+.value[:16]) as $p | $p+".blob",$p+".idx")' "$catalog/.manifest.json" | LC_ALL=C sort)
actual=$(find "$staged" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)
[[ $actual == "$expected" ]] || fail 'incomplete or unexpected catalog members'
diff -qr --no-dereference "$catalog" "$staged"
ui_require_container_ui "$GUEST_RELEASE"
verify_ui_stage "$GUEST_RELEASE"
ui_validate_guest_tree "$R$UI_GUEST_STAGE"
ui_tree_sha=$(jq -er .ui.tree_sha256 "$GUEST_RECEIPT")
[[ $(ui_tree_sha256 "$R$UI_GUEST_STAGE") == "$ui_tree_sha" ]] || fail 'guest SPA differs from release'
cmp -- "$GUEST_RELEASE$UI_MANIFEST_PATH" "$R$UI_MANIFEST_PATH"
verify_runit_seed
for binary in 3tched-fs op-grpc-bridge op-tunnel-door op-identity-accept zcall nextdns; do
  case $binary in
    op-identity-accept|zcall) path=/usr/local/bin/$binary;;
    nextdns) path=/usr/bin/nextdns;;
    *) path=/usr/local/libexec/op-dbus/bin/$binary;;
  esac
  [[ -f $R$path && -x $R$path && $(realpath -e "$R$path") == "$R$path" ]] || fail "unsafe $binary"
  jq -e --arg name "$binary" --arg path "$path" --arg sha "$(sha256sum "$R$path" | cut -d' ' -f1)" --slurpfile build "$GUEST_RECEIPT" '
    .binaries[$name]=={path:$path,sha256:$sha} and ($name=="nextdns" or $build[0].artifacts[$name]==$sha)' "$runtime" >/dev/null || fail "$binary changed since staging"
done
require_unused_seed "$seed" "$uuid"
jq --arg sha "$catalog_sha" --arg at "$(date -u +%FT%TZ)" --arg ui "$ui_tree_sha" --arg format "$UI_MANIFEST_FORMAT" '
  .catalog_manifest_sha256=$sha | .runtime_staged=true | .finalized_at=$at
  | .ui={format:$format,guest_browser_ui:"/usr/local/share/op-browser-ui",tree_sha256:$ui}' "$runtime" >"$runtime.new"
mv -T "$runtime.new" "$runtime"
sync -f "$seed"
btrfs property set -ts "$seed" ro true
[[ $(btrfs property get -ts "$seed" ro) == ro=true ]] || fail 'could not seal seed'
jq --argjson id "$id" --slurpfile runtime "$runtime" --arg metadata "$(sha256sum "$seed/metadata.yaml" | cut -d' ' -f1)" \
  --arg sha "$(sha256sum "$runtime" | cut -d' ' -f1)" '
  . + {phase:"finalized",seed_id:$id,seed_metadata_sha256:$metadata,runtime_staged:true,runtime_manifest_sha256:$sha,
       catalog_manifest_sha256:$runtime[0].catalog_manifest_sha256,ui_tree_sha256:$runtime[0].ui.tree_sha256,
       source_commit:$runtime[0].source_commit,source_digest:$runtime[0].source_digest,binaries:$runtime[0].binaries}' "$receipt" >"$receipt.new"
sync -f "$receipt.new"; mv -T "$receipt.new" "$receipt"; sync -f "$receipt_dir"
cat "$receipt"
