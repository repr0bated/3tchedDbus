#!/bin/bash
# Prepare only a new two-file overlay. Never write into a rootfs or seed.
set -euo pipefail
umask 022
fail() { printf 'desktop-agent: %s\n' "$*" >&2; exit 1; }
[[ $# == 4 && $1 == --gnoppix ]] || fail "usage: $0 --gnoppix WORKDIR IMAGES EXECUTION_RECEIPT_SHA256"
[[ $EUID == 0 && ${OP_GUEST_SEED:-} =~ ^@[A-Za-z0-9._-]+$ && $4 =~ ^[0-9a-f]{64}$ ]] || fail 'require root, explicit OP_GUEST_SEED and approved receipt digest'
repo=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
root=$2/img/rootfs
pin=$3/$OP_GUEST_SEED/rootfs
out=$2/desktop-agent-overlay
receipt=$root/usr/local/libexec/op-dbus/template-build-receipt.json
unit=etc/systemd/system/desktop-agent.service
policy=usr/share/dbus-1/system.d/desktop-agent.conf

# Walk parents first. Do not source guest files or resolve a guest symlink
# against the build host. Inputs belong to an exclusive offline build.
trusted() {
    local p=$1
    [[ $p == /* && -n ${p##*/} && ${p##*/} != . && ${p##*/} != .. ]] || fail 'noncanonical input path'
    [[ -z ${p%/*} ]] || trusted "${p%/*}"
    [[ ! -L $p && $(stat -c '%u:%a' -- "$p") == 0:[0-7][0145][0145] ]] || fail "unprotected input: $p"
}
[[ $2 != "$3" && $2 != "$3/"* ]] || fail 'work directory must be outside images'
for file in "$root/etc/passwd" "$root/usr/lib/os-release" "$receipt" "$2/image.receipt"; do
    trusted "$file"
    [[ -f $file ]] || fail "expected regular input: $file"
done
grep -qx 'phase=image_prepared' "$2/image.receipt" && grep -qx 'ID=gnoppix' "$root/usr/lib/os-release" || fail 'expected a prepared Gnoppix template'
found=no
while IFS=: read -r name _ uid rest; do
    [[ $name == gnoppix || $uid =~ ^0*1000$ ]] || continue
    [[ $found == no && $name == gnoppix && $uid == 1000 ]] || fail 'ambiguous desktop account'
    found=yes
done < "$root/etc/passwd"
[[ $found == yes ]] || fail 'gnoppix UID 1000 missing'
for path in "$unit" "$policy"; do
    trusted "$root/${path%/*}"
    [[ -d $root/${path%/*} && ! -L $root/$path && ! -e $root/$path ]] || fail "unsafe overlay destination: $path"
done

# make-gnoppix-seed.sh replaces the template binaries from OP_GUEST_SEED.
[[ $(sha256sum < "$receipt") == "$4  -" ]] || fail 'template build receipt mismatch'
commit=$(git -C "$repo" rev-parse --verify HEAD)
for name in op-grpc-bridge 3tched-fs; do
    bin=$pin/usr/local/libexec/op-dbus/bin/$name
    trusted "$bin"
    sha=$(jq -er --arg commit "$commit" --arg name "$name" '
        select(.exit == 0 and .source_dirty == false and .source_commit == $commit
               and .artifact_dir == "/opt/op-build/target/x86_64-unknown-linux-gnu/release")
        | .artifacts[$name] | select(test("^[0-9a-f]{64}$"))' "$receipt") || fail 'incompatible build receipt'
    [[ -f $bin && -x $bin && $(sha256sum < "$bin") == "$sha  -" ]] || fail "guest pin mismatch: $name"
done

mkdir -m 0700 -- "$out"
install -d -m 0755 -- "$out/${unit%/*}" "$out/${policy%/*}"
git -C "$repo" cat-file blob "$commit:deploy/workspace-desktop/units/desktop-agent.service" > "$out/$unit"
git -C "$repo" cat-file blob "$commit:deploy/workspace-desktop/desktop-agent.conf" > "$out/$policy"
printf 'Prepared %s for %s at %s\n' "$out" "$OP_GUEST_SEED" "$commit"
