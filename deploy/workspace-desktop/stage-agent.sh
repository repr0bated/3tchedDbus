#!/bin/bash
# Prepare only a new three-file overlay. Never write into a rootfs or seed.
set -euo pipefail
umask 022
repo=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
. "$repo/deploy/provisioning/lib.sh"
[[ $# == 4 && $1 == --gnoppix ]] || fail "usage: $0 --gnoppix WORKDIR GUEST_PAYLOAD EXECUTION_RECEIPT_SHA256"
[[ $EUID == 0 && $4 =~ ^[0-9a-f]{64}$ ]] || fail 'require root and approved receipt digest'
GUEST_PAYLOAD=$3
require_guest_payload
jq -e --arg sha "$4" '.execution_sha256 == $sha' "$GUEST_PAYLOAD/manifest.json" >/dev/null || fail 'runtime receipt mismatch'
root=$2/img/rootfs
pin=$GUEST_PAYLOAD/rootfs
out=$2/desktop-agent-overlay
receipt=$root/usr/local/libexec/op-dbus/template-build-receipt.json
unit=etc/systemd/system/desktop-agent.service
policy=usr/share/dbus-1/system.d/desktop-agent.conf
# The desktop account is root through sudo: every command, no password.
sudoers=etc/sudoers.d/gnoppix

# Walk parents first. Do not source guest files or resolve a guest symlink
# against the build host. Inputs belong to an exclusive offline build.
trusted() {
    local p=$1
    [[ $p == /* && -n ${p##*/} && ${p##*/} != . && ${p##*/} != .. ]] || fail 'noncanonical input path'
    [[ -z ${p%/*} ]] || trusted "${p%/*}"
    [[ ! -L $p && $(stat -c '%u:%a' -- "$p") == 0:[0-7][0145][0145] ]] || fail "unprotected input: $p"
}
[[ $2 != "$POOL_DIR" && $2 != "$POOL_DIR/"* ]] || fail 'work directory must be outside the pool'
for file in "$root/etc/passwd" "$root/etc/sudoers" "$root/usr/lib/os-release" "$receipt" "$2/image.receipt"; do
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
trusted "$root/usr/bin"
[[ -f $root/usr/bin/sudo && ! -L $root/usr/bin/sudo && $(stat -c '%u:%a' -- "$root/usr/bin/sudo") == 0:4755 ]] || fail 'guest sudo is not setuid root'
grep -Eq '^[@#]includedir /etc/sudoers\.d$' "$root/etc/sudoers" || fail 'guest sudoers does not read /etc/sudoers.d'
for path in "$unit" "$policy" "$sudoers"; do
    trusted "$root/${path%/*}"
    [[ -d $root/${path%/*} && ! -L $root/$path && ! -e $root/$path ]] || fail "unsafe overlay destination: $path"
done

# make-systemd-seed.sh composes the guest from this received runtime.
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
install -d -m 0750 -- "$out/${sudoers%/*}"
git -C "$repo" cat-file blob "$commit:deploy/workspace-desktop/units/desktop-agent.service" > "$out/$unit"
git -C "$repo" cat-file blob "$commit:deploy/workspace-desktop/desktop-agent.conf" > "$out/$policy"
git -C "$repo" cat-file blob "$commit:deploy/workspace-desktop/gnoppix-sudoers" > "$out/$sudoers"
chmod 0440 -- "$out/$sudoers"
printf 'Prepared %s for %s at %s\n' "$out" "$GUEST_PAYLOAD" "$commit"
