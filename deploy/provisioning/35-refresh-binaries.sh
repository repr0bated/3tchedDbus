#!/bin/sh
# Step 3b: refresh guest clients on an authorized, STOPPED writable root.
# This does not migrate devices, install units, or start the container.
#   GUEST_NATIVE_UUID=... GUEST_ROOT_UUID=... 35-refresh-binaries.sh <NAME>
# Old files are kept beside the new ones as <file>.pre-<stamp>.
. "$(dirname -- "$0")/lib.sh"; need_root
N=${1:?container}
stopped_guest_root "$N"
offline_guest_layout
action=plan
offline_guest_clients
B=$R/usr/local/libexec/op-dbus/bin
for dir in "$B" "$R/usr/local/bin"; do
  [ "$(realpath -e "$dir")" = "$dir" ] || fail "unsafe or missing guest binary directory"
done
release=$(realpath -e "$GUEST_RELEASE")
artifacts=$release/opt/op-build/target/x86_64-unknown-linux-gnu/release
pins=$(jq -ce 'select(.exit==0 and .artifact_dir=="/opt/op-build/target/x86_64-unknown-linux-gnu/release") | .artifacts' \
  "$release/opt/op-build/execution-receipt.json")
set -- 3tched-fs op-grpc-bridge zcall
for name do
  sha=$(printf '%s\n' "$pins" | jq -er --arg name "$name" '.[$name] | select(test("^[a-f0-9]{64}$"))')
  [ "$(sha256sum "$artifacts/$name" | cut -d' ' -f1)" = "$sha" ] || fail "$name differs from the release"
done
# Read the guest libc rather than executing code from the guest as host root.
lib=$(realpath -e "$R/lib/x86_64-linux-gnu/libc.so.6")
case $lib in "$R"/*) ;; *) fail 'guest libc escapes the root';; esac
libc=$(strings "$lib" | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -n1)
need=$(objdump -T "$artifacts/op-grpc-bridge" "$artifacts/3tched-fs" "$artifacts/zcall" | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -n1)
[ -n "$need" ] && [ -n "$libc" ] && [ "$(printf '%s\n%s\n' "$need" "$libc" | sort -V | head -n1)" = "$need" ] \
  || fail "rootfs libc $libc incompatible with guest release $need"
for name do
  src=$artifacts/$name
  case $name in zcall) dst=$R/usr/local/bin/$name;; *) dst=$B/$name;; esac
  [ ! -L "$dst" ] || fail "unsafe guest binary $name"
  if [ -f "$dst" ] && [ "$(stat -c %u:%g:%a "$dst")" = "$guest_uid:$guest_gid:755" ] &&
     cmp -s "$src" "$dst"; then echo "  $name current"; continue; fi
  stopped_guest_root "$N"
  guest_backup "$dst"
  staged=$(mktemp "$dst.XXXXXX")
  install -o "$guest_uid" -g "$guest_gid" -m 0755 "$src" "$staged"
  sha=$(printf '%s\n' "$pins" | jq -er --arg name "$name" '.[$name]')
  [ "$(sha256sum "$staged" | cut -d' ' -f1)" = "$sha" ] || fail "$name staging digest mismatch"
  mv -T "$staged" "$dst"
  echo "  $name installed (old kept as .pre-$STAMP)"
done
