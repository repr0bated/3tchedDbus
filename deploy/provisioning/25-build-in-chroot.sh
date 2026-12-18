#!/bin/sh
# Standalone compatibility build in a disposable writable chroot only.
# This is not a runtime publisher: never use a retained or received root,
# and do not substitute these files into a deployment payload.
# Source is a clean `git archive HEAD` export (no worktree state), built as root
# in /opt/op-build of the writable seed. Long-running (bridge is ~150 MB).
. "$(dirname -- "$0")/lib.sh"; need_root
R=$SEED_DIR/rootfs
[ "$(btrfs property get -ts "$SEED_DIR" ro | cut -d= -f2)" = false ] || fail "provide a disposable writable scratch root"
[ -x "$R/root/.cargo/bin/cargo" ] || fail "no toolchain in scratch root"
rm -rf "$R/opt/op-build.src"; mkdir -p "$R/opt/op-build.src"
git -C "$REPO" archive HEAD | tar -x -C "$R/opt/op-build.src"
t=$(mktemp -d); cp -a "$R/etc/resolv.conf" "$t/resolv" 2>/dev/null || true
rm -f "$R/etc/resolv.conf"; cp -L /etc/resolv.conf "$R/etc/resolv.conf"
mount -t proc proc "$R/proc"
trap 'umount "$R/proc"; rm -f "$R/etc/resolv.conf"; [ -e "$t/resolv" ] || [ -L "$t/resolv" ] && cp -a "$t/resolv" "$R/etc/resolv.conf"; rm -rf "$t"' EXIT
chroot "$R" sh -c 'cd /opt/op-build.src && CARGO_TARGET_DIR=/opt/op-build/target \
  /root/.cargo/bin/cargo build --release -p op-grpc-bridge -p _3tched-fs -p op-tunnel-mux -p op-identity -p op-dbus-cli'
ls -la "$R/opt/op-build/target/release/" | grep -E "op-grpc-bridge|3tched-fs|op-tunnel-door|op-identity-accept|zcall"
