#!/bin/sh
# Installed on runit hosts as /etc/runit/boot-run/S96-run-mounts.stage1.sh (native.boot stage 1).
# Local (2026-11-21): create /run/mounts as root:root 0755 before any service.
# op-grpc-bridge runs with umask 077 and its create_dir_all of
# /run/mounts/by-container would otherwise make /run/mounts 0700, which the
# 3tched-fs/threetched-fs mount helper rejects ("unsafe directory preserved").
set -eu
install -d -o root -g root -m 0755 /run/mounts
chmod 0755 /run/mounts
# Make /run/mounts a shared mount point. /run is private on this runit host,
# so FUSE mounts that op-grpc-bridge creates under by-container/<name>/ after a
# container started never reached the container (it kept seeing the empty
# tmpfs bind source). With rshared, bridge mounts/remounts propagate into
# running containers regardless of start order.
mountpoint -q /run/mounts || mount --bind /run/mounts /run/mounts
mount --make-rshared /run/mounts
# Per-container host run dirs (Incus "opdbus-run" disk source and the nested
# bus/tunnel targets). /run is tmpfs, and these were only created at
# provision time, so containers failed to start after a reboot.
# Each entry is a symlink into its storage pool, which is not mounted yet this
# early in boot (the pool is on the cozo ublk disk), so test for the link, not
# the directory it points to; only the name is needed here.
install -d -o root -g root -m 0755 /run/opdbus /run/opdbus/bus
# Each guest mounts only its runtime child. Keep sibling session sockets private on the host.
install -d -o root -g root -m 0700 /run/opdbus/ct
install -d -o root -g root -m 0755 /run/opdbus/shm /run/opdbus/tunnel /run/opdbus/tunnel-browser

# Enter one child of the current directory. mkdir never follows an existing
# final symlink. Pin the verified directory as cwd before creating any child:
# a guest can rename a path between stat and cd inside its writable disk.
in_directory() (
	name=$1 mode=$2
	shift 2
	if [ ! -L "$name" ] && [ ! -e "$name" ]; then
		case $mode in
			# Only the host-owned SHM parent creates a sticky top-level directory.
			1777) mkdir -m 1777 -- "$name" 2>/dev/null || [ -d "$name" ] ;;
			755) (umask 022; mkdir -- "$name") 2>/dev/null || [ -d "$name" ] ;;
		esac
	fi
	metadata=$(LC_ALL=C stat -c '%F:%u:%g:%a:%d:%i' -- "$name")
	expected="directory:0:0:$mode:"
	case $metadata in
		"$expected"*) ;;
		*) echo "stage1: unsafe directory preserved: $PWD/$name" >&2; exit 1 ;;
	esac
	CDPATH= cd -P -- "$name"
	[ "$(stat -c '%d:%i' .)" = "${metadata#"$expected"}" ] || exit 1
	"$@"
)

runtime_children() {
	in_directory bus 755 :
	in_directory tunnel 755 :
	in_directory tunnel-browser 755 :
}
prepare_runtime() {
	(cd /run/opdbus/ct && in_directory "$1" 755 runtime_children)
	(cd /run/opdbus/shm && in_directory "$1" 1777 in_directory opdbus 755 in_directory plugin-blobs 755 :)
}
for c in /var/lib/incus/containers/*; do
	[ -e "$c" ] || [ -L "$c" ] || continue
	n=${c##*/}
	prepare_runtime "$n"
	# Stage 1 precedes the Incus storage pool and Cozo. Prepare only the
	# empty bind sources. The bridge checks the committed rename and native
	# device owner before it projects anything into the retained directory.
	case "$n" in
		Malkovich|3tchedCockpitBot)
			old=/var/lib/incus/containers/3tchedChatbot
			if [ ! -e "$old" ] && [ ! -L "$old" ]; then
				prepare_runtime 3tchedChatbot
			fi ;;
	esac
done
