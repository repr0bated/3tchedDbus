#!/bin/bash
# Gnoppix identity-bound LXC template, for the Gnoppix evaluation instance.
#
# Takes the root filesystem out of a checked Gnoppix live ISO, turns the live
# desktop into a headless container root (no login, no display manager, no
# live scripts, no sshd, no machine id), then hands it to
# finish-resolute-template.sh, which installs the 3tched guest (door, bridge,
# zcall, identity accept, NextDNS) exactly as for the Ubuntu template.
#
# Usage (root, private mount namespace not required: nothing is booted):
#   prepare-gnoppix-template.sh ISO MD5 WORKDIR OUT.tar.zst UI_DIR
# ISO   Gnoppix release ISO (e.g. gnoppix_26_11_xfce.iso)
# MD5   the MD5 the Gnoppix project publishes for that ISO (SourceForge RSS)
# UI    built browser UI directory (index.html + assets)
set -euo pipefail
umask 022
REPO=$(cd -- "$(dirname -- "$0")/../.." && pwd)
ISO=${1:?Gnoppix ISO required}
MD5=${2:?published MD5 of the ISO required}
W=${3:?new work directory required}
OUT=${4:?new image archive required}
UI=${5:?built browser UI directory required}
[[ $EUID == 0 && $MD5 =~ ^[[:xdigit:]]{32}$ && -f $ISO && -f $UI/index.html && -d $UI/assets ]]
# Only the input ISO may come from a user-writable path. The extraction
# tree and archive are subsequently populated by multiple root processes.
output_path() {
    local name=${1##*/} parent dir mode
    [[ -n $name && $name != . && $name != .. ]] || return 1
    parent=$(realpath -e -- "$(dirname -- "$1")") || return 1
    dir=$parent
    while [[ $dir != / ]]; do
        mode=$(stat -c %a -- "$dir") || return 1
        [[ -d $dir && ! -L $dir && $(stat -c %u -- "$dir") == 0 ]] || return 1
        if (( 8#$mode & 022 )); then
            [[ $dir != "$parent" ]] && (( 8#$mode & 01000 )) || return 1
        fi
        dir=$(dirname -- "$dir")
    done
    printf '%s/%s\n' "${parent%/}" "$name"
}
W=$(output_path "$W") || { echo 'protected build directory required' >&2; exit 1; }
mkdir -m 0700 -- "$W"
install -d -m 0700 "$W/dl" "$W/img"
OUT=$(output_path "$OUT") || { echo 'protected archive directory required' >&2; exit 1; }
[[ ! -e $OUT && ! -L $OUT && ! -e $OUT.part && ! -L $OUT.part ]]
# Freeze the supplied bytes before checking them. Both extraction passes read
# the private copy even when the caller can replace or modify the input ISO.
media=$W/dl/input.iso
trap 'rm -f -- "$media"' EXIT
cp --reflink=auto -- "$ISO" "$media"
[[ $(md5sum <"$media") == "${MD5,,}  -" ]] || { echo 'Gnoppix ISO checksum mismatch' >&2; exit 1; }
digest=$(sha256sum <"$media")
printf '%s  %s\n' "${digest%% *}" "$ISO" >"$W/iso.sha256"
SQ=$(xorriso -indev "$media" -find / -name '*.squashfs' 2>/dev/null | tr -d "'" | head -1)
[[ -n $SQ ]]
xorriso -osirrox on -indev "$media" -extract "$SQ" "$W/dl/filesystem.squashfs" >/dev/null 2>&1
R=$W/img/rootfs
unsquashfs -q -d "$R" "$W/dl/filesystem.squashfs"
rm -f "$W/dl/filesystem.squashfs"
grep -qx 'ID=gnoppix' "$R/usr/lib/os-release"
CODENAME=$(sed -n 's/^VERSION_CODENAME=//p' "$R/usr/lib/os-release")
VERSION=$(sed -n 's/^VERSION_ID=//p' "$R/usr/lib/os-release" | tr -d '"')
NAME=$(sed -n 's/^PRETTY_NAME=//p' "$R/usr/lib/os-release" | tr -d '"')

# Headless container: lock every password (the live image ships root and
# the live user with passwords), drop live-boot hooks, the desktop login,
# sshd and the getty, and the hardware-only bits a container never uses.
awk -F: 'BEGIN{OFS=":"} length($2)>3 {$2="!*"} {print}' "$R/etc/shadow" >"$W/shadow.new"
install -m 0640 -o 0 -g "$(stat -c %g "$R/etc/shadow")" "$W/shadow.new" "$R/etc/shadow"
rm -f "$W/shadow.new"
for unit in lightdm.service display-manager.service live-config.service live-tools.service \
    ssh.service ssh.socket sshd.service getty@.service serial-getty@.service \
    systemd-udevd.service systemd-networkd-wait-online.service NetworkManager-wait-online.service \
    ModemManager.service bluetooth.service cups.service cups-browsed.service avahi-daemon.service; do
    ln -sfn /dev/null "$R/etc/systemd/system/$unit"
done
rm -f "$R/etc/systemd/system/display-manager.service.wants/"* 2>/dev/null || true
rm -rf "$R/usr/lib/firmware" "$R/lib/live/config" "$R/etc/live"
rm -f "$R/var/lib/dbus/machine-id" "$R"/etc/ssh/ssh_host_* "$R/var/lib/systemd/random-seed"
rm -rf "$R"/var/lib/apt/lists/* "$R"/var/log/*.log "$R"/var/log/apt/* "$R"/root/.bash_history "$R"/tmp/* 2>/dev/null || true
: >"$R/etc/machine-id"; : >"$R/etc/hostname"
rm -f "$R/etc/resolv.conf"; : >"$R/etc/resolv.conf"
install -d -m 0755 "$R/agent/user" "$R/run"
awk '/^Package: /{p=$2} /^Version: /{print p, $2}' "$R/var/lib/dpkg/status" >"$W/packages.txt"

OP_TEMPLATE_CODENAME=$CODENAME OP_TEMPLATE_OS=gnoppix OP_TEMPLATE_RELEASE=$VERSION \
OP_TEMPLATE_DESCRIPTION="$NAME identity-bound LXC template (3tched evaluation)" \
    "$REPO/deploy/lxd/finish-resolute-template.sh" "$W" "$OUT" "$UI"
