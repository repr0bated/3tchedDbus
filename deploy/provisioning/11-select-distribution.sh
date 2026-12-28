#!/bin/sh
# Step 1b: select the clean distribution for new ordinary containers.
#   11-select-distribution.sh @SEED
# Writes the five approved operator files that step 3 and the bridge read
# (README, "Guest runtime distribution"). The replaced files are kept. No
# existing container changes; the bridge reads the pins at its next start.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset OP_REPO
. "$(dirname -- "$0")/lib.sh"; need_root
[ "$#" = 1 ] || fail 'expected one @SEED name'
case $1 in @*[!A-Za-z0-9._-]*|@|@import-*|@golden-*) fail 'unsafe distribution name';; @*) ;; *) fail 'expected a distribution image';; esac
require_guest_pool
seed=$POOL_DIR/images/$1
seed_path "$seed/metadata.yaml"
[ "$(findmnt -rn -T "$seed" -o TARGET)" = "$POOL_DIR" ] &&
  [ "$(btrfs property get -ts "$seed" ro)" = ro=true ] &&
  [ -f "$seed/metadata.yaml" ] && grep -qxF '  distro_only: "true"' "$seed/metadata.yaml" ||
  fail 'not a sealed clean distribution'
uuid=$(btrfs subvolume show "$seed" | awk '$1=="UUID:" {print $2}')
id=$(btrfs inspect-internal rootid "$seed")
sha=$(sha256sum <"$seed/metadata.yaml" | cut -d' ' -f1)
[ "${#uuid}" = 36 ] && [ "${#sha}" = 64 ] && [ "$id" -gt 256 ] || fail 'cannot read the distribution pins'
umask 077
env=/etc/op-dbus/env
seed_path "$env"
record=/var/lib/opdbus-release/distro-pins-$STAMP
mkdir -- "$record"
pin() {
  if [ -e "$env/$1" ]; then cp -p -- "$env/$1" "$record/"; fi
  staged=$(mktemp "$env/.$1.XXXXXX")
  printf '%s\n' "$2" >"$staged"; sync -f "$staged"
  mv -T -- "$staged" "$env/$1"
  echo "  $1 $2"
}
pin op-identity-distro-seed-name "$1"
pin op-identity-distro-subvolume-uuid "$uuid"
pin op-identity-distro-subvolume-id "$id"
pin op-identity-distro-metadata-sha256 "$sha"
pin op-identity-pool-fsid "$POOL_FSID"
echo "new ordinary containers use $1; previous pins kept in $record"
