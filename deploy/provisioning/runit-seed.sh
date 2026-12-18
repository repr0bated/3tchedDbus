# Sourced by the runit seed owners only. Never boot a guest to inspect it.
seed_uuid_of() { btrfs subvolume show "$1" | awk '$1=="UUID:" {print $2}'; }

require_unused_seed() {
  local volume=$1 uuid=$2 backup=
  if [[ -n ${3:-} ]]; then
    [[ $(btrfs property get -ts "$3" ro) == ro=true ]] || fail 'overlay backup is not read-only'
    backup=$(seed_uuid_of "$3")
  fi
  [[ $volume == "$POOL_DIR"/images/* && $(realpath -e "$volume/rootfs") == "$volume/rootfs" &&
     $(findmnt -rn -T "$volume/rootfs" -o TARGET) == "$POOL_DIR" &&
     $uuid =~ ^[0-9a-f-]{36}$ && $(seed_uuid_of "$volume") == "$uuid" &&
     $(btrfs property get -ts "$volume" ro) == ro=false && -z $(btrfs subvolume list -o "$volume") ]] ||
    fail 'expected a private writable native seed without nested subvolumes'
  # Includes stopped roots, other projects and retained rollback snapshots.
  btrfs subvolume list -qu "$POOL_DIR" | awk -v u="$uuid" -v backup="$backup" '
    {parent=""; id=""; for(i=8;i<NF;i+=2) {
       if ($i=="parent_uuid") parent=$(i+1); if ($i=="uuid") id=$(i+1); if ($i=="path") break
     }
     if (parent!="" && id!="") rows++
     if (parent==u && (backup=="" || id!=backup)) used=1
    } END {exit (!rows || used)}' ||
    fail 'seed has dependent snapshots or its lineage is unavailable'
}

# Require the exact imported, receipted live OS, not the writable build slot.
require_golden_import() {
  local base=$1 pin=$1/golden-provenance.json file
  [[ $POOL == 3tched-pool && $(findmnt -rn -M "$POOL_DIR" -o UUID) == b6a13d79-ed2d-4057-8d0c-252fb7947f94 &&
     $(btrfs property get -ts "$base" ro) == ro=true && $(realpath -e "$pin") == "$pin" &&
     -z $(btrfs subvolume list -o "$base") ]] || fail 'untrusted Golden import'
  GUEST_RELEASE=$(jq -er .source "$pin")
  require_guest_release
  jq -e --arg uuid "$(seed_uuid_of "$GUEST_RELEASE")" --slurpfile b "$GUEST_RECEIPT" '
    .source_uuid==$uuid and .source_commit==$b[0].source_commit and .source_digest==$b[0].source_digest
    and .rootfs_nested_subvolume==false' "$pin" >/dev/null || fail 'import does not match the selected release'
  for file in execution-receipt.json catalog-seal-receipt.json; do
    cmp -- "$GUEST_RELEASE/opt/op-build/$file" "$base/rootfs/opt/op-build/$file"
  done
}

seed_services=(opdbus-lo door-tls-init 3tchedfs threetchedfs op-grpc-bridge nextdns)
install_runit_seed() {
  local service link dir
  for dir in "$R"/etc/{sv,runit/runsvdir/default,runit/boot-run,runit/core-services,init.d,rcS.d,rc[2-5].d}; do
    seed_path "$dir"
  done
  seed_path "$R/etc/runit/boot-run/S99-opdbus-guest-layout.stage1.sh"
  install_seed_clients "$R"
  install_seed_nextdns "$R"
  install -D -m 0755 "$REPO/deploy/seed/rootfs/usr/local/libexec/op-dbus/door-tls-init" "$R/usr/local/libexec/op-dbus/door-tls-init"
  install -D -m 0644 "$HERE/runit/core-services/90-opdbus.sh" "$R/etc/runit/core-services/90-opdbus.sh"
  if grep -q '/etc/rcS.d/S' "$R/etc/runit/1"; then
    install -D -m 0755 "$HERE/runit/core-services/opdbus-guest-layout" "$R/etc/init.d/opdbus-guest-layout"
    install -d -m 0755 "$R/etc/rcS.d" "$R/etc/runit/boot-run"
    ln -sfn /etc/init.d/opdbus-guest-layout "$R/etc/rcS.d/S99opdbus-guest-layout"
    printf '/etc/init.d/opdbus-guest-layout start\n' >"$R/etc/runit/boot-run/S99-opdbus-guest-layout.stage1.sh"
  fi
  # Only the private leaf changes. Inherited desktop managers would take
  # ownership of lo or rewrite the resolver behind the identity's NextDNS.
  for link in "$R"/etc/runit/runsvdir/default/{connman,dhcpcd} "$R"/etc/rc[2-5].d/S[0-9][0-9]{connman,dhcpcd}; do
    if [[ -L $link ]]; then unlink "$link"; fi
  done
  install -m 0644 "$REPO/deploy/seed/rootfs/etc/resolv.conf" "$R/etc/resolv.conf"
  install -d -m 0755 "$R/etc/sv" "$R/etc/runit/runsvdir/default"
  for service in "${seed_services[@]}"; do
    [[ ! -e $R/etc/sv/$service && ! -L $R/etc/sv/$service ]] || fail "preexisting service $service"
    cp -a "$HERE/runit/$service" "$R/etc/sv/$service"
    ln -s "/etc/sv/$service" "$R/etc/runit/runsvdir/default/$service"
  done
}

verify_runit_seed() {
  local service file dir commit stale
  commit=$(jq -er .source_commit "$GUEST_RECEIPT")
  [[ $(readlink "$R/sbin/init") == *runit* ]] || fail 'not a runit image'
  for file in usr/sbin/ip usr/bin/{openssl,mountpoint,svlogd,fusermount3,nextdns} usr/local/bin/op-identity-accept; do
    [[ -x $R/$file && $(realpath -e "$R/$file") == "$R/"* ]] || fail "missing guest prerequisite: $file"
  done
  [[ -s $R/etc/ssl/certs/ca-certificates.crt && ! -L $R/etc/resolv.conf ]] || fail 'guest resolver prerequisites absent'
  for file in "$R"/etc/op-dbus/env/{OP_UI_LISTEN,OP_UI_TLS_CERT_FILE,OP_UI_TLS_KEY_FILE,CHAT_UI_DIR}; do
    [[ -s $file && $(realpath -e "$file") == "$file" && $(stat -c %u:%g:%a "$file") == 0:0:600 ]] || fail 'invalid guest UI setting'
  done
  for file in "$R"/etc/runit/runsvdir/default/{connman,dhcpcd,op-tunnel-door} "$R"/etc/rc[2-5].d/S[0-9][0-9]{connman,dhcpcd}; do
    [[ ! -e $file && ! -L $file ]] || fail 'unexpected network service enabled in base image'
  done
  cmp -- "$REPO/deploy/seed/rootfs/etc/resolv.conf" "$R/etc/resolv.conf"
  cmp -- "$REPO/deploy/seed/rootfs/usr/local/libexec/op-dbus/door-tls-init" "$R/usr/local/libexec/op-dbus/door-tls-init"
  cmp -- "$HERE/runit/core-services/90-opdbus.sh" "$R/etc/runit/core-services/90-opdbus.sh"
  if grep -q '/etc/rcS.d/S' "$R/etc/runit/1"; then
    cmp -- "$HERE/runit/core-services/opdbus-guest-layout" "$R/etc/init.d/opdbus-guest-layout"
    [[ $(readlink "$R/etc/rcS.d/S99opdbus-guest-layout") == /etc/init.d/opdbus-guest-layout ]]
    grep -Fxq '/etc/init.d/opdbus-guest-layout start' "$R/etc/runit/boot-run/S99-opdbus-guest-layout.stage1.sh"
  else
    grep -q '/etc/runit/core-services' "$R/etc/runit/1" || fail 'unsupported runit stage 1'
  fi
  for service in "${seed_services[@]}"; do
    dir=$R/etc/sv/$service
    [[ $(readlink "$R/etc/runit/runsvdir/default/$service") == "/etc/sv/$service" &&
       -x $dir/run && -x $dir/log/run && $(realpath -e "$dir") == "$dir" ]] || fail "invalid service $service"
    diff -qr --no-dereference "$HERE/runit/$service" "$dir"
  done
  # The release commit, not a dirty checkout, owns the guest launchers.
  git -c safe.directory="$REPO" -C "$REPO" diff --quiet "$commit" -- deploy/provisioning/runit \
    deploy/seed/rootfs/etc/resolv.conf deploy/seed/rootfs/usr/local/libexec/op-dbus/door-tls-init || fail 'guest overlay differs from release source'
  for service in 3tchedfs threetchedfs; do
    grep -Fq -- '--bus ' "$R/etc/sv/$service/run" && grep -Fq '/run/opdbus/bus/plugins.sock' "$R/etc/sv/$service/run" || fail 'shared bus launcher absent'
  done
  for dir in "$R"/etc/{sv,runit,init.d,rc*.d,systemd/system,tmpfiles.d,op-dbus} "$R"/usr/local/{bin,libexec/op-dbus}; do
    [[ -d $dir ]] || continue
    seed_path "$dir"
    stale=$(find "$dir" \( -iname '*lungs*' -o -name 'rust-network-mgr*' -o -name guest-fuse-view -o -name chat-route -o -name op-tunnel-door.service -o -lname '*lungs*' -o -lname '*rust-network-mgr*' \) -print -quit)
    [[ -z $stale ]] || fail 'retired service, launcher or socket in guest image'
    if grep -rIlE -- '(/run/(mounts/)?opdbus/lungs|--lungs-socket|LungsV1|rust-network-mgr)' "$dir" >/dev/null; then
      fail 'retired guest runtime dependency'
    else
      [[ $? == 1 ]] || fail 'cannot inspect guest startup inputs'
    fi
  done
}
