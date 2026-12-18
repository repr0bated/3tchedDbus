#!/bin/sh
# Shared settings for the provisioning procedure. Sourced by every step.
# Override any value in the environment before running a step.
set -eu
POOL=${OP_CONTAINER_POOL:-3tched-pool}
POOL_DIR=/var/lib/incus/storage-pools/$POOL
SEED_NAME=${SEED_NAME:-@seed}          # images/<SEED_NAME>; antiX 26.1, systemd (never deleted)
SEED_DIR=$POOL_DIR/images/$SEED_NAME
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO=${OP_REPO:-$(CDPATH= cd -- "$HERE/../.." && pwd)}
# Use one release for the guest mount, door and receipt verifier.
GUEST_RELEASE=${GUEST_RELEASE:-/opt/op-dbus/current}
GUEST_ARTIFACTS=$GUEST_RELEASE/opt/op-build/target/x86_64-unknown-linux-gnu/release
BIN_3TCHED_FS=${BIN_3TCHED_FS:-$GUEST_ARTIFACTS/3tched-fs}
BIN_BRIDGE=${BIN_BRIDGE:-$GUEST_ARTIFACTS/op-grpc-bridge}
BIN_ZCALL=${BIN_ZCALL:-$GUEST_ARTIFACTS/zcall}
BIN_TUNNEL_DOOR=${BIN_TUNNEL_DOOR:-$GUEST_ARTIFACTS/op-tunnel-door}
BIN_ACCEPT=${BIN_ACCEPT:-$GUEST_ARTIFACTS/op-identity-accept}
BIN_OP_CONTAINER=${BIN_OP_CONTAINER:-$REPO/target/release/op-container}
# Official NextDNS client release (github.com/nextdns/nextdns).
NEXTDNS_VERSION=${NEXTDNS_VERSION:-1.50.2}
NEXTDNS_SHA256=${NEXTDNS_SHA256:-df65a100940decdd564a37024a8261be566a629c9747a909f70421c616a2575c}
CATALOG=${OP_PLUGIN_CATALOG:-/var/lib/opdbus/plugin-blobs}
TRUST=${OP_DECOY_TRUST_STORE:-/etc/op-dbus/decoy-trust.json}
STAMP=$(date +%Y%m%d-%H%M%S)
LOGDIR=${PROV_LOGDIR:-/home/jeremy/provisioning/runs}
fail() { echo "provisioning: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" = 0 ] || fail "run as root (sudo)"; }
log() { echo "[$(date +%H:%M:%S)] $*"; }

stopped_guest_root() {
  case $1 in ''|*[!A-Za-z0-9_-]*|-*) fail 'invalid container name';; esac
  : "${GUEST_NATIVE_UUID:?approved native UUID required}" "${GUEST_ROOT_UUID:?approved root subvolume UUID required}"
  [ "$POOL" = 3tched-pool ] && [ "$(findmnt -rn -M "$POOL_DIR" -o UUID)" = b6a13d79-ed2d-4057-8d0c-252fb7947f94 ] ||
    fail 'unexpected native pool'
  volume=$POOL_DIR/containers/$1
  R=$volume/rootfs
  [ "$(realpath -e "$R")" = "$R" ] &&
    [ "$(btrfs subvolume show "$volume" | awk '$1=="UUID:" {print $2}')" = "$GUEST_ROOT_UUID" ] &&
    [ "$(btrfs property get -ts "$volume" ro)" = ro=false ] &&
    [ "$(findmnt -rn -T "$R" -o TARGET)" = "$POOL_DIR" ] ||
    fail 'not the approved writable native root'
  guest_uid=$(stat -c %u "$R")
  guest_gid=$(stat -c %g "$R")
  requires_projection=false
  if [ -e "$R/etc/op-dbus/env/OP_UI_MOUNT_TRANSPORT" ] || [ -L "$R/etc/op-dbus/env/OP_UI_MOUNT_TRANSPORT" ]; then
    requires_projection=true
  fi
  incus --force-local query "/1.0/instances/$1?project=default" |
    jq -e --argjson requires_projection "$requires_projection" --arg name "$1" --arg uuid "$GUEST_NATIVE_UUID" --argjson uid "$guest_uid" --argjson gid "$guest_gid" '
      .config as $c | .expanded_devices as $d |
      ($c["volatile.idmap.base"] | tonumber) as $base |
      ($c["volatile.idmap.current"] | fromjson) as $map |
      ($c["volatile.last_state.idmap"] | fromjson) as $disk_map |
      .name==$name and .type=="container" and .status=="Stopped"
      and ($uuid | test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"))
      and $c["volatile.uuid"]==$uuid and .expanded_config["security.idmap.isolated"]=="true"
      and $d.root.type=="disk" and $d.root.pool=="3tched-pool" and $d.root.path=="/"
      and $d.sled.type=="disk" and $d.sled.pool=="3tched-pool" and $d.sled.path=="/agent/user"
      and $d.sled.readonly=="true"
      and ($c["user.opdbus.session_id"] | strings | length>0)
      and $d.sled.source==("identity-"+$c["user.opdbus.session_id"])
      and (($c["raw.lxc"] // "") | test("lxc[.]init[.]cmd") | not)
      and $d.fuse.type=="unix-char" and $d.fuse.path=="/dev/fuse" and $d.fuse.source=="/dev/fuse"
      and $d.catalog.type=="disk" and $d.catalog.readonly=="true"
      and $d.catalog.path=="/var/lib/opdbus/plugin-blobs" and $d.catalog.source=="/var/lib/opdbus/plugin-blobs"
      and (if ($d|has("opdbus-views")) then
          $d["opdbus-views"]=={type:"disk",source:("/run/mounts/by-container/"+$name+"/3tchedFS"),path:"/run/mounts/3tchedFS"}
        else ($requires_projection | not) end)
      and all(($d | del(.["opdbus-views"]))[];
          ((.path // "") | test("^/run/mounts($|/(3tchedFS|threetched(FS)?)(/|$))") | not))
      and $base>=65536 and $map==($c["volatile.idmap.next"] | fromjson)
      and ($map | length==2 and all(.[]; .Nsid==0 and .Hostid==$base and .Maprange==65536)
           and any(.Isuid==true and .Isgid==false) and any(.Isgid==true and .Isuid==false))
      and (if $disk_map==[] then $uid==0 and $gid==0
           else $disk_map==$map and $uid==$base and $gid==$base end)' >/dev/null ||
    fail 'stopped identity, native UUID or root ownership differs'
}

# Offline maintenance is a transport change, not provisioning a new listener.
# Never source guest files, execute guest code or follow guest absolute links.
offline_guest_file() {
  [ -f "$1" ] && [ "$(realpath -e "$1")" = "$1" ] || fail 'missing or unsafe guest file'
}

offline_guest_layout() (
  units=$R/etc/systemd/system
  settings=$R/etc/op-dbus/env
  for dir in "$units" "$units/multi-user.target.wants" "$settings" "$R/etc/tmpfiles.d" \
             "$R/usr/local/share/op-browser-ui/assets" "$R/usr/local/libexec/op-dbus/bin" "$R/usr/local/bin"; do
    [ -d "$dir" ] && [ "$(realpath -e "$dir")" = "$dir" ] || fail 'unsupported guest layout'
  done
  case $(readlink "$R/sbin") in
    usr/sbin|/usr/sbin) init=$R/usr/sbin/init;;
    '') init=$R/sbin/init;;
    *) fail 'unsupported guest sbin layout';;
  esac
  [ "$(realpath -e "${init%/*}")" = "${init%/*}" ] || fail 'unsafe guest init directory'
  case $(readlink "$init") in
    /lib/systemd/systemd|/usr/lib/systemd/systemd|../lib/systemd/systemd) ;;
    *) fail 'only an existing systemd guest is eligible';;
  esac
  offline_guest_file "$R/usr/lib/systemd/systemd"
  [ -x "$R/usr/lib/systemd/systemd" ] || fail 'guest systemd is not executable'
  offline_guest_file "$R/usr/local/share/op-browser-ui/index.html"
  for setting in OP_UI_LISTEN CHAT_UI_DIR OP_UI_TLS_CERT_FILE OP_UI_TLS_KEY_FILE; do
    offline_guest_file "$settings/$setting"
    value=$(cat "$settings/$setting")
    case $setting:$value in
      OP_UI_LISTEN:127.0.0.1:8443|CHAT_UI_DIR:/usr/local/share/op-browser-ui) ;;
      OP_UI_TLS_CERT_FILE:/*|OP_UI_TLS_KEY_FILE:/*)
        offline_guest_file "$R$value"
        [ -s "$R$value" ] || fail 'guest TLS material absent';;
      *) fail 'existing guest UI configuration is incompatible; refusing to change it';;
    esac
  done
  offline_guest_file "$R/etc/fstab"
  awk '!/^[[:space:]]*#/ && NF && ($1=="3tchedFS" || $1=="threetched" ||
       $3=="fuse.3tchedFS" || $2 ~ /^\/run(\/(mounts|opdbus)(\/.*)?)?$/) {exit 1}' "$R/etc/fstab" ||
    fail 'guest fstab competes with the native runtime or FUSE units'
  for mount in 3tchedFS threetched threetchedFS; do
    for ext in mount automount; do
      file=$units/run-mounts-$mount.$ext
      [ ! -e "$file" ] && [ ! -L "$file" ] || fail 'competing guest systemd mount'
    done
  done
  for unit in op-grpc-bridge 3tchedfs threetchedfs; do
    file=$units/$unit.service
    offline_guest_file "$file"
    case $(readlink "$units/multi-user.target.wants/$unit.service") in
      "../$unit.service"|"/etc/systemd/system/$unit.service") ;;
      *) fail "not an enabled guest $unit.service";;
    esac
    [ "$(realpath -m "$file.d")" = "$file.d" ] || fail 'unsafe guest drop-in directory'
    for extra in "$file.d"/*.conf; do
      [ -e "$extra" ] || [ -L "$extra" ] || continue
      offline_guest_file "$extra"
      [ "$unit" != op-grpc-bridge ] && [ "${extra##*/}" = 10-fuse-first.conf ] &&
        ! grep -Eq '^[[:space:]]*(ExecStart|Environment|EnvironmentFile)=' "$extra" ||
        fail "unsupported override for $unit.service"
    done
    start=$(awk '/^[[:space:]]*ExecStart[[:space:]]*=/ {n++; sub(/^[^=]*=/,""); print} END {exit n!=1}' "$file") ||
      fail "ambiguous $unit.service command"
    case $unit in
      op-grpc-bridge)
        [ "$start" = '/usr/local/libexec/op-dbus/bin/op-grpc-bridge guest-ui' ] &&
          awk '/^[[:space:]]*(Environment|EnvironmentFile|PassEnvironment)[[:space:]]*=/ {exit 1}
            /\/run\/mounts\/threetchedFS/ && !/^(ExecStartPre=\/usr\/bin\/mountpoint -q |ConditionPathIsMountPoint=)\/run\/mounts\/threetchedFS$/ {exit 1}' "$file" ||
          fail 'not a dedicated guest-ui owner; a control door requires separate approval';;
      3tchedfs) path=/run/mounts/3tchedFS;;
      threetchedfs)
        case $start in
          *' /run/mounts/threetchedFS'|*" /run/mounts/threetchedFS'") path=/run/mounts/threetchedFS;;
          *) path=/run/mounts/threetched;;
        esac;;
    esac
    [ "$unit" != op-grpc-bridge ] || continue
    case ${start%\"} in
      *"/usr/local/libexec/op-dbus/bin/3tched-fs mount "*" --lungs-socket /run/opdbus/lungs/lungs.sock $path"|\
      *"/usr/local/libexec/op-dbus/bin/3tched-fs mount "*" --lungs-socket /run/opdbus/lungs/lungs.sock $path'"|\
      *"/usr/local/libexec/op-dbus/bin/3tched-fs mount "*" --bus $path"|\
      *"/usr/local/libexec/op-dbus/bin/3tched-fs mount "*" --bus $path'") ;;
      *) fail "unsupported $unit.service transport or target";;
    esac
  done
)

guest_backup() {
  [ ! -e "$1.pre-$STAMP" ] && [ ! -L "$1.pre-$STAMP" ] || fail "backup already exists: $1"
  if [ -L "$1" ] || [ -f "$1" ]; then
    cp -aT -- "$1" "$1.pre-$STAMP"
  elif [ -e "$1" ]; then
    fail "unexpected guest file type: $1"
  fi
}

# Seed builders copy the guest SPA, not the host dashboard. Use the same
# receipt and tree checks as the Golden native-seed finalizer.
install_guest_ui() {
  bash -euo pipefail -s -- "$REPO" "$GUEST_RELEASE" "$1" <<'GUEST_UI'
die() { echo "guest UI: $*" >&2; exit 1; }
source "$1/deploy/lib/golden/ui-stage.sh"
ui_require_container_ui "$2"
verify_ui_stage "$2"
ui_validate_guest_tree "$2$UI_GUEST_STAGE"
dest=$3$UI_GUEST_STAGE
[[ $(realpath -m "$dest") == "$dest" ]] || die 'unsafe seed UI destination'
ui_sync_tree "$2$UI_GUEST_STAGE" "$dest"
ui_validate_guest_tree "$dest"
[[ $(ui_tree_sha256 "$dest") == "$(jq -er .ui.tree_sha256 "$2/opt/op-build/execution-receipt.json")" ]] ||
  die 'guest UI differs from the release'
GUEST_UI
}

install_seed_clients() {
  root=$1
  for binary in 3tched-fs op-grpc-bridge zcall; do
    case $binary in
      zcall) dest=$root/usr/local/bin/$binary;;
      *) dest=$root/usr/local/libexec/op-dbus/bin/$binary;;
    esac
    sha=$(jq -er --arg name "$binary" 'select(.exit==0) | .artifacts[$name] | select(test("^[a-f0-9]{64}$"))' \
      "$GUEST_RELEASE/opt/op-build/execution-receipt.json")
    install -D -m 0755 "$GUEST_ARTIFACTS/$binary" "$dest"
    [ "$(sha256sum "$dest" | cut -d' ' -f1)" = "$sha" ] || fail "$binary differs from the release"
  done
  install_guest_ui "$root"
  write_guest_bridge_settings "$root"
}

# guest-ui reads one setting per file. TLS material stays in the guest.
write_guest_bridge_settings() {
  root=$1
  settings=$root/etc/op-dbus/env
  [ "$(realpath -m "$settings")" = "$settings" ] || fail 'unsafe guest settings directory'
  install -d -o "${2:-0}" -g "${3:-0}" -m 0700 "$settings"
  while read -r name value; do
    [ ! -L "$settings/$name" ] || fail "unsafe guest setting $name"
    staged=$(mktemp "$settings/.$name.XXXXXX")
    printf '%s\n' "$value" >"$staged"
    chown "${2:-0}:${3:-0}" "$staged"
    chmod 0600 "$staged"
    mv -T "$staged" "$settings/$name"
  done <<'SETTINGS'
OP_UI_LISTEN 127.0.0.1:8443
OP_UI_TLS_CERT_FILE /var/lib/op-dbus/door-tls/door.crt
OP_UI_TLS_KEY_FILE /var/lib/op-dbus/door-tls/door.key
CHAT_UI_DIR /usr/local/share/op-browser-ui
SETTINGS
}
