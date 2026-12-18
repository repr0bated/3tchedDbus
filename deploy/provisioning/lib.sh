#!/bin/sh
# Shared settings for the provisioning procedure. Sourced by every step.
# Operator-only maintenance overrides never select a guest runtime.
set -eu
POOL=${OP_CONTAINER_POOL:-3tched-pool}
POOL_DIR=/var/lib/incus/storage-pools/$POOL
SEED_NAME=${SEED_NAME:-@seed}          # images/<SEED_NAME>; antiX 26.1, systemd (never deleted)
SEED_DIR=$POOL_DIR/images/$SEED_NAME
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO=${OP_REPO:-$(CDPATH= cd -- "$HERE/../.." && pwd)}
# These two programs execute on the host. Never execute a guest's copy,
# a path supplied in the environment, or a binary from a developer checkout.
PROVISION_BUILD=/opt/op-dbus/current/opt/op-build
PROVISION_BIN=$PROVISION_BUILD/target/x86_64-unknown-linux-gnu/release
BIN_ACCEPT=$PROVISION_BIN/op-identity-accept
BIN_OP_CONTAINER=$PROVISION_BIN/op-container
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
  guest_name=$1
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
      and ($c["user.opdbus.session_id"] | strings | length>0)
      and ([$d.sled,$d["identity-sled"]] | map(select(.!=null)) |
           length==1 and .[0].type=="disk" and .[0].pool=="3tched-pool" and .[0].path=="/agent/user"
           and .[0].readonly=="true" and .[0].source==("identity-"+$c["user.opdbus.session_id"]))
      and ([$d[] | select(.path=="/dev/fuse")] |
           length==1 and .[0].type=="unix-char" and .[0].source=="/dev/fuse")
      and ([$d[] | select(.path=="/var/lib/opdbus/plugin-blobs" or .path=="/dev/shm/opdbus/plugin-blobs")] |
           length==1 and .[0].type=="disk" and .[0].readonly=="true" and
           (.[0].source=="/var/lib/opdbus/plugin-blobs" or .[0].source==.[0].path))
      and (if ($d|has("opdbus-views")) then
          $d["opdbus-views"]=={type:"disk",source:("/run/mounts/by-container/"+$name+"/3tchedFS"),path:"/run/mounts/3tchedFS"}
        else ($requires_projection | not) end)
      and $d["opdbus-run"]=={type:"disk",source:("/run/opdbus/ct/"+$name),path:"/run/mounts/opdbus",shift:"true"}
      and all(($d | del(.["opdbus-views"]))[];
          ((.path // "") | test("^/run/mounts($|/(3tchedFS|threetched(FS)?|opdbus/browser)(/|$))") | not))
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

# Preserve the existing runit mount helper's catalog, isolation, capture,
# projection and mode policy. Reject an unknown transport block rather than
# installing a different runner or changing either door.
guest_bus_helper() {
  awk '
    /^[[:space:]]*#/ && /opdbus\/lungs/ {next}
    /^[[:space:]]*socket=""[[:space:]]*$/ || /^[[:space:]]*socket=[[:space:]]*$/ {next}
    /for dir in \/run\/mounts\/opdbus\/lungs \/run\/opdbus\/lungs;[[:space:]]*do/ {
      if (++loops!=1) exit 1
      skip=1
      print "mountpoint -q /run/opdbus/bus && [ -S /run/opdbus/bus/plugins.sock ] && [ ! -L /run/opdbus/bus/plugins.sock ] || exit 1"
      next
    }
    skip {
      if (done && index($0,"$socket") && /-S/) {skip=0; next}
      if (/^[[:space:]]*done[[:space:]]*$/) done=1
      if (++skipped>6 || !/^[[:space:]]*($|#|done|if |then|fi|break|\[|socket=)/) exit 1
      next
    }
    {options+=sub(/--lungs-socket "\$socket"/,"--bus")}
    /\/run\/.*\/lungs|--lungs-socket/ {exit 1}
    {print}
    END {if (skip || loops!=1 || options!=1) exit 1}
  ' "$1"
}

offline_runit_layout() {
  enabled=$R/etc/runit/runsvdir/default
  [ "$(realpath -e "$enabled")" = "$enabled" ] || fail 'unsafe runit service directory'
  for service in op-grpc-bridge 3tchedfs threetchedfs op-tunnel-door; do
    run=$R/etc/sv/$service/run
    offline_guest_file "$run"
    [ -x "$run" ] && [ ! -e "${run%/*}/down" ] &&
      [ "$(readlink "$R/etc/runit/runsvdir/default/$service")" = "/etc/sv/$service" ] ||
      fail "unrecognized runit owner: $service"
    case $service in
      op-grpc-bridge)
        grep -qxF 'exec /usr/local/libexec/op-dbus/bin/op-grpc-bridge guest-ui' "$run" &&
          ! grep -Eq 'OP_UI_|CHAT_UI_DIR|8090' "$run" || fail 'not an existing runit guest-ui';;
      3tchedfs|threetchedfs)
        case $service in 3tchedfs) view=3tchedFS;; *) view=threetchedFS;; esac
        grep -qxF "exec /usr/local/libexec/op-dbus/guest-fuse-view $view" "$run" ||
          fail "unsupported runit mount launcher: $service";;
      op-tunnel-door)
        grep -qE '^[[:space:]]*exec /usr/local/libexec/op-dbus/bin/op-tunnel-door --socket "\$control" --door 10[.]0[.]0[.]2:8090$' "$run" ||
          fail 'unsupported control tunnel runner';;
    esac
  done
  stage=$R/etc/runit/core-services/90-opdbus.sh
  offline_guest_file "$stage"
  grep -qF 'ln -s /run/mounts/opdbus /run/opdbus' "$stage" || fail 'missing guest runtime link'
  helper=$R/usr/local/libexec/op-dbus/guest-fuse-view
  offline_guest_file "$helper"
  [ -x "$helper" ] && grep -qF '/usr/local/libexec/op-dbus/bin/3tched-fs' "$helper" ||
    fail 'unsupported guest FUSE client'
  if ! grep -qF -- '--lungs-socket' "$helper"; then
    grep -qF -- '--bus "$point"' "$helper" && grep -qF '/run/opdbus/bus/plugins.sock' "$helper" ||
      fail 'incomplete runit guest FUSE transport'
  fi
}

offline_guest_layout() {
  units=$R/etc/systemd/system
  settings=$R/etc/op-dbus/env
  for dir in "$settings" \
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
    /lib/systemd/systemd|/usr/lib/systemd/systemd|../lib/systemd/systemd) boot=systemd;;
    *runit-init|*/runit) boot=runit;;
    *) fail 'unsupported guest init owner';;
  esac
  offline_guest_file "$R/usr/local/share/op-browser-ui/index.html"
  projected_tls=0
  for setting in OP_UI_LISTEN CHAT_UI_DIR OP_UI_TLS_CERT_FILE OP_UI_TLS_KEY_FILE; do
    offline_guest_file "$settings/$setting"
    value=$(cat "$settings/$setting")
    case $setting:$value in
      OP_UI_LISTEN:127.0.0.1:8443|CHAT_UI_DIR:/usr/local/share/op-browser-ui) ;;
      OP_UI_TLS_*:/run/mounts/opdbus/browser/perspective.pem)
        # This is the existing host projection, not a file on the cold
        # root. The exact opdbus-run disk is pinned in stopped_guest_root.
        projected_tls=$((projected_tls + 1));;
      OP_UI_TLS_CERT_FILE:/*|OP_UI_TLS_KEY_FILE:/*)
        offline_guest_file "$R$value"
        [ -s "$R$value" ] || fail 'guest TLS material absent';;
      *) fail 'existing guest UI configuration is incompatible; refusing to change it';;
    esac
  done
  if [ "$projected_tls" != 0 ]; then
    browser=/run/opdbus/ct/$guest_name/browser
    bundle=$browser/perspective.pem
    seed_path "$bundle"
    [ "$projected_tls" = 2 ] && [ "$(stat -c %u:%g:%a "${browser%/*}")" = 0:0:755 ] &&
      [ -d "$browser" ] && [ -f "$bundle" ] && [ -s "$bundle" ] &&
      [ "$(stat -c %u:%g:%a:%h "$bundle")" = 0:0:600:1 ] || fail 'unverified browser projection'
    case $(stat -c %u:%g:%a "$browser") in 0:0:700|0:0:755) ;; *) fail 'unsafe browser projection directory';; esac
  fi
  offline_guest_file "$R/etc/fstab"
  awk '!/^[[:space:]]*#/ && NF && ($1=="3tchedFS" || $1=="threetched" ||
       $3=="fuse.3tchedFS" || $2 ~ /^\/run(\/(mounts|opdbus)(\/.*)?)?$/) {exit 1}' "$R/etc/fstab" ||
    fail 'guest fstab competes with the native runtime or FUSE units'
  if [ "$boot" = runit ]; then
    offline_runit_layout
    return 0
  fi
  offline_guest_file "$R/usr/lib/systemd/systemd"
  [ -x "$R/usr/lib/systemd/systemd" ] || fail 'guest systemd is not executable'
  for dir in "$units" "$units/multi-user.target.wants" "$R/etc/tmpfiles.d"; do
    [ -d "$dir" ] && [ "$(realpath -e "$dir")" = "$dir" ] || fail 'unsafe systemd directory'
  done
  for mount in 3tchedFS threetched threetchedFS; do
    for ext in mount automount; do
      file=$units/run-mounts-$mount.$ext
      [ ! -e "$file" ] && [ ! -L "$file" ] || fail 'competing guest systemd mount'
    done
  done
  for unit in op-grpc-bridge 3tchedfs threetchedfs; do
    file=$units/$unit.service
    # A pinned native opdbus-views disk already owns the first view. Its
    # guest service can be disabled or absent; do not install or enable it.
    if [ "$unit" = 3tchedfs ] && [ "$requires_projection" = true ]; then
      if [ -L "$units/multi-user.target.wants/$unit.service" ]; then
        [ "$(realpath -m "$file.d")" = "$file.d" ] || fail 'unsafe projected mount overrides'
        skip=false
        for override in "$file" "$file.d"/*.conf; do
          [ -e "$override" ] || continue
          offline_guest_file "$override"
          if grep -qxF 'ConditionPathExists=!/etc/op-dbus/env/OP_UI_MOUNT_TRANSPORT' "$override"; then skip=true; fi
        done
        [ "$skip" = true ] || fail 'active guest unit competes with the projected mount'
      fi
      continue
    fi
    offline_guest_file "$file"
    case $(readlink "$units/multi-user.target.wants/$unit.service") in
      "../$unit.service"|"/etc/systemd/system/$unit.service") ;;
      *) fail "not an enabled guest $unit.service";;
    esac
    [ "$(realpath -m "$file.d")" = "$file.d" ] || fail 'unsafe guest drop-in directory'
    ui_override=false
    for extra in "$file.d"/*.conf; do
      [ -e "$extra" ] || [ -L "$extra" ] || continue
      offline_guest_file "$extra"
      if [ "$unit" = op-grpc-bridge ]; then
        [ "$ui_override" = false ] && awk '
          /^[[:space:]]*($|#)/ || /^\[Service\]$/ {next}
          /^ExecStartPre=/ && index($0,"mountpoint -q /run/mounts/3tchedFS") {next}
          /^ExecStart=$/ && state==0 {state=1; next}
          $0=="ExecStart=/usr/local/libexec/op-dbus/bin/op-grpc-bridge guest-ui" && state==1 {state=2; next}
          {exit 1}
          END {if (state!=2) exit 1}' "$extra" || fail 'unrecognized guest-ui override'
        ui_override=true
      else
        [ "${extra##*/}" = 10-fuse-first.conf ] &&
          ! grep -Eq '^[[:space:]]*(ExecStart|Environment|EnvironmentFile)=' "$extra" ||
          fail "unsupported override for $unit.service"
      fi
    done
    start=$(awk '/^[[:space:]]*ExecStart[[:space:]]*=/ {n++; sub(/^[^=]*=/,""); print} END {exit n!=1}' "$file") ||
      fail "ambiguous $unit.service command"
    case $unit in
      op-grpc-bridge)
        if [ "$ui_override" = true ]; then
          [ "$start" = /usr/local/libexec/op-dbus/bin/op-grpc-bridge ] &&
            [ "$requires_projection" = true ] || fail 'unexpected base door for guest-ui override'
          continue
        fi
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
    case $start in
      *"/usr/local/libexec/op-dbus/bin/3tched-fs mount "*" --lungs-socket /run/opdbus/lungs/lungs.sock $path"|\
      *"/usr/local/libexec/op-dbus/bin/3tched-fs mount "*" --lungs-socket /run/opdbus/lungs/lungs.sock $path'"|\
      *"/usr/local/libexec/op-dbus/bin/3tched-fs mount "*" --bus $path"|\
      *"/usr/local/libexec/op-dbus/bin/3tched-fs mount "*" --bus $path'") ;;
      *) fail "unsupported $unit.service transport or target";;
    esac
  done
}

# One set of recognized mount owners for planning, refreshing and readback.
# Keep the declared secondary path. No new services, fstab or listener.
offline_guest_clients() {
  if [ "$boot" = runit ]; then
    set -- "$helper"
  else
    set -- "$units/threetchedfs.service"
    if [ "$requires_projection" = false ]; then set -- "$@" "$units/3tchedfs.service"; fi
    for client do
      extra=$client.d/10-fuse-first.conf
      if [ -f "$extra" ]; then set -- "$@" "$extra"; fi
    done
  fi
  for client do
    offline_guest_file "$client"
    if ! grep -qF '/run/opdbus/lungs' "$client"; then
      if grep -qF -- '--lungs-socket' "$client"; then fail 'unknown guest mount transport'; fi
      continue
    fi
    case $action in
      plan) render_guest_client "$client" >/dev/null;;
      apply) fail 'refresh stopped guest FUSE clients before applying the device plan';;
      refresh)
        guest_backup "$client"
        staged=$(mktemp "$client.XXXXXX")
        render_guest_client "$client" >"$staged" || { rm -f -- "$staged"; fail 'unsupported guest mount transport'; }
        chown --reference="$client" "$staged"
        chmod --reference="$client" "$staged"
        mv -T "$staged" "$client"
        ;;
      *) fail 'invalid offline guest action';;
    esac
  done
}

render_guest_client() {
  if [ "$boot" = runit ]; then
    guest_bus_helper "$1"
  else
    awk '
      /^ExecStart=/ {sub(/--lungs-socket \/run\/opdbus\/lungs\/lungs[.]sock/,"--bus")}
      /^ExecStartPre=\/usr\/bin\/test -S / {sub(/\/run\/opdbus\/lungs\/lungs[.]sock/,"/run/opdbus/bus/plugins.sock")}
      /\/run\/opdbus\/lungs|--lungs-socket/ {exit 1}
      {print}
    ' "$1"
  fi
}

guest_backup() {
  [ ! -e "$1.pre-$STAMP" ] && [ ! -L "$1.pre-$STAMP" ] || fail "backup already exists: $1"
  if [ -L "$1" ] || [ -f "$1" ]; then
    cp -aT -- "$1" "$1.pre-$STAMP"
  elif [ -e "$1" ]; then
    fail "unexpected guest file type: $1"
  fi
}


# Canonical paths only. Never resolve a guest's absolute link against the host.
seed_path() {
  case $1 in /*) ;; *) fail 'absolute seed path required';; esac
  case $1/ in */../*|*/./*|*//*) fail 'noncanonical seed path';; esac
  if [ -n "${1%/*}" ]; then seed_path "${1%/*}"; fi
  [ ! -L "$1" ] || fail 'symlink in seed payload path'
}

require_guest_pool() {
  [ "$POOL" = 3tched-pool ] &&
    [ "$(findmnt -rn -M "$POOL_DIR" -o FSTYPE,UUID)" = 'btrfs b6a13d79-ed2d-4057-8d0c-252fb7947f94' ] ||
    fail 'expected the approved mounted native Btrfs pool'
}

require_host_tool() {
  [ -f "$1" ] && [ -x "$1" ] && [ ! -L "$1" ] &&
    [ -f "$PROVISION_BUILD/execution-receipt.json" ] && [ ! -L "$PROVISION_BUILD/execution-receipt.json" ] &&
    jq -e --arg name "${1##*/}" --arg sha "$(sha256sum <"$1" | cut -d' ' -f1)" '
      .exit==0 and .artifact_dir=="/opt/op-build/target/x86_64-unknown-linux-gnu/release"
      and ($sha|test("^[a-f0-9]{64}$")) and .artifacts[$name]==$sha
    ' "$PROVISION_BUILD/execution-receipt.json" >/dev/null ||
    fail "host tool absent or differs from the active release: ${1##*/}"
}

# The published v1 manifest records the GNU tar digest. Only publication and
# approval use this format; op-container verifies the approved native inventory.
guest_payload_tree() {
  LC_ALL=C tar --sort=name --format=gnu --mtime=@0 --numeric-owner -C "$1" -cf - . |
    sha256sum | cut -d' ' -f1
}

# Resolve immutable guest prerequisites one component at a time. Absolute
# targets restart inside the guest, not on the host. Never write via links.
guest_file() {
  local root=$1 rest=$2 dir=$1 part target hops=0
  while [ -n "$rest" ]; do
    part=${rest%%/*}; rest=${rest#"$part"}; rest=${rest#/}
    case $part in
      ''|.) continue;;
      ..) [ "$dir" != "$root" ] || fail 'guest link escapes root'; dir=${dir%/*}; continue;;
    esac
    if [ -L "$dir/$part" ]; then
      hops=$((hops + 1))
      [ "$hops" -le 40 ] || fail 'too many guest links'
      # Preserve trailing newlines, so a link cannot be interpreted as a
      # different, normalized name by command substitution.
      target=$(readlink -n -- "$dir/$part" && printf .) || fail 'unreadable guest link'
      target=${target%.}
      case $target in ''|*[!a-zA-Z0-9+_@./-]*) fail 'unsafe guest link target';; /*) dir=$root;; esac
      rest=$target${rest:+/$rest}
    else
      dir=$dir/$part
      [ -z "$rest" ] || [ -d "$dir" ] || fail "missing guest directory for $2"
    fi
  done
  [ -f "$dir" ] && [ -s "$dir" ] && [ "$(stat -c %u "$dir")" = 0 ] || fail "missing guest prerequisite: $2"
  GUEST_FILE=$dir
}

guest_release() {
  seed_path "$1/etc"
  if [ -L "$1/etc/os-release" ] || [ -e "$1/etc/os-release" ]; then
    guest_file "$1" etc/os-release
  else
    guest_file "$1" usr/lib/os-release
  fi
  [ "$(stat -c %s "$GUEST_FILE")" -le 65536 ] || fail 'oversized guest release declaration'
  GUEST_OS_RELEASE=$GUEST_FILE
}

guest_release_field() {
  awk -F= -v key="$1" '$1==key {if (++n>1 || NF!=2) exit 1; gsub(/^"|"$/, "", $2); print $2}' "$GUEST_OS_RELEASE"
}

# Root operator only. Validate an independently pinned received version
# before constructing a private compatibility-check or approval record.
# Neither the directory name nor the archived receipt is an approval.
guest_runtime_candidate() (
  version=$1 manifest=$2
  payload=$POOL_DIR/guest-payloads/$version/payload
  seed_path "$payload/manifest.json"
  seed_path "$payload/rootfs"
  pin=$("$BIN_OP_CONTAINER" inspect-runtime "$version" "$manifest")
  printf '%s\n' "$pin" | jq -e --arg payload "$payload" --arg digest "$manifest" '
    .payload==$payload and .manifest_sha256==$digest and (.inventory_sha256|test("^[0-9a-f]{64}$"))
  ' >/dev/null || fail 'native receipt pin differs'
  tree=$(guest_payload_tree "$payload/rootfs")
  [ "$(sha256sum <"$payload/manifest.json")" = "$manifest  -" ] &&
    jq -e --arg tree "$tree" --arg version "$version" '
      .version==1 and .init=="systemd" and .tree_sha256==$tree and
      (.execution_sha256[:16]==$version) and
      (.source_commit|test("^[0-9a-f]{40}$")) and
      all(.execution_sha256,.seal_sha256,.catalog_manifest_sha256,.ui_tree_sha256,.nextdns_archive_sha256;
        type=="string" and test("^[0-9a-f]{64}$"))
    ' "$payload/manifest.json" >/dev/null || fail 'received v1 tree or provenance mismatch'
  # Pin the guest ABI as data; never execute guest programs or ldd.
  root=$payload/rootfs
  bin=$root/usr/local/libexec/op-dbus/bin
  abi=$(objdump -p "$bin/3tched-fs" "$bin/op-grpc-bridge" "$bin/op-tunnel-door" \
    "$root/usr/local/libexec/op-dbus/op-guest-backend" "$root/usr/local/bin/op-identity-accept" \
    "$root/usr/local/bin/zcall" "$root/usr/bin/nextdns")
  libs=$(printf '%s\n' "$abi" | awk '$1=="NEEDED" {print $2}' | sort -u | jq -Rsc 'split("\n") | map(select(length>0))')
  glibc=$(printf '%s\n' "$abi" | awk '$NF~/^GLIBC_[0-9]+([.][0-9]+)+$/ {print $NF}' | sort -Vu | tail -n1)
  [ -n "$glibc" ] && printf '%s\n' "$libs" | jq -e 'length>0 and all(.[];test("^[a-zA-Z0-9+_-][a-zA-Z0-9+._-]*$"))' >/dev/null ||
    fail 'unable to pin the guest library ABI'
  jq -e --argjson pin "$pin" --argjson libraries "$libs" --arg glibc "$glibc" '
    select(.phase=="received" and .payload==$pin.payload and .manifest_sha256==$pin.manifest_sha256
      and .source_uuid==$pin.source_uuid and .received_id==$pin.received_id)
    | {phase,finished_at} + $pin + {required_libraries:$libraries,required_glibc:$glibc}
  ' "${payload%/*}/receipt.json"
)

require_guest_payload() {
  require_guest_pool
  require_host_tool "$BIN_OP_CONTAINER"
  GUEST_RUNTIME_PIN=$("$BIN_OP_CONTAINER" current-runtime) || fail 'no verified current guest runtime'
  GUEST_PAYLOAD=$(printf '%s\n' "$GUEST_RUNTIME_PIN" | jq -er '.payload | strings')
  GUEST_PAYLOAD_SHA256=$(printf '%s\n' "$GUEST_RUNTIME_PIN" | jq -er '.manifest_sha256 | select(test("^[a-f0-9]{64}$"))')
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
