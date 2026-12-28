#!/bin/sh
# Shared settings for the provisioning procedure. Sourced by every step.
# Operator-only maintenance overrides never select a guest runtime.
set -eu
POOL=${OP_CONTAINER_POOL:-3tched-pool}
POOL_DIR=/var/lib/incus/storage-pools/$POOL
# Pool identity is the mounted filesystem's FSID. ublk devices carry no blkid
# tag, so findmnt prints no UUID for the pool; read the FSID from Btrfs.
POOL_FSID=${POOL_FSID:-af3c13af-6a50-4b36-8651-f039772dd970}
pool_fsid() { btrfs filesystem show "$1" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "uuid:") { print $(i + 1) }}'; }
pool_fsid_ok() {
  [ "$POOL" = 3tched-pool ] && [ "$(pool_fsid "$POOL_DIR")" = "$POOL_FSID" ]
}
SEED_NAME=${SEED_NAME:-@seed}          # images/<SEED_NAME>; antiX 26.1, systemd (never deleted)
SEED_DIR=$POOL_DIR/images/$SEED_NAME
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO=${OP_REPO:-$(CDPATH= cd -- "$HERE/../.." && pwd)}
# These two programs execute on the host. Never execute a guest's copy,
# a path supplied in the environment, or a binary from a developer checkout.
PROVISION_BUILD=
BIN_ACCEPT=op-identity-accept
BIN_OP_CONTAINER=op-container
# Official NextDNS client release (github.com/nextdns/nextdns).
NEXTDNS_VERSION=${NEXTDNS_VERSION:-1.50.2}
NEXTDNS_SHA256=${NEXTDNS_SHA256:-df65a100940decdd564a37024a8261be566a629c9747a909f70421c616a2575c}
CATALOG=${OP_PLUGIN_CATALOG:-/var/lib/opdbus/plugin-blobs}
TRUST=${OP_DECOY_TRUST_STORE:-/etc/op-dbus/decoy-trust.json}
STAMP=$(date +%Y%m%d-%H%M%S)
LOGDIR=${PROV_LOGDIR:-/home/jeremy/provisioning/runs}
fail() { echo "provisioning: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" = 0 ] || fail "run as root (sudo)"; }
require_gnoppix_member_binding() {
  # Provision this operator pin from the completed human_self exchange.
  # Session and native UUID are stable across an authorized root upgrade.
  local pin=/etc/op-dbus/env/GNOPPIX_MEMBER_BINDING config
  seed_path "$pin"
  [ -f "$pin" ] && [ "$(stat -c '%u:%g:%a:%h' "$pin")" = 0:0:600:1 ] ||
    fail 'protected Gnoppix member binding missing'
  config=$(incus --force-local list Gnoppix --format=json) || fail 'cannot read enrolled guest identity'
  printf '%s\n' "$config" | jq -e --arg session "$1" --arg native "$2" --slurpfile pin "$pin" '
      [.[] | select(.name == "Gnoppix" and .type == "container")] | select(length == 1) |
      .[0].config as $c | $pin[0] |
      (.session_id | strings | length > 0) and (.native_uuid | strings | length > 0) and
      .session_id == $c["user.opdbus.session_id"] and .native_uuid == $c["volatile.uuid"] and
      ($session == "" or .session_id == $session) and ($native == "" or .native_uuid == $native)' >/dev/null ||
    fail 'Gnoppix member binding differs from the approved human identity'
}
log() { echo "[$(date +%H:%M:%S)] $*"; }

stopped_guest_root() {
  case $1 in ''|*[!A-Za-z0-9_-]*|-*) fail 'invalid container name';; esac
  : "${GUEST_NATIVE_UUID:?approved native UUID required}" "${GUEST_ROOT_UUID:?approved root subvolume UUID required}"
  pool_fsid_ok || fail 'unexpected native pool'
  guest_name=$1
  volume=$POOL_DIR/containers/$1
  R=$volume/rootfs
  seed_path "$R"
  [ -d "$R" ] &&
    [ "$(btrfs subvolume show "$volume" | awk '$1=="UUID:" {print $2}')" = "$GUEST_ROOT_UUID" ] &&
    [ "$(btrfs property get -ts "$volume" ro)" = ro=false ] &&
    [ "$(findmnt -rn -T "$R" -o TARGET)" = "$POOL_DIR" ] ||
    fail 'not the approved writable native root'
  guest_uid=$(stat -c %u "$R")
  guest_gid=$(stat -c %g "$R")
  seed_path "$R/etc/op-dbus/env"
  requires_projection=false
  seed_path "$R/etc/op-dbus/env/OP_UI_MOUNT_TRANSPORT"
  if [ -e "$R/etc/op-dbus/env/OP_UI_MOUNT_TRANSPORT" ]; then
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
      and all(($d | del(.root))[]; ((.path // "") + "/") as $prefix |
        $prefix=="/" or all("/usr/local/libexec/op-dbus/","/etc/systemd/system/","/etc/sv/","/etc/runit/";
          . as $managed | (startswith($prefix) or ($prefix | startswith($managed))) | not))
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
  seed_path "$1"
  [ -f "$1" ] && [ "$(stat -c %d "$1")" = "$(stat -c %d "$R")" ] || fail 'missing or unsafe guest file'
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
  seed_path "$enabled"
  [ -d "$enabled" ] || fail 'unsafe runit service directory'
  for service in op-grpc-bridge 3tchedfs threetchedfs op-tunnel-door; do
    run=$R/etc/sv/$service/run
    offline_guest_file "$run"
    [ -x "$run" ] && [ ! -L "${run%/*}/down" ] && [ ! -e "${run%/*}/down" ] &&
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
    seed_path "$dir"
    [ -d "$dir" ] || fail 'unsupported guest layout'
  done
  case $(readlink "$R/sbin") in
    usr/sbin|/usr/sbin) init=$R/usr/sbin/init;;
    '') init=$R/sbin/init;;
    *) fail 'unsupported guest sbin layout';;
  esac
  seed_path "${init%/*}"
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
    seed_path "$dir"
    [ -d "$dir" ] || fail 'unsafe systemd directory'
  done
  for mount in 3tchedFS threetched threetchedFS; do
    for ext in mount automount; do
      file=$units/run-mounts-$mount.$ext
      [ ! -L "$file" ] && [ ! -e "$file" ] || fail 'competing guest systemd mount'
    done
  done
  for unit in op-grpc-bridge 3tchedfs threetchedfs; do
    file=$units/$unit.service
    # Preserve a projected primary's enablement and condition. If present,
    # its dormant launcher still needs the same transport as the active view.
    seed_path "$file.d"
    wanted=$units/multi-user.target.wants/$unit.service
    projected=false
    if [ "$unit" = 3tchedfs ] && [ "$requires_projection" = true ]; then projected=true; fi
    if [ "$projected" = true ] && [ ! -L "$wanted" ] && [ ! -e "$wanted" ]; then
      seed_path "$file"
      [ -e "$file" ] || continue
    else
      case $(readlink "$wanted") in
        "../$unit.service"|"/etc/systemd/system/$unit.service") ;;
        *) fail "not an enabled guest $unit.service";;
      esac
    fi
    offline_guest_file "$file"
    skip=false
    if grep -qxF 'ConditionPathExists=!/etc/op-dbus/env/OP_UI_MOUNT_TRANSPORT' "$file"; then skip=true; fi
    ui_override=false
    for extra in "$file.d"/*.conf; do
      [ -L "$extra" ] || [ -e "$extra" ] || continue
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
      elif [ "$projected" = true ] && grep -qxF 'ConditionPathExists=!/etc/op-dbus/env/OP_UI_MOUNT_TRANSPORT' "$extra"; then
        awk '/^[[:space:]]*($|#)/ || /^\[Unit\]$/ || $0=="ConditionPathExists=!/etc/op-dbus/env/OP_UI_MOUNT_TRANSPORT" {next} {exit 1}' "$extra" ||
          fail 'unsupported projected mount condition'
        skip=true
      else
        [ "${extra##*/}" = 10-fuse-first.conf ] &&
          ! grep -Eq '^[[:space:]]*(ExecStart|Environment|EnvironmentFile)=' "$extra" ||
          fail "unsupported override for $unit.service"
      fi
    done
    if [ "$projected" = true ] && [ -L "$wanted" ] && [ "$skip" != true ]; then
      fail 'active guest unit competes with the projected mount'
    fi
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

# Only these installed clients and launchers can change. Plan runs on the old
# release, before the operator has published or selected the successor.
offline_guest_clients() {
  local action=$1 client extra
  if [ "$boot" = runit ]; then
    set -- "$helper"
  else
    set -- "$units/threetchedfs.service"
    if [ -f "$units/3tchedfs.service" ]; then set -- "$@" "$units/3tchedfs.service"; fi
    for client do
      extra=$client.d/10-fuse-first.conf
      if [ -f "$extra" ]; then set -- "$@" "$extra"; fi
    done
  fi
  for client do
    offline_guest_file "$client"
    case $(stat -c %u:%g:%h:%a "$client") in
      "$guest_uid:$guest_gid:1:"[67][045][045]) ;;
      *) fail 'unsafe guest launcher ownership or mode';;
    esac
    if grep -Eq '^[[:space:]]*[^#[:space:]].*--(session|bus-address|workspace)' "$client"; then
      fail 'unexpected guest identity or transport override'
    fi
    if grep -qF '/run/opdbus/lungs' "$client"; then
      [ "$action" != apply ] || fail 'legacy guest mount transport'
      if [ "$action" = refresh ]; then
        stage_guest_client "$client" launcher
      else
        render_guest_client "$client" >/dev/null || fail 'unsupported guest mount transport'
      fi
    elif grep -qF -- '--lungs-socket' "$client"; then
      fail 'unknown guest mount transport'
    fi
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

# Read dynamic metadata only. In particular, do not run ldd, a guest
# interpreter, or a program supplied by the received runtime.
guest_client_abi() (
  elf=$(readelf -W -h -l -d -V -wN -- "$1") || fail 'cannot inspect received client'
  printf '%s\n' "$elf" | awk '
    /Class: +ELF64$/ {class=1}
    /Machine: +Advanced Micro Devices X86-64$/ {arch=1}
    /Requesting program interpreter: \/lib64\/ld-linux-x86-64.so.2]/ {loader=1}
    /\((RUNPATH|RPATH)\)/ {exit 1}
    END {if (!class || !arch || !loader) exit 1}' || fail 'unsupported guest client ELF or loader path'
  guest_file "$R" lib64/ld-linux-x86-64.so.2 "$guest_uid"
  [ -x "$GUEST_FILE" ] || fail 'guest loader is not executable'
  libs=$(printf '%s\n' "$elf" | awk '$2=="(NEEDED)" {
    if ($NF!~/^\[[A-Za-z0-9+_-][A-Za-z0-9+._-]*\]$/) exit 1
    print substr($NF,2,length($NF)-2); n++
  } END {if (!n) exit 1}') || fail 'invalid dynamic dependencies'
  for lib in $libs; do
    guest_file "$R" "usr/lib/x86_64-linux-gnu/$lib" "$guest_uid"
    defs=$(readelf -W -h -V -wN -- "$GUEST_FILE" 2>/dev/null) || fail "unreadable guest library: $lib"
    required=$(printf '%s\n' "$elf" | awk -v lib="$lib" '
      /File:/ {for (i=1;i<NF;i++) if ($i=="File:") selected=($(i+1)==lib)}
      selected && $2=="Name:" {print $3}')
    printf '%s\n' "$defs" | awk -v required="$required" '
      /Class: +ELF64$/ {class=1}
      /Machine: +Advanced Micro Devices X86-64$/ {arch=1}
      /^Version definition section/ {defs=1; next}
      /^Version / {defs=0}
      defs && /Name:/ {available[$NF]=1}
      END {
        if (!class || !arch) exit 1
        n=split(required,versions)
        for(i=1;i<=n;i++) if (!(versions[i] in available)) exit 1
      }' || fail "guest ABI mismatch: $lib"
  done
)

# A published archive is not an approval. Hold the selector while the
# native owner verifies its receive provenance, immutable inventory and pins.
require_guest_transport() {
  local versions=$POOL_DIR/guest-payloads receipt seal
  seed_path "$versions"
  [ -d "$versions" ] && [ "$(stat -c %u:%g:%a "$versions")" = 0:0:700 ] || fail 'unsafe guest runtime directory'
  exec 6<"$versions"
  flock -sn 6 || fail 'runtime publication in progress'
  require_guest_payload
  receipt=$PROVISION_BUILD/execution-receipt.json
  seal=$PROVISION_BUILD/catalog-seal-receipt.json
  seed_path "$seal"
  jq -e --slurpfile build "$receipt" --slurpfile seal "$seal" \
    --arg execution "$(client_sha "$receipt")" --arg sealed "$(client_sha "$seal")" '
      .execution_sha256==$execution and .seal_sha256==$sealed and .source_commit==$build[0].source_commit
      and ($build[0].plugin_bus["op-session-bus/run"] | test("^[a-f0-9]{64}$"))
      and $seal[0].exit==0 and $seal[0].source_commit==.source_commit
      and $seal[0].source_digest==$build[0].source_digest
      and $seal[0].catalog_manifest_sha256==.catalog_manifest_sha256
    ' "$GUEST_PAYLOAD/manifest.json" >/dev/null || fail 'selected guest runtime does not belong to the live plugins-bus release'
  guest_bin=$R/usr/local/libexec/op-dbus/bin
  payload_bin=$GUEST_PAYLOAD/rootfs/usr/local/libexec/op-dbus/bin
  local binary pin
  for binary in 3tched-fs op-grpc-bridge; do
    pin=$(jq -er --arg name "$binary" '.artifacts[$name] | select(test("^[a-f0-9]{64}$"))' "$receipt")
    seed_path "$payload_bin/$binary"
    [ "$(stat -c %u:%g:%a:%h "$payload_bin/$binary")" = 0:0:755:1 ] &&
      [ "$(client_sha "$payload_bin/$binary")" = "$pin" ] || fail "unapproved guest binary: $binary"
    guest_client_abi "$payload_bin/$binary"
    case $binary in 3tched-fs) fs_pin=$pin;; *) bridge_pin=$pin;; esac
  done
}

client_sha() {
  local result
  result=$(sha256sum <"$1") || fail 'unable to digest client input'
  printf '%s\n' "${result%% *}"
}

guest_binary() {
  offline_guest_file "$1"
  [ "$(stat -c %u:%g:%a:%h "$1")" = "$guest_uid:$guest_gid:755:1" ] ||
    fail "unsafe installed client: ${1##*/}"
}

guest_transport_ready() {
  offline_guest_layout
  offline_guest_clients apply
  guest_binary "$guest_bin/3tched-fs"
  guest_binary "$guest_bin/op-grpc-bridge"
  [ "$(client_sha "$guest_bin/3tched-fs")" = "$fs_pin" ] &&
    [ "$(client_sha "$guest_bin/op-grpc-bridge")" = "$bridge_pin" ] ||
    fail 'guest binaries differ from the approved plugins-bus release; refresh both clients first'
}

# Each rollback file is private, non-executable and outside every guest root.
# Prepare every replacement and sync all originals before the first rename.
stage_guest_client() {
  local src=$1 kind=$2 old mode new staged backup
  client_no=$((client_no + 1))
  backup=$rollback/$client_no
  staged=$work/$client_no
  old=$(client_sha "$src")
  mode=$(stat -c %a "$src")
  : >"$backup"
  cp --reflink=always -T -- "$src" "$backup"
  [ "$(stat -c %u:%g:%a:%h "$backup")" = 0:0:600:1 ] && [ "$(client_sha "$backup")" = "$old" ] ||
    fail 'unsafe or incomplete client backup'
  if [ "$kind" = launcher ]; then
    render_guest_client "$src" >"$staged" || fail 'unsupported guest mount transport'
    new=$(client_sha "$staged")
  else
    cp --reflink=always -T -- "$payload_bin/${src##*/}" "$staged"
    new=$kind
  fi
  chown "$guest_uid:$guest_gid" "$staged"
  chmod "$mode" "$staged"
  [ "$(client_sha "$staged")" = "$new" ] || fail 'staged client digest mismatch'
  printf '%s %s %s %s %s\n' "$client_no" "$mode" "$old" "$new" "${src#"$R"/}" >>"$rollback/files"
}

refresh_guest_transport() (
  umask 077
  local parent=$POOL_DIR/guest-staging
  seed_path "$parent"
  [ -d "$parent" ] && [ "$(stat -c %u:%g:%a "$parent")" = 0:0:700 ] &&
    [ "$(findmnt -rn -T "$parent" -o TARGET)" = "$POOL_DIR" ] || fail 'unsafe operator staging directory'
  guest_binary "$guest_bin/3tched-fs"
  guest_binary "$guest_bin/op-grpc-bridge"
  rollback=$(mktemp -d "$parent/guest-bus-$GUEST_ROOT_UUID.XXXXXXXX")
  printf '  operator rollback: %s\n' "$rollback"
  jq -n --arg name "$guest_name" --arg uuid "$GUEST_NATIVE_UUID" --arg root "$GUEST_ROOT_UUID" \
    --arg uid "$guest_uid" --arg gid "$guest_gid" --argjson runtime "$GUEST_RUNTIME_PIN" \
    '{name:$name,native_uuid:$uuid,root_uuid:$root,uid:$uid,gid:$gid,runtime:$runtime}' >"$rollback/intent.json"
  work=$(mktemp -d "$R/.guest-bus.XXXXXXXX")
  trap 'rm -rf -- "$work"' EXIT
  client_no=0
  stage_guest_client "$guest_bin/3tched-fs" "$fs_pin"
  stage_guest_client "$guest_bin/op-grpc-bridge" "$bridge_pin"
  offline_guest_clients refresh
  sync -f "$rollback"
  stopped_guest_root "$guest_name"
  while read -r number mode old new path; do
    offline_guest_file "$R/$path"
    [ "$(client_sha "$R/$path")" = "$old" ] &&
      [ "$(stat -c %u:%g:%a:%h "$R/$path")" = "$guest_uid:$guest_gid:$mode:1" ] || fail 'guest client changed'
    mv -T --no-copy -- "$work/$number" "$R/$path"
    [ "$(client_sha "$R/$path")" = "$new" ] &&
      [ "$(stat -c %u:%g:%a:%h "$R/$path")" = "$guest_uid:$guest_gid:$mode:1" ] || fail 'installed client differs'
  done <"$rollback/files"
  sync -f "$R"
  stopped_guest_root "$guest_name"
  guest_transport_ready
  touch "$rollback/complete"
  sync -f "$rollback"
)


# Canonical paths only. Never resolve a guest's absolute link against the host.
seed_path() {
  case $1 in /*) ;; *) fail 'absolute seed path required';; esac
  case $1/ in */../*|*/./*|*//*) fail 'noncanonical seed path';; esac
  if [ -n "${1%/*}" ]; then seed_path "${1%/*}"; fi
  [ ! -L "$1" ] || fail 'symlink in seed payload path'
}

require_guest_pool() {
  [ "$(findmnt -rn -M "$POOL_DIR" -o FSTYPE)" = btrfs ] && pool_fsid_ok ||
    fail 'expected the approved mounted native Btrfs pool'
}

# Same committed readonly lower as boot-golden.sh. The activation overlay
# need not expose the build tools. Never fall back to a checkout or candidate.
require_host_tool() {
  local state=/mnt/@upper/golden-state.json lock=/mnt/@upper/.golden.lock
  local setting=/etc/op-dbus/env/GOLDEN_FSID live fsid tool name=${1##*/}
  case $name in op-identity-accept|op-container) ;; *) fail 'unknown host tool';; esac
  if [ -z "$PROVISION_BUILD" ]; then
    seed_path "$lock"; seed_path "$state"; seed_path "$setting"
    [ -f "$lock" ] && [ -f "$state" ] && [ -f "$setting" ] &&
      [ "$(stat -c %u:%g:%a "$setting")" = 0:0:600 ] || fail 'release selection missing'
    for tool in "$lock" "$state"; do
      case $(stat -c %u:%g:%a:%h "$tool") in 0:0:6[04][04]:1) ;; *) fail 'unprotected release selection';; esac
    done
    exec 7<"$lock"
    flock -sn 7 || fail 'release change in progress'
    fsid=$(cat "$setting")
    live=$(jq -er --arg fsid "$fsid" 'select(.version==2 and .fsid==$fsid and .live.readonly==true)
      | .live.path | select(test("^/mnt/@upper/golden-release-[a-zA-Z0-9.]+/os$"))' "$state") ||
      fail 'invalid committed release'
    seed_path "$live"
    [ "$(findmnt -rn -T "$live" -o FSTYPE,UUID,TARGET)" = "btrfs $fsid /mnt" ] &&
      [ "$(btrfs property get -ts "$live" ro)" = ro=true ] &&
      [ "$(btrfs subvolume show "$live" | awk '$1=="UUID:" {print $2}')" = "$(jq -er .live.uuid "$state")" ] &&
      [ "$(btrfs inspect-internal rootid "$live")" = "$(jq -er .live.id "$state")" ] || fail 'wrong release snapshot'
    PROVISION_BUILD=$live/opt/op-build
    seed_path "$PROVISION_BUILD/execution-receipt.json"
    [ -f "$PROVISION_BUILD/execution-receipt.json" ] &&
      [ "$(stat -c %d "$PROVISION_BUILD/execution-receipt.json")" = "$(stat -c %d "$live")" ] ||
      fail 'release receipt outside the committed snapshot'
  fi
  tool=$PROVISION_BUILD/target/x86_64-unknown-linux-gnu/release/$name
  seed_path "$tool"
  [ -f "$tool" ] && [ "$(stat -c %u:%g:%a "$tool")" = 0:0:755 ] &&
    [ "$(stat -c %d "$tool")" = "$(stat -c %d "${PROVISION_BUILD%/opt/op-build}")" ] &&
    jq -e --slurpfile state "$state" --arg name "$name" --arg sha "$(client_sha "$tool")" '
      .exit==0 and .artifact_dir=="/opt/op-build/target/x86_64-unknown-linux-gnu/release"
      and .source_commit==$state[0].live.commit and .source_digest==$state[0].live.source_digest
      and ($sha|test("^[a-f0-9]{64}$")) and .artifacts[$name]==$sha
    ' "$PROVISION_BUILD/execution-receipt.json" >/dev/null ||
    fail "host tool absent or differs from the active release: $name"
  case $name in op-identity-accept) BIN_ACCEPT=$tool;; op-container) BIN_OP_CONTAINER=$tool;; esac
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
  [ -f "$dir" ] && [ -s "$dir" ] && [ "$(stat -c %u "$dir")" = "${3:-0}" ] &&
    [ "$(stat -c %d "$dir")" = "$(stat -c %d "$root")" ] || fail "missing guest prerequisite: $2"
  case $(stat -c %a "$dir") in [0-7][0145][0145]) ;; *) fail "unsafe guest prerequisite: $2";; esac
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
    "$root/usr/local/bin/zcall" "$root/usr/bin/nextdns" \
    $([ ! -e "$root/usr/local/libexec/op-dbus/threetched/threetched" ] ||
      printf '%s' "$root/usr/local/libexec/op-dbus/threetched/threetched"))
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
