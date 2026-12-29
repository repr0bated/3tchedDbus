#!/bin/sh
# Step 3: provision ONE identity container (the container IS the identity).
#   30-provision-container.sh new <wireguard_pubkey> <issued_identity.iid1> [NAME]
#       ordinary guest only: approved clean OS + current received runtime
#   30-provision-container.sh new-builder
#       shared worker only: dedicated distribution pins + issued agents identity
#   30-provision-container.sh new-control-plane <wireguard_pubkey> <issued_identity.iid1>
#       configured service only: separately pinned Ubuntu Resolute + same runtime
#   30-provision-container.sh complete <NAME>
#       an existing container that already carries its identity sled
#       (e.g. 3xcontrolchatbot): verify the sled, set the session labels and
#       add the missing devices. Idempotent; prints every change.
# Offline migration only, under exclusive lifecycle maintenance:
#   complete --plugins-bus SESSION   (print plan digest; no changes)
#   complete --plugins-bus SESSION SHA256   (apply approved digest once)
# Pin GUEST_NATIVE_UUID and GUEST_ROOT_UUID from the approved identity binding.
# Stop first; plan, publish/select, refresh the clients with step 37,
# migrate, then start through the identity owner. Never start on an unknown
# outcome. Restore the matching prior release and guest backups before rollback.
# Nothing is started unless START=1. Nothing is deleted. A failure leaves the
# stopped container for inspection. Never reuse an interrupted placeholder.
if [ "${1:-}" = --subsidiary ]; then
  shift
  exec "$(dirname -- "$0")/31-provision-subsidiary.sh" "$@"
fi
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset OP_REPO
. "$(dirname -- "$0")/lib.sh"; need_root
# The same root-controlled deployment settings as the host bridge. Read
# only the required files, not the entire environment or secret store.
operator_setting() {
  for dir in /etc /etc/op-dbus /etc/op-dbus/env; do
    case $(stat -c %u:%g:%a -- "$dir") in
      0:0:[0-7][0145][0145]) ;;
      *) fail 'unprotected deployment settings directory';;
    esac
  done
  path=/etc/op-dbus/env/$1
  seed_path "$path"
  [ -f "$path" ] && [ -s "$path" ] || fail "missing deployment setting: $1"
  case $1:$(stat -c %u:%g:%a:%h "$path") in
    *:0:0:600:1|op-chatbot-*:0:0:64[04]:1) ;;
    *) fail "unsafe deployment setting: $1";;
  esac
  cat -- "$path"
}
require_host_tool "$BIN_ACCEPT"
session_of() {
  derived=$("$BIN_ACCEPT" derive --pubkey "$1") || fail 'cannot derive identity'
  session=${derived%% *}
  [ "${#session}" = 36 ] && printf '%s\n' "$session" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' ||
    fail 'noncanonical session'
  printf '%s\n' "$session"
}
require_resolute() {
  seed_path "$1/rootfs"
  guest_release "$1/rootfs"
  id=$(guest_release_field ID) || fail 'invalid OS declaration'
  version=$(guest_release_field VERSION_ID) || fail 'invalid OS version'
  codename=$(guest_release_field VERSION_CODENAME) || fail 'invalid OS codename'
  [ "$id" = ubuntu ] && [ "$version" = 26.04 ] && [ "$codename" = resolute ] ||
    fail 'the configured control-plane service requires Ubuntu 26.04 Resolute'
}
if [ "${1:-}" = new ] || [ "${1:-}" = new-control-plane ] || [ "${1:-}" = new-builder ]; then
  if [ "$1" = new-builder ]; then
    [ "$#" = 1 ] || fail 'new-builder only accepts the owner-issued agents identity'
    service=/var/lib/opdbus-release/identity-agents
    seed_path "$service"
    [ -d "$service" ] && [ "$(stat -c %u:%g:%a "$service")" = 0:0:700 ] ||
      fail 'owner must first issue the agents service identity'
    for file in "$service/wireguard_pubkey" "$service/issued_identity.iid1"; do
      seed_path "$file"
      [ -s "$file" ] && [ -f "$file" ] && [ "$(stat -c %u:%g:%a:%h "$file")" = 0:0:600:1 ] ||
        fail 'unsafe or incomplete agents identity receipt'
    done
    KEY=$(cat "$service/wireguard_pubkey")
    ISSUED=$service/issued_identity.iid1
  else
    [ "$#" = 3 ] || { [ "$1" = new ] && [ "$#" = 4 ]; } || fail 'expected pubkey, IID1 and (ordinary only) optional NAME'
    KEY=${2:?pubkey}; ISSUED=${3:?issued_identity.iid1}
  fi
  CHATBOT_KEY=$(operator_setting op-chatbot-wireguard-pubkey)
  printf '%s\n' "$CHATBOT_KEY" | grep -Eq '^[A-Za-z0-9+/]{43}=$' &&
    [ "${#CHATBOT_KEY}" = 44 ] && [ ! -e /etc/op-dbus/secrets/op-chatbot-wireguard-pubkey ] ||
    fail 'ambiguous control-plane identity configuration'
  SESSION=$(session_of "$KEY")
  CONTROL=$(session_of "$CHATBOT_KEY")
  if [ "$1" = new-control-plane ]; then
    [ "$KEY" = "$CHATBOT_KEY" ] && [ "$SESSION" = "$CONTROL" ] ||
      fail 'only the configured service identity may use the control-plane owner'
    selection=op-identity-control-plane
    NAME=Malkovich
  else
    [ "$KEY" != "$CHATBOT_KEY" ] && [ "$SESSION" != "$CONTROL" ] ||
      fail 'configured control-plane identity requires its dedicated provisioning owner'
    if [ "$1" = new-builder ]; then
      selection=op-identity-builder
      NAME=agents
    else
      selection=op-identity-distro
      NAME=${4:-}
      [ "$NAME" != Malkovich ] || fail 'reserved container name'
    fi
  fi
  SEED_NAME=$(operator_setting "$selection-seed-name")
  SEED_UUID=$(operator_setting "$selection-subvolume-uuid")
  SEED_ID=$(operator_setting "$selection-subvolume-id")
  SEED_SHA=$(operator_setting "$selection-metadata-sha256")
  if [ "$1" = new-builder ]; then
    POOL_FSID=$(operator_setting op-identity-builder-pool-fsid)
  else
    POOL_FSID=$(operator_setting op-identity-pool-fsid)
  fi
  require_guest_payload
  case $SEED_NAME in @*[!A-Za-z0-9._-]*|@|@import-*|@golden-*) fail 'unsafe distribution name';; @*) ;; *) fail 'expected a distribution image';; esac
  SEED_DIR=$POOL_DIR/images/$SEED_NAME
  seed_path "$SEED_DIR/metadata.yaml"
  pool_fsid_ok &&
    [ "$(findmnt -rn -T "$SEED_DIR" -o TARGET)" = "$POOL_DIR" ] &&
    [ "$(btrfs property get -ts "$SEED_DIR" ro)" = ro=true ] &&
    [ "$(btrfs subvolume show "$SEED_DIR" | awk '$1=="UUID:" {print $2}')" = "$SEED_UUID" ] &&
    [ "$(btrfs inspect-internal rootid "$SEED_DIR")" = "$SEED_ID" ] &&
    [ -f "$SEED_DIR/metadata.yaml" ] && [ "$(sha256sum <"$SEED_DIR/metadata.yaml")" = "$SEED_SHA  -" ] &&
    grep -qxF '  distro_only: "true"' "$SEED_DIR/metadata.yaml" || fail 'wrong pinned distribution'
  if [ "$1" = new-control-plane ]; then require_resolute "$SEED_DIR"; fi
  TRUST=/etc/op-dbus/decoy-trust.json
  CATALOG=/var/lib/opdbus/plugin-blobs
  [ "$(sha256sum <"$CATALOG/.manifest.json")" = "$(jq -er .catalog_manifest_sha256 "$GUEST_PAYLOAD/manifest.json")  -" ] ||
    fail 'selected guest runtime does not match the mounted plugin catalog'
  incus() { command incus --force-local --project default "$@"; }
else
  CHATBOT_KEY=
  if [ -e /etc/op-dbus/env/op-chatbot-wireguard-pubkey ]; then
    CHATBOT_KEY=$(operator_setting op-chatbot-wireguard-pubkey)
  fi
fi
unset OP_CHATBOT_TUNNEL_LEGACY
if [ "${1:-}" != new ] && [ "${1:-}" != new-builder ] && [ -e /etc/op-dbus/env/op-chatbot-tunnel-legacy ]; then
  OP_CHATBOT_TUNNEL_LEGACY=$(operator_setting op-chatbot-tunnel-legacy)
fi
[ -r "$TRUST" ] || fail "decoy trust store $TRUST absent"
# Unprivileged (isolated idmap) containers must traverse the pool containers
# dir to mount their credentials; Incus creates it 0711. 0700 makes every start
# fail with "Permission denied ... .incus-systemd-credentials".
[ "$(stat -c %a "$POOL_DIR/containers")" = 711 ] || fail "$POOL_DIR/containers is mode $(stat -c %a "$POOL_DIR/containers"), Incus needs 0711"

dev_has() { incus config device get "$1" "$2" type >/dev/null 2>&1; }
dev_add() { n=$1; d=$2; shift 2
  if dev_has "$n" "$d"; then echo "  device $d present"; else incus config device add "$n" "$d" "$@" >/dev/null; echo "  + device $d $*"; fi; }
labelled() { incus list -f csv -c n "user.opdbus.session_id=$1"; }
verify_sled() { # dir session key
  [ "$(tr -d '\n' <"$1/session_id")" = "$2" ] || fail "sled session_id differs from $2"
  t=$(mktemp); rm -f "$t"
  "$BIN_ACCEPT" --issued "$1/issued_identity.iid1" --pubkey "$3" --trust-store "$TRUST" --out "$t" >/dev/null \
    || { rm -f "$t"; fail "issued identity does not verify for this key"; }
  cmp -s "$t" "$1/sealed_id" || { rm -f "$t"; fail "sled sealed_id differs from the decoy-issued identity"; }
  rm -f "$t"; echo "  sled verified (IID1 vs trust store, sealed_id matches)"; }
wire_devices() { # name, operation
  n=$1; RUNDIR=${3:-/run/opdbus/ct/$n}
  seed_path "$RUNDIR/bus"; seed_path "$RUNDIR/tunnel"
  # bus and optional control tunnel are mounted inside the opdbus-run disk; with idmapped
  # mounts Incus does not create nested targets, so start fails without them.
  install -d -m 0755 "$RUNDIR" "$RUNDIR/bus" "$RUNDIR/tunnel"
  dev_add "$n" fuse unix-char source=/dev/fuse path=/dev/fuse mode=0666
  # /run is its own Incus tmpfs disk (not a nested bind under systemd's tmpfs): systemd finds /run
  # already mounted and does not cover the nested /run/mounts/opdbus binds with
  # its own tmpfs. Incus orders disks by path, so /run comes first.
  # Exactly the trusted shape {type:disk, source:tmpfs:, path:/run}
  # (crates/op-plugins/src/state_plugins/incus.rs:1612): the sealed typed Incus
  # device contract cannot carry initial.mode, and the host bridge refuses to
  # adopt an identity whose device has it (incus.rs:142).
  dev_add "$n" runtime-run disk source=tmpfs: path=/run
  dev_add "$n" opdbus-run disk source="$RUNDIR" path=/run/mounts/opdbus shift=true
  dev_add "$n" plugins-bus disk source=/run/opdbus/bus path=/run/mounts/opdbus/bus readonly=true shift=true
  # The host runs one dbus-daemon per container (runit op-session-bus-<name>)
  # on its committed runtime disk's session-bus.sock,
  # which the guest already sees at /run/opdbus/session-bus.sock via opdbus-run.
  # Outside /dev/shm: the guest init mounts its own tmpfs there. This source/path
  # pair is the one the host bridge admits (runtime_identity_native.rs).
  dev_add "$n" catalog disk source="$CATALOG" path=/var/lib/opdbus/plugin-blobs readonly=true shift=true
  dev_add "$n" decoy-trust disk source="$TRUST" path=/etc/op-dbus/decoy-trust.json readonly=true shift=true
  # The mounted browser carrier needs no per-guest port. The native owner
  # has already installed and verified the listener inside every new root.
  seed_path "$DIR/session_id"
  [ "$DIR" = "/var/lib/incus/storage-pools/3tched-pool/custom/default_identity-$SESSION" ] &&
    [ "$(cat "$DIR/session_id")" = "$SESSION" ] || fail 'unexpected listener volume'
  listener=$(mktemp "$DIR/.OP_UI_LISTEN.XXXXXXXX")
  printf '%s\n' '127.0.0.1:8443' >"$listener"
  chmod 0644 "$listener"; sync -f "$listener"
  mv -T -- "$listener" "$DIR/OP_UI_LISTEN"
  rm -f -- "$DIR/browser_port"; sync -f "$DIR"
  if [ "$2" = complete ]; then
    incus file push --uid 0 --gid 0 --mode 0600 - "$n/etc/op-dbus/env/OP_UI_LISTEN" <"$DIR/OP_UI_LISTEN" ||
      fail "could not write the UI door address into $n"
    printf '%s' 'unix:path=/run/opdbus/session-bus.sock' |
      incus file push --uid 0 --gid 0 --mode 0644 - "$n/etc/op-dbus/env/dbus-session-bus-address" ||
      fail "could not write the session bus address into $n"
  fi
  if [ "$(incus config get "$n" user.opdbus.wireguard_public_key)" = "$CHATBOT_KEY" ] && [ -n "$CHATBOT_KEY" ]; then
    if [ -n "${OP_CHATBOT_TUNNEL_LEGACY:-}" ]; then
      dev_add "$n" tunnel disk source=/run/opdbus/tunnel path=/run/mounts/opdbus/tunnel shift=true
      echo "  legacy control tunnel retained (OP_CHATBOT_TUNNEL_LEGACY)"
    else
      echo "  chatbot uses the mounted browser carrier (no tunnel.sock); set OP_CHATBOT_TUNNEL_LEGACY=1 to keep framed 8090"
    fi
  elif dev_has "$n" tunnel; then
    fail "refusing browser provisioning for a container with a control tunnel"
  fi; }

if [ "${1:-}" = complete ] && [ "${2:-}" = --plugins-bus ]; then
  [ "$#" = 3 ] || [ "$#" = 4 ] || fail 'expected SESSION [approved digest]'
  [ "${START:-0}" = 0 ] || fail 'offline maintenance cannot start a guest'
  umask 077
  SESSION=$3
  [ "${#SESSION}" = 36 ] && printf '%s\n' "$SESSION" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' ||
    fail 'canonical approved session required'
  DIR=$POOL_DIR/custom/default_identity-$SESSION
  [ "$(realpath -e "$DIR")" = "$DIR" ] || fail 'unsafe identity volume'
  for file in session_id wireguard_pubkey issued_identity.iid1 sealed_id; do
    [ -f "$DIR/$file" ] && [ ! -L "$DIR/$file" ] || fail 'unverified identity volume'
  done
  KEY=$(cat "$DIR/wireguard_pubkey")
  [ "$(session_of "$KEY")" = "$SESSION" ] || fail 'wrong identity key'
  verify_sled "$DIR" "$SESSION" "$KEY"
  # Only after proving the sled, resolve its single native attachment.
  NAME=$(incus --force-local --project default list --format=json |
    jq -er --arg sid "$SESSION" '[.[] | select(.config["user.opdbus.session_id"]==$sid
      or any(.expanded_devices[]; .source==("identity-"+$sid)))] |
      select(length==1) | .[0].name') || fail 'ambiguous or missing native attachment'
  stopped_guest_root "$NAME"
  if [ "$#" = 3 ]; then
    offline_guest_layout
    offline_guest_clients plan
  else
    require_guest_transport
    guest_transport_ready
  fi
  endpoint=/1.0/instances/$NAME?project=default
  # As in 40-verify.sh, read only from the local Incus socket. The CLI
  # discards response headers, so capture the ETag and representation together.
  raw=$(curl -q -fsS -i --max-time 30 --unix-socket /var/lib/incus/unix.socket "http://incus$endpoint")
  etag=$(printf '%s\n' "$raw" | awk 'tolower($1)=="etag:" {sub(/\r$/, "", $2); print $2}')
  printf '%s\n' "$etag" | grep -Eq '^"[a-f0-9]{64}"$' || fail 'missing native ETag'
  legacy_ro=true
  if [ -n "$CHATBOT_KEY" ] && [ "$KEY" = "$CHATBOT_KEY" ]; then legacy_ro=false; fi
  before=$(printf '%s\n' "$raw" | sed '1,/^\r*$/d' |
    jq -ce --arg sid "$SESSION" --arg key "$KEY" --arg name "$NAME" --arg uuid "$GUEST_NATIVE_UUID" --arg ro "$legacy_ro" '
      .metadata | .devices as $d |
      select(.status=="Stopped" and .name==$name and .config["volatile.uuid"]==$uuid
        and .config["user.opdbus.session_id"]==$sid and .config["user.opdbus.wireguard_public_key"]==$key
        and .profiles==[] and .expanded_devices==$d
        and ($d.sled // $d["identity-sled"]).source==("identity-"+$sid)
        and $d["opdbus-run"]=={type:"disk",source:("/run/opdbus/ct/"+$name),path:"/run/mounts/opdbus",shift:"true"}
        and $d["runtime-run"]=={type:"disk",source:"tmpfs:",path:"/run"}
        and ($d | has("plugins-bus") | not)
        and $d.lungs=={type:"disk",source:"/run/opdbus/lungs",path:"/run/mounts/opdbus/lungs",shift:"true",readonly:$ro}
        and all(($d | del(.root,.lungs,.["runtime-run"],.["opdbus-run"]))[];
          ((.source // "") | test("^/run/opdbus/(lungs|bus)(/|$)") | not) and
          ((.path // "") | test("^/run/(mounts$|(mounts/)?opdbus($|/(bus|lungs)(/|$)))|/\\.\\.?(/|$)|//") | not)))
      | {architecture,config,description,devices,ephemeral,profiles}') ||
    fail 'not an exact local legacy binding'
  unset raw
  after=$(printf '%s\n' "$before" | jq -c 'del(.devices.lungs) |
    .devices["plugins-bus"]={type:"disk",source:"/run/opdbus/bus",path:"/run/mounts/opdbus/bus",readonly:"true",shift:"true"}')
  plan=$(printf '%s\n' "$before" | jq -cS --arg etag "$etag" --arg uuid "$GUEST_NATIVE_UUID" \
    --arg root "$GUEST_ROOT_UUID" --arg sid "$SESSION" --arg name "$NAME" \
    '{name:$name,session:$sid,native_uuid:$uuid,root_uuid:$root,etag:$etag,old:.devices.lungs,new:"plugins-bus-v1"}')
  digest=$(printf '%s\n' "$plan" | sha256sum | cut -d' ' -f1)
  if [ "$#" = 3 ]; then printf '%s\n%s\n' "$plan" "$digest"; exit 0; fi
  [ "$4" = "$digest" ] || fail 'approved plan changed'
  [ -S /run/opdbus/bus/plugins.sock ] || fail 'shared plugins bus absent'
  record=/var/lib/opdbus-release
  [ "$(realpath -e "$record")" = "$record" ] || fail 'canonical release receipt directory required'
  case $(stat -c %u:%a "$record") in 0:700|0:750|0:755) ;; *) fail 'unsafe release receipt directory';; esac
  record=$record/guest-bus-$digest
  mkdir -m 0700 "$record" || fail 'prior intent exists; inspect before proceeding'
  printf '%s\n' "$plan" >"$record/before.json"
  printf '%s\n' "$GUEST_RUNTIME_PIN" >"$record/runtime.json"
  sync -f "$record"
  stopped_guest_root "$NAME"
  rundir=/run/opdbus/ct/$NAME
  [ "$(realpath -e "$rundir")" = "$rundir" ] && [ ! -L "$rundir/bus" ] || fail 'unsafe runtime target'
  [ -d "$rundir/bus" ] || mkdir -m 0755 -- "$rundir/bus"
  # One guarded native operation. Pass the preserved config only over stdin;
  # --raw retains the async envelope and its operation URL, not just metadata.
  op=$(printf '%s\n' "$after" | timeout 45 incus --force-local query --raw -X PUT \
    -H "If-Match: $etag" -H 'Content-Type: application/json' --data-file - "$endpoint" 2>/dev/null |
    jq -er 'select(.type=="async") | .operation | split("?")[0]
      | select(test("^/1[.]0/operations/[a-f0-9-]{36}$"))') ||
    fail 'native outcome unknown; inspect intent, do not retry'
  printf '%s\n' "$op" >"$record/operation"
  sync -f "$record"
  timeout 45 incus --force-local query --raw "$op/wait?project=default&timeout=30" 2>/dev/null |
    jq -e --arg op "$op" '.type=="sync" and .metadata.status_code==200 and
      .metadata.id==($op | split("/")[-1])' >/dev/null ||
    fail 'native outcome unknown; inspect recorded operation'
  actual=$(incus --force-local query "$endpoint" | jq -ceS 'select(.status=="Stopped" and .devices==.expanded_devices)
    | {architecture,config,description,devices,ephemeral,profiles}')
  [ "$actual" = "$(printf '%s\n' "$after" | jq -cS .)" ] || fail 'unexpected native readback; keep stopped'
  stopped_guest_root "$NAME"
  printf '%s\n' "$digest" >"$record/complete"
  sync -f "$record"
  echo "$NAME offline migration recorded in $record; not started"
  exit 0
fi
[ -S /run/opdbus/bus/plugins.sock ] || fail "shared plugins bus is absent"
[ -r "$CATALOG/.manifest.json" ] || fail "sealed catalog $CATALOG absent"
case ${1:-} in
complete)
  [ "$#" = 2 ] || fail 'expected one container name'
  NAME=${2:?container name}
  case $NAME in ''|*[!A-Za-z0-9_-]*|-*) fail 'invalid container name';; esac
  service=op-session-bus-$NAME
  binding=/etc/op-dbus/env/$service-runtime
  seed_path "$binding"
  [ -f "$binding" ] && [ "$(stat -c '%u:%g:%a:%h' "$binding")" = 0:0:600:1 ] ||
    fail 'missing protected per-container bus binding'
  label=$(cat "$binding")
  case $label in ''|*[!A-Za-z0-9_-]*) fail 'invalid per-container bus runtime';; esac
  runtime=/run/opdbus/ct/$label
  seed_path "$runtime/session-bus.sock"
  [ "$(stat -c '%u:%g:%a' "$runtime")" = 0:0:755 ] &&
    [ -S "$runtime/session-bus.sock" ] &&
    [ "$(stat -c '%u:%g:%h' "$runtime/session-bus.sock")" = 0:0:1 ] ||
    fail 'protected private session socket absent'
  ready=/run/opdbus/$service.ready
  seed_path "$ready"
  [ -f "$ready" ] && [ "$(stat -c '%u:%g:%a:%h' "$ready")" = 0:0:600:1 ] ||
    fail 'protected session bus startup receipt absent'
  # Hold the same receipt through both reads if runit restarts this service.
  exec 3<"$ready"
  read -r pid start extra <&3 && [ -z "$extra" ] || fail 'invalid bus process receipt'
  case $pid in ''|*[!0-9]*) fail 'invalid bus process';; esac
  case $start in ''|*[!0-9]*) fail 'invalid bus process lifetime';; esac
  awk -v want="unix:path=$runtime/session-bus.sock" '
    NR==1 && $0==want {ok=1}
    NR==1 && index($0,want ",guid=")==1 {
      guid=substr($0,length(want)+7); ok=length(guid)==32 && guid !~ /[^0-9a-f]/
    }
    END {exit !(NR==1 && ok)}
  ' <&3 || fail 'bus owner has not confirmed the bound address'
  exec 3<&-
  [ "$pid" = "$(cat "/etc/runit/runsvdir/default/$service/supervise/pid")" ] &&
    [ "/proc/$pid/exe" -ef /usr/bin/dbus-daemon ] &&
    [ "$start" = "$(awk '{ sub(/^.*\) /, ""); print $20 }' "/proc/$pid/stat")" ] ||
    fail 'private session bus owner changed'
  incus --force-local query "/1.0/instances/$NAME?project=default" |
    jq -e --arg runtime "$runtime" --arg name "$NAME" '.status=="Stopped" and all(.devices,.expanded_devices;
      (if has("opdbus-run") then
         .["opdbus-run"]=={type:"disk",source:$runtime,path:"/run/mounts/opdbus",shift:"true"}
       else $runtime==("/run/opdbus/ct/"+$name) end) and
      (has("lungs")|not) and (has("opdbus-lungs")|not) and
      ((has("plugins-bus")|not) or
        .["plugins-bus"]=={type:"disk",source:"/run/opdbus/bus",path:"/run/mounts/opdbus/bus",readonly:"true",shift:"true"}) and
      all((del(.["plugins-bus"]))[];
        ((.source // "") | test("^/run/opdbus/(lungs|bus)(/|$)") | not) and
        ((.path // "") | test("^/run/(mounts/)?opdbus/(lungs|bus)(/|$)|/\\.\\.?(/|$)|//") | not)))' >/dev/null ||
    fail 'expected a stopped guest without a legacy or conflicting transport; migration requires an approved offline plan'
  incus() { command incus --force-local --project default "$@"; }
  SLED=$(incus config device get "$NAME" sled source 2>/dev/null) || fail "$NAME has no sled device"
  SESSION=${SLED#identity-}; DIR=$POOL_DIR/custom/default_$SLED
  [ "$SLED" = "identity-$SESSION" ] && [ "${#SESSION}" = 36 ] &&
    printf '%s\n' "$SESSION" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' || fail 'invalid identity volume'
  seed_path "$DIR"
  KEY=$(incus config get "$NAME" user.opdbus.wireguard_public_key)
  [ -n "$KEY" ] || KEY=$(sed -n 's/.*"wireguard_pubkey"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$DIR/identity_sled.json" | head -n1)
  [ -n "$KEY" ] || fail "no key for $NAME (config or sled identity_sled.json)"
  [ "$(session_of "$KEY")" = "$SESSION" ] || fail "key does not derive session $SESSION"
  verify_sled "$DIR" "$SESSION" "$KEY"
  others=$(labelled "$SESSION" | grep -vx "$NAME" || true)
  [ -z "$others" ] || fail "session $SESSION already labelled on: $others (must be exactly one)"
  incus config set "$NAME" user.opdbus.session_id="$SESSION" user.opdbus.wireguard_public_key="$KEY"
  echo "  labels user.opdbus.session_id / wireguard_public_key set"
  wire_devices "$NAME" complete "$runtime"
  ;;
new|new-control-plane|new-builder)
  # Verify the exact issued envelope before reserving an instance. Keep the
  # verified bytes private and reuse them, never reopen a caller-owned input.
  [ -f "$ISSUED" ] && [ ! -L "$ISSUED" ] || fail 'expected a regular issued identity'
  private=$(mktemp -d /run/opdbus/guest-admit.XXXXXXXX)
  trap 'rm -rf -- "$private"' EXIT
  install -m 0600 -- "$ISSUED" "$private/issued_identity.iid1"
  "$BIN_ACCEPT" --issued "$private/issued_identity.iid1" --pubkey "$KEY" --trust-store "$TRUST" --out "$private/sealed_id" >/dev/null
  SLED=identity-$SESSION
  DIR=$POOL_DIR/custom/default_$SLED
  seed_path "$DIR"
  owners=$(labelled "$SESSION")
  [ -z "$owners" ] && [ ! -e "$DIR" ] || fail 'the session already has a container or identity volume'
  if [ -z "$NAME" ]; then
    names=$(incus list -f csv -c n)
    last=$(printf '%s\n' "$names" | sed -n 's/^ID-\([1-9][0-9]*\)$/\1/p' | sort -n | tail -n1); NAME=ID-$(( ${last:-0} + 1 ))
  fi
  case $NAME in ''|*[!A-Za-z0-9_-]*|-*) fail 'invalid container name';; esac
  [ "${#NAME}" -le 63 ] || fail 'container name too long'
  seed_path "$POOL_DIR/containers/$NAME"
  [ ! -e "$POOL_DIR/containers/$NAME" ] || fail 'native root already exists'
  seed_path "/run/opdbus/ct/$NAME"
  [ ! -e "/run/opdbus/ct/$NAME" ] || fail 'per-instance runtime path already exists'
  log "provisioning $NAME from $SEED_NAME on $POOL"
  # Incus exclusively creates the stopped placeholder. Only the native
  # storage owner may replace it, after verifying the private composition.
  # The start lock stays on until START=1: the runit owners retry every
  # second, and starting the empty placeholder shifts its wrapper to the
  # isolated UID, which op-container then refuses to compose.
  # Keep the new root under the identity owner's storage syscall policy.
  deny='ioctl errno 1 [1,0x4008941a,SCMP_CMP_MASKED_EQ,0xffffffff]
ioctl errno 1 [1,0x5000940f,SCMP_CMP_MASKED_EQ,0xffffffff]
ioctl errno 1 [1,0x5000943f,SCMP_CMP_MASKED_EQ,0xffffffff]'
  incus create --empty "$NAME" -s "$POOL" --no-profiles -c boot.autostart=false \
    -c security.privileged=false -c security.nesting=false -c security.idmap.isolated=true \
    -c security.protection.shift=true -c security.protection.start=true -c security.syscalls.deny_default=true -c "security.syscalls.deny=$deny" \
    -c "user.opdbus.session_id=$SESSION" -c "user.opdbus.wireguard_public_key=$KEY" \
    -c "user.opdbus.guest_runtime=$GUEST_RUNTIME_PIN" \
    -c "raw.lxc=lxc.uts.name = $SESSION" </dev/null
  command incus --force-local query "/1.0/instances/$NAME?project=default" |
    jq -e --arg sid "$SESSION" --arg name "$NAME" --argjson pin "$GUEST_RUNTIME_PIN" '
      .name==$name and .status=="Stopped" and .profiles==[] and .config["user.opdbus.session_id"]==$sid
      and .config["security.protection.start"]=="true"
      and (.config["user.opdbus.guest_runtime"]|fromjson)==$pin and .expanded_devices.root.pool=="3tched-pool"
    ' >/dev/null || fail 'new native placeholder differs from intent'
  "$BIN_OP_CONTAINER" from-distro "$NAME" "$SEED_NAME" "$SEED_UUID" "$SEED_ID" "$SEED_SHA" "$GUEST_PAYLOAD_SHA256" "$SESSION" |
    jq -e --argjson pin "$GUEST_RUNTIME_PIN" --arg seed "$SEED_UUID" --arg name "$NAME" \
      '.name==$name and .seed_uuid==$seed and .guest_runtime==$pin' >/dev/null ||
    fail 'native composition did not complete as approved; keep stopped'
  if [ "$1" = new-control-plane ]; then require_resolute "$POOL_DIR/containers/$NAME"; fi
  incus storage volume create "$POOL" "$SLED" >/dev/null
  seed_path "$DIR"
  entries=$(find "$DIR" -mindepth 1 -print -quit)
  [ -d "$DIR" ] && [ -z "$entries" ] || fail 'new identity volume absent or not empty'
  printf '%s\n' "$SESSION" >"$DIR/session_id"
  printf '%s\n' "$KEY" >"$DIR/wireguard_pubkey"
  install -m 0600 "$private/issued_identity.iid1" "$DIR/issued_identity.iid1"
  install -m 0640 "$private/sealed_id" "$DIR/sealed_id"
  install -d -m 0700 "$DIR/ledger"
  # Personal memory + soul store (memory/cozo), opened only by the host bridge
  # (cognitive-memory-rocksdb); nocow before any file exists.
  install -d -m 0700 "$DIR/memory"; chattr +C "$DIR/memory" 2>/dev/null || true
  incus config device add "$NAME" sled disk pool="$POOL" source="$SLED" path=/agent/user readonly=true >/dev/null
  wire_devices "$NAME" "$1"
  ;;
*) fail "usage: $0 new <pubkey> <iid1> [NAME] | new-builder | new-control-plane <pubkey> <iid1> | complete <NAME>" ;;
esac

if [ "${START:-0}" = 1 ]; then
  [ -z "$(incus config get "$NAME" security.protection.start)" ] || incus config unset "$NAME" security.protection.start
  # Its runit owner may start it first once the lock is off.
  incus start "$NAME" || log "$NAME: start refused; checking for its runit owner"
  i=0
  until [ "$(incus list -f csv -c s "^$NAME\$")" = RUNNING ]; do
    i=$((i + 1)); [ "$i" -lt 30 ] || fail "$NAME did not start"
    sleep 1
  done
  log "started $NAME"
  # NIC-less BPF egress for every container, not only ID-* (owner 2026-11-23).
  "$REPO/deploy/runit/ct-egress-bpf/install.sh" "$NAME"
  if [ "$1" = new-control-plane ]; then
    [ "$(incus config device get "$NAME" opdbus-run source)" = "$RUNDIR" ] || fail 'unexpected control-plane certificate source'
    cert=$RUNDIR/door.crt
    i=0
    until [ -s "$cert" ]; do
      i=$((i + 1)); [ "$i" -lt 60 ] || fail 'public door certificate did not appear'
      sleep 1
    done
    seed_path "$cert"
    [ -f "$cert" ] && [ "$(stat -c %h "$cert")" = 1 ] || fail 'unsafe public certificate'
    dd if="$cert" iflag=nofollow,nonblock bs=16384 count=1 status=none |
      openssl x509 -noout -fingerprint -sha256
  fi
else
  log "$NAME provisioned, NOT started (START=1 to start; a new container is start-locked)"
fi
if [ "$1" != new-builder ]; then echo "$NAME $SESSION"; fi
