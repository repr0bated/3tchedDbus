#!/bin/sh
# Step 3: provision ONE identity container (the container IS the identity).
#   30-provision-container.sh new <wireguard_pubkey> <issued_identity.iid1> [NAME]
#       fresh container from the sealed seed + new identity sled volume
#   30-provision-container.sh complete <NAME>
#       an existing container that already carries its identity sled
#       (e.g. 3xcontrolchatbot): verify the sled, set the session labels and
#       add the missing devices. Idempotent; prints every change.
# Offline migration only, under exclusive lifecycle maintenance:
#   complete --plugins-bus SESSION   (print plan digest; no changes)
#   complete --plugins-bus SESSION SHA256   (apply approved digest once)
# Pin GUEST_NATIVE_UUID and GUEST_ROOT_UUID from the approved identity binding.
# Stop first; stage the receipted release, refresh the stopped root with 35/37,
# migrate, then start through the identity owner. Never start on an unknown
# outcome. Restore the matching prior release and guest backups before rollback.
# Nothing is started unless START=1. Nothing is deleted. A failure leaves the
# stopped container for inspection (same contract as deploy/scripts/provision-container.sh).
if [ "${1:-}" = --subsidiary ]; then
  shift
  exec "$(dirname -- "$0")/31-provision-subsidiary.sh" "$@"
fi
. "$(dirname -- "$0")/lib.sh"; need_root
# A distribution base is not a guest. Check before any Incus or identity call,
# including when the base was imported under an older deployment label.
if [ "${1:-}" = new ]; then
  case $SEED_NAME in */*|*-clean|*-clean-*|@import-*) fail 'compose the distribution and runtime before admission';; esac
  seed_path "$SEED_DIR/metadata.yaml"
  [ -f "$SEED_DIR/metadata.yaml" ] && [ "$(btrfs property get -ts "$SEED_DIR" ro)" = ro=true ] ||
    fail 'expected a sealed deployment root'
  if grep -Eq '^[[:space:]]*distro_only:[[:space:]]*"?true"?' "$SEED_DIR/metadata.yaml"; then
    fail 'a distro-only base is not an assembled guest root'
  else
    [ "$?" = 1 ] || fail 'cannot read deployment metadata'
  fi
  seed_path "$SEED_DIR/rootfs"
  case $(readlink "$SEED_DIR/rootfs/sbin/init") in */systemd) ;; *) fail 'new guests require systemd';; esac
  for program in 3tched-fs op-grpc-bridge; do
    binary=$SEED_DIR/rootfs/usr/local/libexec/op-dbus/bin/$program
    seed_path "$binary"
    [ -f "$binary" ] && [ -x "$binary" ] || fail 'guest runtime absent; compose before admission'
  done
fi
. /etc/profile.d/op-dbus-env.sh 2>/dev/null || true
CHATBOT_KEY=${OP_CHATBOT_WIREGUARD_PUBKEY:-}
[ -r "$TRUST" ] || fail "decoy trust store $TRUST absent"
# Unprivileged (isolated idmap) containers must traverse the pool containers
# dir to mount their credentials; Incus creates it 0711. 0700 makes every start
# fail with "Permission denied ... .incus-systemd-credentials".
[ "$(stat -c %a "$POOL_DIR/containers")" = 711 ] || fail "$POOL_DIR/containers is mode $(stat -c %a "$POOL_DIR/containers"), Incus needs 0711"

session_of() { "$BIN_ACCEPT" derive --pubkey "$1" | awk '{print $1}'; }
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
wire_devices() { # name
  n=$1; RUNDIR=/run/opdbus/ct/$n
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
  dev_add "$n" plugins-bus disk source=/run/opdbus/bus path=/run/mounts/opdbus/bus readonly=true
  # Outside /dev/shm: the guest init mounts its own tmpfs there. This source/path
  # pair is the one the host bridge admits (runtime_identity_native.rs).
  dev_add "$n" catalog disk source="$CATALOG" path=/var/lib/opdbus/plugin-blobs readonly=true shift=true
  dev_add "$n" decoy-trust disk source="$TRUST" path=/etc/op-dbus/decoy-trust.json readonly=true shift=true
  # The guest-ui door owns the mounted browser carrier.
  OP_UI_LISTEN=${OP_UI_LISTEN:-127.0.0.1:8443}
  python3 "$HERE/browser-port.py" "$SESSION" "$OP_UI_LISTEN" "$DIR"
  if [ -n "${OP_UI_LISTEN:-}" ]; then
    printf '%s\n' "$OP_UI_LISTEN" | incus file push --uid 0 --gid 0 --mode 0600 - "$n/etc/op-dbus/env/OP_UI_LISTEN" ||
      fail "could not write the UI door address into $n"
  fi
  if [ "$(incus config get "$n" user.opdbus.wireguard_public_key)" = "$CHATBOT_KEY" ] && [ -n "$CHATBOT_KEY" ]; then
    if [ -n "${OP_CHATBOT_TUNNEL_LEGACY:-}" ]; then
      dev_add "$n" tunnel disk source=/run/opdbus/tunnel path=/run/mounts/opdbus/tunnel shift=true
      echo "  legacy control tunnel retained (OP_CHATBOT_TUNNEL_LEGACY)"
    else
      echo "  chatbot uses the mounted browser carrier (no tunnel.sock); set OP_CHATBOT_TUNNEL_LEGACY=1 to keep framed 8090"
    fi
  else
    dev_has "$n" tunnel && fail "refusing browser provisioning for a container with a control tunnel"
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
  offline_guest_layout
  action=plan
  if [ "$#" = 4 ]; then action=apply; fi
  offline_guest_clients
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
    .devices["plugins-bus"]={type:"disk",source:"/run/opdbus/bus",path:"/run/mounts/opdbus/bus",readonly:"true"}')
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
mkdir -p "$LOGDIR"
[ -S /run/opdbus/bus/plugins.sock ] || fail "shared plugins bus is absent"
[ -r "$CATALOG/.manifest.json" ] || fail "sealed catalog $CATALOG absent"
case ${1:-} in
complete)
  [ "$#" = 2 ] || fail 'expected one container name'
  NAME=${2:?container name}
  case $NAME in ''|*[!A-Za-z0-9_-]*|-*) fail 'invalid container name';; esac
  incus --force-local query "/1.0/instances/$NAME?project=default" |
    jq -e '.status=="Stopped" and all(.devices,.expanded_devices;
      (has("lungs")|not) and (has("opdbus-lungs")|not) and
      ((has("plugins-bus")|not) or
        .["plugins-bus"]=={type:"disk",source:"/run/opdbus/bus",path:"/run/mounts/opdbus/bus",readonly:"true"}) and
      all((del(.["plugins-bus"]))[];
        ((.source // "") | test("^/run/opdbus/(lungs|bus)(/|$)") | not) and
        ((.path // "") | test("^/run/(mounts/)?opdbus/(lungs|bus)(/|$)|/\\.\\.?(/|$)|//") | not)))' >/dev/null ||
    fail 'expected a stopped guest without a legacy or conflicting transport; migration requires an approved offline plan'
  incus() { command incus --force-local --project default "$@"; }
  SLED=$(incus config device get "$NAME" sled source 2>/dev/null) || fail "$NAME has no sled device"
  SESSION=${SLED#identity-}; DIR=$POOL_DIR/custom/default_$SLED
  KEY=$(incus config get "$NAME" user.opdbus.wireguard_public_key)
  [ -n "$KEY" ] || KEY=$(sed -n 's/.*"wireguard_pubkey"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$DIR/identity_sled.json" | head -n1)
  [ -n "$KEY" ] || fail "no key for $NAME (config or sled identity_sled.json)"
  [ "$(session_of "$KEY")" = "$SESSION" ] || fail "key does not derive session $SESSION"
  verify_sled "$DIR" "$SESSION" "$KEY"
  others=$(labelled "$SESSION" | grep -vx "$NAME" || true)
  [ -z "$others" ] || fail "session $SESSION already labelled on: $others (must be exactly one)"
  incus config set "$NAME" user.opdbus.session_id="$SESSION" user.opdbus.wireguard_public_key="$KEY"
  echo "  labels user.opdbus.session_id / wireguard_public_key set"
  wire_devices "$NAME"
  ;;
new)
  KEY=${2:?pubkey}; ISSUED=${3:?issued_identity.iid1}
  SESSION=$(session_of "$KEY"); [ -n "$SESSION" ] || fail "cannot derive session"
  [ -z "$(labelled "$SESSION")" ] || fail "session $SESSION already has a container"
  NAME=${4:-}
  if [ -z "$NAME" ]; then
    last=$(incus list -f csv -c n | sed -n 's/^ID-\([1-9][0-9]*\)$/\1/p' | sort -n | tail -n1); NAME=ID-$(( ${last:-0} + 1 ))
  fi
  incus info "$NAME" >/dev/null 2>&1 && fail "container $NAME already exists"
  log "provisioning $NAME (session $SESSION) from $SEED_NAME on $POOL"
  incus create --empty "$NAME" -s "$POOL" --no-profiles -c boot.autostart=false \
    -c security.privileged=false -c security.nesting=false -c security.idmap.isolated=true \
    -c "user.opdbus.session_id=$SESSION" -c "user.opdbus.wireguard_public_key=$KEY" \
    -c "raw.lxc=lxc.uts.name = $SESSION
lxc.mount.auto = cgroup2:force" </dev/null   # incus reads stdin as config when it is not a tty
  if [ "$SEED_NAME" = @seed ]; then
    "$BIN_OP_CONTAINER" from-seed "$NAME"
  else
    # op-container only knows images/@seed: same CoW-snapshot swap by hand.
    C=$POOL_DIR/containers/$NAME; cp -a "$C/backup.yaml" "/tmp/$NAME.backup.yaml" 2>/dev/null || true
    [ -z "$(ls -A "$C" | grep -vx -e backup.yaml -e rootfs -e templates)" ] || fail "$C is not an empty placeholder"
    btrfs subvolume delete "$C" >/dev/null           # the empty placeholder incus just created
    btrfs subvolume snapshot "$SEED_DIR" "$C" >/dev/null
    [ -f "/tmp/$NAME.backup.yaml" ] && cp -a "/tmp/$NAME.backup.yaml" "$C/backup.yaml"
    echo "$SESSION" >"$C/rootfs/etc/hostname"
    # The hostname is the session id; resolve it and localhost locally.
    H=$C/rootfs/etc/hosts
    if ! grep -qE '^127\.0\.0\.1[[:space:]]+localhost' "$H" 2>/dev/null; then
      { echo "127.0.0.1 localhost"; cat "$H" 2>/dev/null; } >"$H.new" && mv "$H.new" "$H"
    fi
    grep -q "[[:space:]]$SESSION\$" "$H" || echo "127.0.1.1 $SESSION" >>"$H"
  fi
  SLED=identity-$SESSION
  incus storage volume create "$POOL" "$SLED" >/dev/null
  DIR=$POOL_DIR/custom/default_$SLED; [ -d "$DIR" ] || fail "sled $DIR absent"
  printf '%s\n' "$SESSION" >"$DIR/session_id"
  printf '%s\n' "$KEY" >"$DIR/wireguard_pubkey"        # public; read by the nextdns service
  install -m 0600 "$ISSUED" "$DIR/issued_identity.iid1"
  "$BIN_ACCEPT" --issued "$ISSUED" --pubkey "$KEY" --trust-store "$TRUST" --out "$DIR/sealed_id" >/dev/null
  install -d -m 0700 "$DIR/ledger"
  # Personal memory + soul store (memory/cozo), opened only by the host bridge
  # (cognitive-memory-rocksdb); nocow before any file exists.
  install -d -m 0700 "$DIR/memory"; chattr +C "$DIR/memory" 2>/dev/null || true
  incus config device add "$NAME" sled disk pool="$POOL" source="$SLED" path=/agent/user readonly=true >/dev/null
  wire_devices "$NAME"
  ;;
*) fail "usage: $0 new <pubkey> <iid1> [NAME] | complete <NAME>" ;;
esac

if [ "${START:-0}" = 1 ]; then
  incus start "$NAME"; log "started $NAME"
  # NIC-less BPF egress for every container, not only ID-* (owner 2026-11-23).
  "$REPO/deploy/runit/ct-egress-bpf/install.sh" "$NAME"
else
  log "$NAME provisioned, NOT started (START=1 to start)"
fi
echo "$NAME $SESSION"
