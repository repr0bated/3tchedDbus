#!/usr/bin/env bash
# Invoke one plugin method through the supported same-handle mounted client.
# The mount must already be bound to the caller's identity.
# Control-plane calls use zcall inside the verified service container.
# Never default to the host session mount.
#
# This helper never changes grants or creates a credential.
#
# Usage:
#   deploy/scripts/3tchedfs-invoke.sh <plugin> <method> [json-args] [--confirm-side-effects]
#   deploy/scripts/3tchedfs-invoke.sh identity_sled get_own_identity
set -euo pipefail

die() { echo "3tchedfs-invoke: $*" >&2; exit 1; }


CLIENT="${_3TCHED_FS:-/usr/local/libexec/op-dbus/bin/3tched-fs}"
PLUGIN="${1:?plugin id}"
METHOD="${2:?method name}"
shift 2
ARGS='{}'
if [[ $# -gt 0 && $1 != --confirm-side-effects ]]; then ARGS=$1; shift; fi
options=()
if [[ ${1:-} == --confirm-side-effects ]]; then options+=(--confirm-side-effects); shift; fi
[[ $# == 0 ]] || die 'pass one JSON argument and optional --confirm-side-effects'
[[ $PLUGIN =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]*$ && $METHOD =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]*$ ]] || die 'unsafe plugin or method name'
jq -e 'type == "object"' <<<"$ARGS" >/dev/null || die 'arguments must be a JSON object'
confirm=()
if ((${#options[@]})); then confirm=(--yes); fi
MOUNT=${OP_3TCHEDFS_MOUNT:-}
if [[ -z $MOUNT ]]; then
  native=(incus --force-local --project default)
  if ((EUID != 0)); then native=(sudo -n "${native[@]}"); fi
  # The key file is root-only; a non-root agent reads it the same way it
  # reaches incus, through non-interactive sudo.
  if ((EUID != 0)); then
    key=$(sudo -n cat /etc/op-dbus/env/op-chatbot-wireguard-pubkey) || die 'control-plane key is unreadable'
  else
    key=$(< /etc/op-dbus/env/op-chatbot-wireguard-pubkey)
  fi
  [[ -n $key ]] || die 'control-plane key is missing'
  binding=$("${native[@]}" list --format=json | jq -er --arg key "$key" '
      [.[] | select(.type == "container" and .status == "Running"
         and .config["user.opdbus.wireguard_public_key"] == $key)]
      | if length == 1 then .[0] else error("no unique running service") end
      | [.name, .config["user.opdbus.session_id"]] | @tsv') || die 'control-plane lookup failed'
  IFS=$'\t' read -r resident session <<<"$binding"
  [[ $resident =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ && $session =~ ^[0-9a-f-]{36}$ &&
      ${OP_3TCHEDFS_EXPECTED_SESSION:-$session} == "$session" ]] || die 'service binding mismatch'
  call=("${native[@]}" exec "$resident" zcall --)
  "${call[@]}" identity_sled get_own_identity |
    jq -e --arg session "$session" --arg name "$resident" '
      .result.success == true and (.result.result.identity |
        .principal_kind == "service" and .session_id == $session and .instance.name == $name)
    ' >/dev/null || die 'committed service binding mismatch'
  exec "${call[@]}" "$PLUGIN" "$METHOD" --json "$ARGS" "${confirm[@]}"
fi

[[ -f "$MOUNT/.3tchedfs.json" ]] || die "not a 3tchedFS root: $MOUNT"
case "$(findmnt -n -o FSTYPE -T "$MOUNT" 2>/dev/null || true)" in
  fuse|fuse.3tchedFS) ;;
  *) die "namespace is not a fuse 3tchedFS mount: $MOUNT" ;;
esac

identity_kind=$(jq -er '.mount_identity.kind' "$MOUNT/.3tchedfs.json") \
  || die "mounted identity declaration is unreadable: $MOUNT"
case "$identity_kind" in
  container_bound)
    [[ -z ${OP_3TCHEDFS_EXPECTED_SESSION:-} ]] || die 'explicit session requires a host session mount'
    exec /usr/local/libexec/op-dbus/bin/zcall --mount "$MOUNT" --identity-mode container_bound \
      "$PLUGIN" "$METHOD" --json "$ARGS" "${confirm[@]}"
    ;;
  guest_kernel)
    [[ -z ${OP_3TCHEDFS_EXPECTED_SESSION:-} ]] || die 'explicit session requires a host session mount'
    options+=(--guest-kernel)
    ;;
  host_session)
    [[ -n ${OP_3TCHEDFS_EXPECTED_SESSION:-} ]] \
      || die 'host_session mount requires OP_3TCHEDFS_EXPECTED_SESSION; control-plane calls must use the chatbot container_bound mount'
    options+=(--expected-session "$OP_3TCHEDFS_EXPECTED_SESSION")
    ;;
  *)
    die "unsupported mounted identity: $identity_kind"
    ;;
esac

OP="$MOUNT/plugins/$PLUGIN/operations/$METHOD"
[[ -d "$OP" ]] || die "operation absent: $PLUGIN/$METHOD"
[[ -f "$OP/input.schema.json" ]] || die "missing input schema: $OP"

[[ -x $CLIENT ]] || die "mounted client absent: $CLIENT"

# invoke validates the sealed schema and pinned mount, fsyncs and reads the
# receipt on the same descriptor. Preserve its diagnostic and exit status;
# never retry an uncertain mutation or fall back to a different transport.
exec "$CLIENT" invoke --mount "$MOUNT" "${options[@]}" --args "$ARGS" \
  "plugins/$PLUGIN/operations/$METHOD/call"
