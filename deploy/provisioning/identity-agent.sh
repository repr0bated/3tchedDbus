#!/bin/sh
# Give a non-subsidiary identity (an evaluation instance) its own chat agent,
# identity_<session hex>. The bridge routes that identity's chat there in every
# mode (runtime_chat.rs agent_alias_for_caller), so it never reaches the host
# dashboard, control_plane or ui_render agents.
#
# The agent gets only the identity MCP server for that alias
# (POST /identity-mcp/identity_<hex>, which acts as that identity under its own
# grants), the identity_mcp_only risk profile (no built-in tool, no shell, no
# file access), no skills, no A2A and no gateway memory.
# Developer inference uses developer_identity_<hex> with the developer risk
# profile: guest shell only, still through that identity MCP bundle.
#
# Usage: identity-agent.sh <session uuid> [workspace dir]          (dry run)
#        identity-agent.sh --apply <session uuid> [workspace dir]
#        identity-agent.sh [--apply] --gnoppix-model <session uuid>
#        identity-agent.sh [--apply] --gnoppix-developer-model <session uuid>
#
# --apply refuses while the gateway listens: it backs up config.toml, appends
# the MCP bundle and server, creates the agent with `threetched config init`
# and `config patch`, and the gateway is started once afterwards. A property
# PUT against a running gateway would save its memory over this write.
# Running it again on an applied identity changes nothing.
# The MCP header secret is created in /etc/op-dbus/secrets/identity-mcp-<alias>
# when it is missing, passed to jq with --rawfile, and never printed.
set -eu

APPLY=0
if [ "${1:-}" = --apply ]; then
    APPLY=1
    shift
fi
gnoppix_model=
case ${1:-} in
    --gnoppix-model|--gnoppix-developer-model) gnoppix_model=$1; shift ;;
esac
SESSION=${1:-}
WORKSPACE_SRC=${2:-}
[ -n "$SESSION" ] || { echo "usage: identity-agent.sh [--apply] <session uuid> [workspace dir]" >&2; exit 2; }

BIN=${THREETCHED_BIN:-/usr/local/libexec/op-dbus/threetched/threetched}
CONFIG_DIR=${THREETCHED_CONFIG_DIR:-/var/lib/threetched}
HOST=${THREETCHED_HOST:-127.0.0.1}
PORT=${THREETCHED_PORT:-844}
SECRET_DIR=/etc/op-dbus/secrets
MCP_URL_BASE=${OP_IDENTITY_MCP_URL_BASE:-http://127.0.0.1:8445/identity-mcp}

die() {
    echo "identity-agent: $1" >&2
    exit 78
}

printf '%s' "$SESSION" |
    grep -Eqi '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' ||
    die "session must be a hyphenated UUID"
HEX=$(printf '%s' "$SESSION" | tr -d '-' | tr 'A-F' 'a-f')
ALIAS="identity_$HEX"
SERVER="id_$ALIAS"
SECRET="$SECRET_DIR/identity-mcp-$ALIAS"
CONFIG="$CONFIG_DIR/config.toml"

[ -x "$BIN" ] || die "threetched binary missing: $BIN"
command -v jq >/dev/null 2>&1 || die "jq is required"
if [ -n "$WORKSPACE_SRC" ]; then
    for file in AGENTS.md IDENTITY.md SOUL.md TOOLS.md USER.md HEARTBEAT.md; do
        [ -f "$WORKSPACE_SRC/$file" ] || die "workspace lacks $file"
    done
fi

threetched_config() {
    "$BIN" config "$@" --config-dir "$CONFIG_DIR"
}

if [ -n "$gnoppix_model" ]; then
    [ "$#" -eq 1 ] || die "expected only the enrolled Gnoppix session"
    . "$(dirname -- "$0")/lib.sh"
    require_gnoppix_member_binding "$SESSION" ""
    threetched_config get "agents.$ALIAS.enabled" --json | jq -e '.value == true or .value == "true"' >/dev/null ||
        die "the Gnoppix identity agent is not enabled"
    profile="gnoppix_$ALIAS"
    ref="custom.$profile"
    if [ "$gnoppix_model" = --gnoppix-developer-model ]; then
        dev="developer_$ALIAS"
        dev_ref=openai.gnoppix_developer
        model=gpt-6.2-astra
        threetched_config get "agents.$ALIAS.model_provider" --json | jq -e --arg ref "$ref" '.value == $ref' >/dev/null ||
            die "enrolled member model required"
        threetched_config get "agents.$ALIAS.runtime_profile" --json | jq -e --arg p "$profile" '.value == $p' >/dev/null ||
            die "enrolled member runtime profile required"
        jq -e '.active_profiles["openai-codex"] as $id | .profiles[$id] |
            .kind == "oauth" and (.access_token | startswith("enc2:"))' "$CONFIG_DIR/auth-profiles.json" >/dev/null ||
            die "native ChatGPT login required"
        threetched_config get risk_profiles.developer.allowed_tools --json |
            jq -e '.value | (if type == "string" then fromjson else . end) == ["shell"]' >/dev/null ||
            die "risk profile developer is missing or does not offer guest shell; run identity-gateway-config.sh first"
        [ "$APPLY" -eq 1 ] || { echo "identity-agent: would bind Developer mode to $model"; exit 0; }
        [ "$(id -u)" -eq 0 ] || die "--apply requires root"
        case "$(sv status /etc/runit/runsvdir/default/threetched-gateway)" in
            down:*) ;;
            *) die "stop threetched-gateway before binding the Developer model" ;;
        esac
        # The native property API does not expose workspace.path. Use its
        # ordinary per-agent directory, pointing at the member's real workspace.
        workspace="$CONFIG_DIR/agents/$ALIAS/workspace"
        [ -d "$workspace" ] || die "member workspace unavailable"
        dev_dir="$CONFIG_DIR/agents/$dev"
        [ ! -L "$dev_dir" ] || die "unexpected Developer agent directory"
        install -d -o root -g root -m 0700 "$dev_dir"
        if [ ! -e "$dev_dir/workspace" ] && [ ! -L "$dev_dir/workspace" ]; then
            ln -s "../$ALIAS/workspace" "$dev_dir/workspace"
        fi
        [ "$dev_dir/workspace" -ef "$workspace" ] || die "Developer workspace differs from member workspace"
        for section in "providers.models.$dev_ref" "agents.$dev" "agents.$dev.a2a" "agents.$dev.memory"; do
            threetched_config init "$section" >/dev/null || die "could not initialize Developer profile"
        done
        jq -n --arg a "/agents/$dev" \
            --arg server "$SERVER" --arg rt "$profile" --arg ref "$dev_ref" --arg model "$model" '[
            {op:"add",path:"/providers/models/openai/gnoppix_developer/model",value:$model},
            {op:"add",path:"/providers/models/openai/gnoppix_developer/wire_api",value:"responses"},
            {op:"add",path:"/providers/models/openai/gnoppix_developer/requires_openai_auth",value:true},
            {op:"add",path:($a+"/model_provider"),value:$ref},
            {op:"add",path:($a+"/runtime_profile"),value:$rt},
            {op:"add",path:($a+"/risk_profile"),value:"developer"},
            {op:"add",path:($a+"/mcp_bundles"),value:[$server]},
            {op:"add",path:($a+"/a2a/published"),value:false},
            {op:"add",path:($a+"/memory/backend"),value:"none"},
            {op:"add",path:($a+"/enabled"),value:true}
        ]' | threetched_config patch - >/dev/null || die "Developer model patch failed"
        setfacl -m m::rw "$CONFIG"
        threetched_config get "agents.$dev.model_provider" --json | jq -e --arg ref "$dev_ref" '.value == $ref' >/dev/null ||
            die "Developer model binding not confirmed"
        agent_settings() {
            # Compare the native CLI's properties, independent of alias width.
            props=$(threetched_config list --filter "agents.$1.") || return 1
            printf '%s\n' "$props" | sed -n "s/^  agents\\.$1\\.//p" |
                sed '/^model_provider =/d;/^risk_profile =/d;s/[[:space:]][[:space:]]*/ /g' | LC_ALL=C sort
        }
        base_settings=$(agent_settings "$ALIAS") && dev_settings=$(agent_settings "$dev") &&
            [ -n "$base_settings" ] && [ "$base_settings" = "$dev_settings" ] ||
            die "Developer agent settings differ from member settings"
        echo "identity-agent: bound Developer mode to $model"
        exit 0
    fi
    model=deepseek-v4.1-flash-1214
    key="$SECRET_DIR/cheaper-inference-api-key"
    [ -f "$key" ] && [ ! -L "$key" ] || die "Cheaper Inference key missing"
    case "$(stat -c '%u:%a:%G' "$key")" in
        0:400:*|0:600:*|0:640:opdbus-secrets) ;;
        *) die "unprotected Cheaper Inference key" ;;
    esac
    [ "$APPLY" -eq 1 ] || { echo "identity-agent: would bind $ALIAS to $model via Cheaper Inference"; exit 0; }
    [ "$(id -u)" -eq 0 ] || die "--apply requires root"
    listeners=$(ss -ltnH "sport = :$PORT") || die "gateway status unavailable"
    [ -z "$listeners" ] || die "stop the gateway before binding the model"
    threetched_config get "providers.models.$ref.model" --json >/dev/null 2>&1 ||
        threetched_config init "providers.models.$ref" >/dev/null
    threetched_config init "runtime_profiles.$profile" >/dev/null || die "could not initialize the member runtime profile"
    jq -ne --rawfile key "$key" --arg profile "$profile" --arg agent "$ALIAS" --arg model "$model" '
      ($key | rtrimstr("\n") | rtrimstr("\r")) as $k |
      if ($k | test("^[!-~]+$") | not) then error("invalid Cheaper Inference key") else
        ("/providers/models/custom/" + $profile) as $p | [
          {op:"add",path:($p+"/model"),value:$model},
          {op:"add",path:($p+"/uri"),value:"https://api.cheaperinference.com/v1"},
          {op:"add",path:($p+"/wire_api"),value:"chat_completions"},
          {op:"add",path:($p+"/native_tools"),value:true},
          {op:"add",path:($p+"/api_key"),value:$k},
          {op:"add",path:("/agents/"+$agent+"/model_provider"),value:("custom."+$profile)},
          {op:"add",path:("/runtime_profiles/"+$profile+"/max_tool_iterations"),value:10000},
          {op:"add",path:("/agents/"+$agent+"/runtime_profile"),value:$profile}
        ] end' | threetched_config patch - >/dev/null || die "member model patch failed"
    setfacl -m m::rw "$CONFIG_DIR/config.toml"
    threetched_config get "agents.$ALIAS.model_provider" --json | jq -e --arg ref "$ref" '.value == $ref' >/dev/null ||
        die "member model binding not confirmed"
    threetched_config get "agents.$ALIAS.runtime_profile" --json | jq -e --arg p "$profile" '.value == $p' >/dev/null &&
        threetched_config get "runtime_profiles.$profile.max_tool_iterations" --json | jq -e '(.value|tonumber) == 10000' >/dev/null ||
        die "member tool iteration budget not confirmed"
    echo "identity-agent: bound $ALIAS to Cheaper Inference $model"
    exit 0
fi

# The dashboard's current provider, so the new agent uses a configured model
# and no provider profile or key is created or copied here.
PROVIDER=$(threetched_config get agents.dashboard.model_provider --json | jq -er '.value | strings | select(test("^[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+$"))') ||
    die "dashboard has no valid model provider to reuse"
threetched_config get risk_profiles.identity_mcp_only.allowed_tools --json |
    jq -e '.value | (if type == "string" then fromjson else . end) == ["__opdbus_no_builtin__"]' >/dev/null ||
    die "risk profile identity_mcp_only is missing or offers built-in tools; run identity-gateway-config.sh first"
EXISTING_AGENT=false
RUNTIME_PROFILE=chatbot_500
threetched_config get "agents.$ALIAS.enabled" --json >/dev/null 2>&1 && EXISTING_AGENT=true
if [ "$EXISTING_AGENT" = true ]; then
    existing=$(threetched_config get "agents.$ALIAS.model_provider" --json | jq -r '.value')
    if [ "$existing" = "custom.gnoppix_$ALIAS" ]; then
        PROVIDER="$existing"
        current_runtime=$(threetched_config get "agents.$ALIAS.runtime_profile" --json | jq -er .value)
        [ "$current_runtime" != "gnoppix_$ALIAS" ] || RUNTIME_PROFILE="$current_runtime"
    fi
fi

echo "identity-agent: $ALIAS (provider $PROVIDER, risk identity_mcp_only, mcp $SERVER, existing=$EXISTING_AGENT)" >&2
if [ "$APPLY" -ne 1 ]; then
    echo "identity-agent: dry run; nothing written" >&2
    exit 0
fi

[ "$(id -u)" -eq 0 ] || die "--apply must run as root"
command -v ss >/dev/null 2>&1 || die "ss is required to confirm the gateway is not listening"
if ss -H -ltn "sport = :$PORT" | grep -q .; then
    die "the gateway is listening on $HOST:$PORT; stop it first"
fi
[ -f "$CONFIG" ] || die "$CONFIG missing"

if [ ! -s "$SECRET" ]; then
    umask 077
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$SECRET.tmp"
    chmod 0600 "$SECRET.tmp"
    mv -f "$SECRET.tmp" "$SECRET"
fi
[ "$(stat -Lc '%u %a' "$SECRET")" = "0 600" ] || die "$SECRET must be root-owned 0600"

# `config patch` edits existing named MCP servers but cannot create one, so the
# bundle and server are appended to the file the same way as the dashboard,
# accountability, control_plane and subsidiary entries. An existing entry must
# already match; it is never rewritten here. The secret is read inside python
# and never printed.
python3 - "$CONFIG" "$SERVER" "$MCP_URL_BASE/$ALIAS" "$SECRET" <<'EOF' || die "could not add the identity MCP server"
import os, re, secrets, stat, sys, tomllib
config, server, url, secret_path = sys.argv[1:]
secret = open(secret_path).read().rstrip("\r\n")
if not re.fullmatch(r"[0-9a-f]{64}", secret):
    sys.exit("identity MCP secret is malformed")
directory = os.open(os.path.dirname(config), os.O_DIRECTORY | os.O_RDONLY)
source = os.open("config.toml", os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK, dir_fd=directory)
with os.fdopen(source, "rb") as fh:
    st = os.fstat(source)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1:
        sys.exit("expected a root-owned regular configuration file")
    original = fh.read()
    acl = (os.getxattr(source, "system.posix_acl_access")
           if "system.posix_acl_access" in os.listxattr(source) else None)
text = original.decode("utf-8")
current = tomllib.loads(text)
# Write the backup through a new descriptor in the already-open directory.
backup = "config.toml.pre-" + server.removeprefix("id_") + "-" + secrets.token_hex(12)
create = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
with os.fdopen(os.open(backup, create, 0o600, dir_fd=directory), "wb") as fh:
    fh.write(original)
    fh.flush()
    os.fsync(fh.fileno())
servers = [s for s in current.get("mcp", {}).get("servers", []) if s.get("name") == server]
bundle = current.get("mcp_bundles", {}).get(server)
if servers or bundle is not None:
    entry = servers[0] if len(servers) == 1 else None
    ok = (entry is not None and bundle is not None
          and entry.get("transport") == "http" and entry.get("url") == url
          and entry.get("headers", {}).get("x-opdbus-identity-mcp") == secret
          and bundle.get("servers") == [server])
    sys.exit(0 if ok else "an existing " + server + " entry differs; reconcile it by hand")
block = (
    "\n[mcp_bundles.%s]\nservers = [\"%s\"]\n\n[[mcp.servers]]\nname = \"%s\"\n"
    "transport = \"http\"\nurl = \"%s\"\ntool_timeout_secs = 600\n"
    "headers = { \"x-opdbus-identity-mcp\" = \"%s\" }\n"
) % (server, server, server, url, secret)
new = text if text.endswith("\n") else text + "\n"
new += block
tomllib.loads(new)
# The outer directory grants write access to the gateway account. Publish
# from inside a pinned, root-private directory on the same filesystem.
stage = ".identity-agent-" + secrets.token_hex(12)
os.mkdir(stage, 0o700, dir_fd=directory)
stage_fd = os.open(stage, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
private = os.fstat(stage_fd)
if private.st_uid != 0 or stat.S_IMODE(private.st_mode) != 0o700:
    sys.exit("configuration staging directory is unsafe")
try:
    fd = os.open("config.toml", create, 0o600, dir_fd=stage_fd)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(new.encode("utf-8"))
            fh.flush()
            os.fchown(fd, st.st_uid, st.st_gid)
            if acl is not None:
                os.setxattr(fd, "system.posix_acl_access", acl)
            os.fchmod(fd, st.st_mode & 0o777)
            os.fsync(fd)
        os.replace("config.toml", "config.toml", src_dir_fd=stage_fd, dst_dir_fd=directory)
    except OSError:
        os.unlink("config.toml", dir_fd=stage_fd)
        raise
    os.fsync(directory)
finally:
    os.close(stage_fd)
    os.rmdir(stage, dir_fd=directory)
EOF
threetched_config get "mcp.servers.$SERVER.url" --json | jq -e --arg url "$MCP_URL_BASE/$ALIAS" '.value == $url' >/dev/null ||
    die "the gateway config does not read back $SERVER"

# A new agent is created section by section (init, then field patches), as
# deploy/runit/threetched/run creates its route agents.
for section in "agents.$ALIAS" "agents.$ALIAS.a2a" "agents.$ALIAS.memory"; do
    threetched_config init "$section" >/dev/null
done
jq -n --arg a "/agents/$ALIAS" --arg server "$SERVER" --arg provider "$PROVIDER" --arg runtime "$RUNTIME_PROFILE" '[
  {op:"add", path:($a + "/runtime_profile"), value:$runtime},
  {op:"add", path:($a + "/model_provider"), value:$provider},
  {op:"add", path:($a + "/risk_profile"), value:"identity_mcp_only"},
  {op:"add", path:($a + "/skill_bundles"), value:[]},
  {op:"add", path:($a + "/mcp_bundles"), value:[$server]},
  {op:"add", path:($a + "/a2a/published"), value:false},
  {op:"add", path:($a + "/memory/backend"), value:"none"},
  {op:"add", path:($a + "/enabled"), value:true}
]' | threetched_config patch - >/dev/null

if [ -n "$WORKSPACE_SRC" ]; then
    DEST="$CONFIG_DIR/agents/$ALIAS/workspace"
    install -d -o root -g root -m 0771 "$CONFIG_DIR/agents/$ALIAS" "$DEST"
    for file in AGENTS.md IDENTITY.md SOUL.md TOOLS.md USER.md HEARTBEAT.md; do
        install -o root -g root -m 0644 "$WORKSPACE_SRC/$file" "$DEST/$file"
    done
fi

threetched_config get "agents.$ALIAS.risk_profile" --json | jq -e '.value == "identity_mcp_only"' >/dev/null ||
    die "agent written without identity_mcp_only"
echo "identity-agent: wrote $ALIAS; start the gateway once" >&2
