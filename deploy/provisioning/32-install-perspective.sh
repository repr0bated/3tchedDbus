#!/bin/sh
# Install one identity's perspective key (its Ed25519 signing key) into its
# identity volume, once. New containers and existing ones alike: the key is
# derived from the WireGuard secret the identity already has, so the key,
# session and sled stay the same.
#   32-install-perspective.sh <NAME> <DIR>
# DIR holds perspective.key and perspective.binding from
# `op-decoy-issuer issue-perspective --out DIR` (the control-plane chatbot,
# whose identity is the Decoy's WireGuard server key). Both files must be
# root-owned 0600. The pair is verified against the decoy trust store and the
# container's WireGuard key before anything is written. An installed pair is
# never replaced; the same pair again is a no-op. The host bridge reads the
# pair from the volume and signs that identity's seals with it.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
. "$(dirname -- "$0")/lib.sh"; need_root
[ "$#" = 2 ] || fail 'usage: 32-install-perspective.sh <NAME> <DIR>'
NAME=$1; SRC=$2
case $NAME in ''|*[!A-Za-z0-9_-]*|-*) fail 'invalid container name';; esac
case $SRC in /*) ;; *) fail 'absolute DIR required';; esac
[ -d "$SRC" ] && [ ! -L "$SRC" ] || fail "$SRC is not a directory"
require_host_tool "$BIN_ACCEPT"
[ -r "$TRUST" ] || fail "decoy trust store $TRUST absent"
incus() { command incus --force-local --project default "$@"; }
SLED=$(incus config device get "$NAME" sled source 2>/dev/null) || fail "$NAME has no sled device"
SESSION=${SLED#identity-}
[ "$SLED" = "identity-$SESSION" ] && [ "${#SESSION}" = 36 ] &&
  printf '%s\n' "$SESSION" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' || fail 'invalid identity volume'
DIR=$POOL_DIR/custom/default_$SLED
seed_path "$DIR"
[ "$(realpath -e "$DIR")" = "$DIR" ] || fail 'unsafe identity volume'
[ -f "$DIR/wireguard_pubkey" ] && [ ! -L "$DIR/wireguard_pubkey" ] || fail 'identity volume has no wireguard_pubkey'
KEY=$(cat "$DIR/wireguard_pubkey")
[ "$(incus config get "$NAME" user.opdbus.wireguard_public_key)" = "$KEY" ] ||
  fail "$NAME is not labelled with its volume's WireGuard key"
derived=$("$BIN_ACCEPT" derive --pubkey "$KEY") || fail 'cannot derive identity'
[ "${derived%% *}" = "$SESSION" ] || fail 'WireGuard key does not derive this session'
if [ -e "$SRC/perspective.key" ] || [ -L "$SRC/perspective.key" ]; then
  PUB=$("$BIN_ACCEPT" perspective --pubkey "$KEY" --dir "$SRC" --trust-store "$TRUST") ||
    fail 'perspective key does not verify for this identity'
  installed=0
  for file in perspective.key perspective.binding; do
    if [ -e "$DIR/$file" ] || [ -L "$DIR/$file" ]; then
      cmp -s -- "$SRC/$file" "$DIR/$file" || fail "$NAME already has a different $file; it is not replaced"
      installed=$((installed + 1))
    fi
  done
  if [ "$installed" = 2 ]; then
    echo "$NAME already has this perspective key ($PUB)"
    exit 0
  fi
  [ "$installed" = 0 ] || fail "$NAME has only part of a perspective key; inspect $DIR"
  umask 077
  for file in perspective.key perspective.binding; do
    install -o root -g root -m 0600 -- "$SRC/$file" "$DIR/.$file.tmp"
    mv -f -- "$DIR/.$file.tmp" "$DIR/$file"
  done
  "$BIN_ACCEPT" perspective --pubkey "$KEY" --dir "$DIR" --trust-store "$TRUST" >/dev/null ||
    fail 'installed perspective key does not verify'
  echo "$NAME (session $SESSION): perspective key $PUB installed"
elif [ -e "$SRC/perspective.binding" ] || [ -L "$SRC/perspective.binding" ]; then
  PUB=$("$BIN_ACCEPT" perspective-binding --pubkey "$KEY" --dir "$SRC" --trust-store "$TRUST") ||
    fail 'perspective binding does not verify for this identity'
  if [ -e "$DIR/perspective.binding" ] || [ -L "$DIR/perspective.binding" ]; then
    cmp -s -- "$SRC/perspective.binding" "$DIR/perspective.binding" ||
      fail "$NAME already has a different perspective.binding; it is not replaced"
    echo "$NAME already has this perspective binding ($PUB)"
    exit 0
  fi
  umask 077
  install -o root -g root -m 0600 -- "$SRC/perspective.binding" "$DIR/.perspective.binding.tmp"
  mv -f -- "$DIR/.perspective.binding.tmp" "$DIR/perspective.binding"
  "$BIN_ACCEPT" perspective-binding --pubkey "$KEY" --dir "$DIR" --trust-store "$TRUST" >/dev/null ||
    fail 'installed perspective binding does not verify'
  echo "$NAME (session $SESSION): perspective binding $PUB installed"
else
  fail "$SRC holds neither perspective.key nor perspective.binding"
fi
