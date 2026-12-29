#!/bin/sh
# Step 2: issue the identity of one service container (one that no person logs
# in as, like the agents' container). THE OWNER RUNS THIS IN PERSON: it creates
# a WireGuard key and has the Decoy sign an identity for it.
#   12-issue-service-identity.sh NAME [SSH_HOST]
# On the Decoy: a key pair in /etc/wireguard/identities, a peer with no routed
# address, and the signed identity (IID1). The private key stays there.
# On this host: the public key and the IID1, root-only, for step 3. Running it
# again continues or returns the same identity; it never replaces a key.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
set -eu
fail() { echo "issue-identity: $*" >&2; exit 1; }
[ "$(id -u)" != 0 ] || fail 'run as yourself, not root: it uses your SSH access to the Decoy'
[ "$#" = 1 ] || [ "$#" = 2 ] || fail 'expected NAME [SSH_HOST]'
name=$1 decoy=${2:-decoy}
case $name in ''|*[!A-Za-z0-9_-]*|-*|Malkovich) fail 'invalid container name';; esac
umask 077
catalog=$(sudo jq -er '.catalog_hash | select(test("^[0-9a-f]{64}$"))' /var/lib/opdbus/plugin-blobs/.manifest.json)
profile=$(sudo cat /etc/op-dbus/env/nextdns-profile)
case $profile in ''|*[!A-Za-z0-9]*) fail 'invalid NextDNS profile setting';; esac
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
ssh "$decoy" sudo sh -s -- "$name" "$catalog" "$profile" >"$work/out" <<'REMOTE'
set -eu
umask 077
name=$1 catalog=$2 profile=$3
dir=/etc/wireguard/identities conf=/etc/wireguard/wg-opdbus.conf
if [ ! -s "$dir/$name.key" ]; then
  wg genkey >"$dir/.$name.key"; mv -n -- "$dir/.$name.key" "$dir/$name.key"
fi
key=$(wg pubkey <"$dir/$name.key")
if ! grep -qF -- "$key" "$conf"; then
  cp -p -- "$conf" "$conf.before-$name"
  printf '\n# %s service container (no routed address)\n[Peer]\nPublicKey = %s\n' "$name" "$key" >>"$conf"
fi
wg set wg-opdbus peer "$key"
if [ ! -s "$dir/$name.iid1" ]; then
  /usr/local/bin/op-decoy-issuer issue-identity --pubkey "$key" --catalog-hash "$catalog" \
    --nextdns-profile "$profile" >"$dir/.$name.iid1"
  mv -- "$dir/.$name.iid1" "$dir/$name.iid1"
fi
printf '%s\n' "$key"
cat -- "$dir/$name.iid1"
REMOTE
key=$(sed -n 1p "$work/out")
printf '%s\n' "$key" | grep -Eq '^[A-Za-z0-9+/]{43}=$' || fail 'the Decoy returned no public key'
sed 1d "$work/out" >"$work/iid1"
[ -s "$work/iid1" ] || fail 'the Decoy returned no signed identity'
printf '%s\n' "$key" >"$work/key"
target=/var/lib/opdbus-release/identity-$name
sudo install -d -o root -g root -m 0700 "$target"
sudo install -o root -g root -m 0600 "$work/key" "$target/wireguard_pubkey"
sudo install -o root -g root -m 0600 "$work/iid1" "$target/issued_identity.iid1"
if [ "$name" = agents ]; then
  echo 'agents identity issued; after selecting the builder distribution: sudo deploy/provisioning/30-provision-container.sh new-builder'
else
  echo "identity for $name issued; next: 30-provision-container.sh new \"\$(cat $target/wireguard_pubkey)\" $target/issued_identity.iid1 $name"
fi
