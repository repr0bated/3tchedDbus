#!/bin/bash
# Stream one immutable Btrfs subvolume into a v2 schema-bearing blob.
# Bind original raw byte count and digest to independently decompressed
# published bytes; avoid storing the raw stream and reconstructed raw
# simultaneously during pack. Compatible with recovery-btrfs-blobs.sh verify.
set -Eeuo pipefail
umask 077
: "${OP_BTRFS_STAGING_RESERVE_BYTES:=0}"
: "${OP_BTRFS_SEND_RATE:=}"
test "$#" = 2
source="$(realpath -e -- "$1")"
parent="$(realpath -e -- "$(dirname "$2")")"
dest="$parent/$(basename "$2")"
test "$(findmnt -n -o FSTYPE -T "$parent")" = ext4
test ! -e "$dest"
test "$(btrfs property get -ts "$source" ro)" = ro=true
test -z "$(btrfs subvolume list -o "$source")"
uuid="$(btrfs subvolume show "$source" | awk '$1=="UUID:" {print $2;exit}')"
[[ "$uuid" =~ ^[0-9a-f-]{36}$ ]]
available="$(df -B1 --output=avail "$parent"|tail -1|tr -d '[:space:]')"
reserve="$OP_BTRFS_STAGING_RESERVE_BYTES"
[[ "$available" =~ ^[0-9]+$ && "$reserve" =~ ^[0-9]+$ ]]
(( available > reserve + 16777216 ))
cap=$(((available-reserve-16777216)/2))
(( cap > 0 ))
if (( cap > 1099511627776 )); then cap=1099511627776; fi
work="$(mktemp -d "$parent/.btrfs-stream-pack.XXXXXXXX")"
echo "STREAM_PACK $uuid $work compressed_cap=$cap"
pids=()
cleanup(){
 rc=$?
 for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
 wait 2>/dev/null || true
 if (( rc != 0 )); then echo "STREAM_PACK_FAILED partial=$work rc=$rc" >&2; fi
 exit "$rc"
}
trap cleanup EXIT
mkfifo "$work/hash.pipe" "$work/count.pipe"
sha256sum < "$work/hash.pipe" > "$work/raw.sha" & pids+=("$!")
wc -c < "$work/count.pipe" > "$work/raw.bytes" & pids+=("$!")
if [[ -n "$OP_BTRFS_SEND_RATE" ]]; then
 btrfs send "$source" | pv -q -L "$OP_BTRFS_SEND_RATE" | tee "$work/hash.pipe" "$work/count.pipe" | zstd -1 -T1 -q -c | head -c "$((cap+1))" > "$work/payload.zst"
else
 btrfs send "$source" | tee "$work/hash.pipe" "$work/count.pipe" | zstd -1 -T1 -q -c | head -c "$((cap+1))" > "$work/payload.zst"
fi
for p in "${pids[@]}"; do wait "$p"; done
pids=()
raw_bytes="$(tr -d '[:space:]' < "$work/raw.bytes")"
raw_hash="$(cut -d' ' -f1 "$work/raw.sha")"
payload_bytes="$(stat -c %s "$work/payload.zst")"
payload_hash="$(sha256sum "$work/payload.zst"|cut -d' ' -f1)"
[[ "$raw_bytes" =~ ^[0-9]+$ && "$raw_hash" =~ ^[0-9a-f]{64}$ ]]
(( raw_bytes > 0 && raw_bytes <= 1099511627776 && payload_bytes > 0 && payload_bytes <= cap ))
schema='{"name":"opdbus-btrfs-send-blob","version":2,"codec":"zstd","fields":{"source_uuid":"uuid","raw_bytes":"u64","raw_sha256":"sha256","payload_bytes":"u64","payload_sha256":"sha256"}}'
header="$(jq -cn --argjson schema "$schema" --arg uuid "$uuid" --argjson rb "$raw_bytes" --arg rh "$raw_hash" --argjson pb "$payload_bytes" --arg ph "$payload_hash" '{schema:$schema,source_uuid:$uuid,raw_bytes:$rb,raw_sha256:$rh,payload_bytes:$pb,payload_sha256:$ph}')"
{ printf '%s\n' "$header"; cat "$work/payload.zst"; } > "$work/stream.blob"
sync -f "$work/stream.blob"
offset=$(( ${#header} + 2 ))
test "$(( $(stat -c %s "$work/stream.blob") - offset + 1 ))" = "$payload_bytes"
test "$(tail -c +"$offset" "$work/stream.blob" | sha256sum | cut -d' ' -f1)" = "$payload_hash"
# Independent decode from final bytes before atomic publication.
sha256sum < "$work/hash.pipe" > "$work/verified.sha" & pids+=("$!")
wc -c < "$work/count.pipe" > "$work/verified.bytes" & pids+=("$!")
tail -c +"$offset" "$work/stream.blob" | zstd -q -d -c | head -c "$((raw_bytes+1))" | tee "$work/hash.pipe" "$work/count.pipe" > /dev/null
for p in "${pids[@]}"; do wait "$p"; done
pids=()
test "$(cut -d' ' -f1 "$work/verified.sha")" = "$raw_hash"
test "$(tr -d '[:space:]' < "$work/verified.bytes")" = "$raw_bytes"
test "$(btrfs property get -ts "$source" ro)" = ro=true
test "$(btrfs subvolume show "$source"|awk '$1=="UUID:" {print $2;exit}')" = "$uuid"
ln "$work/stream.blob" "$dest"
sync -f "$parent"
rm "$work/payload.zst" "$work/stream.blob" "$work/hash.pipe" "$work/count.pipe" "$work/raw.sha" "$work/raw.bytes" "$work/verified.sha" "$work/verified.bytes"
rmdir "$work"
echo "PACK_VERIFIED source_uuid=$uuid blobs=1 blob=$dest raw_bytes=$raw_bytes raw_sha256=$raw_hash payload_bytes=$payload_bytes"
trap - EXIT
