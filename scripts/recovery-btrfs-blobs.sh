#!/bin/bash
# One self-describing compressed Btrfs send blob per read-only subvolume.
# This is filesystem transport, not a Cozo logical cell serializer.
# The physical ublk device alone chunks disk writes.
set -euo pipefail
umask 077
: "${OP_BTRFS_STAGING_RESERVE_BYTES:=0}"
: "${OP_BTRFS_SEND_RATE:=}"
schema='{"name":"opdbus-btrfs-send-blob","version":2,"codec":"zstd","fields":{"source_uuid":"uuid","raw_bytes":"u64","raw_sha256":"sha256","payload_bytes":"u64","payload_sha256":"sha256"}}'
incremental_schema='{"name":"opdbus-btrfs-send-blob","version":3,"codec":"zstd","fields":{"source_uuid":"uuid","parent_uuid":"uuid","raw_bytes":"u64","raw_sha256":"sha256","payload_bytes":"u64","payload_sha256":"sha256"}}'
hash() { sha256sum -- "$1" | cut -d' ' -f1; }
size() { stat -c %s -- "$1"; }
check_ext4() { test "$(findmnt -n -o FSTYPE -T "$1")" = ext4 || { echo "Staging must be on ext4: $1" >&2; exit 1; }; }
pack() {
    local source="$1" dest="$2" parent work uuid stream payload header temp available reserve cap rate
    local send_parent="${3:-}" parent_uuid="" active_schema="$schema"
    local -a send_args=()
    source="$(realpath -e -- "$source")"; parent="$(realpath -e -- "$(dirname "$dest")")"
    dest="$parent/$(basename "$dest")"; check_ext4 "$parent"
    test ! -e "$dest"; test "$(btrfs property get -ts "$source" ro)" = ro=true
    test -z "$(btrfs subvolume list -o "$source")" || { echo "Nested subvolumes require separate streams" >&2; exit 1; }
    uuid="$(btrfs subvolume show "$source" | awk '$1=="UUID:" {print $2; exit}')"
    [[ "$uuid" =~ ^[0-9a-f-]{36}$ ]]
    if [[ -n "$send_parent" ]]; then
        send_parent="$(realpath -e -- "$send_parent")"
        test "$send_parent" != "$source"
        test "$(btrfs property get -ts "$send_parent" ro)" = ro=true
        parent_uuid="$(btrfs subvolume show "$send_parent" | awk '$1=="UUID:" {print $2; exit}')"
        [[ "$parent_uuid" =~ ^[0-9a-f-]{36}$ ]] && test "$parent_uuid" != "$uuid"
        send_args=(-p "$send_parent")
        active_schema="$incremental_schema"
    fi
    # Staging may briefly hold two raw and two compressed copies. Bound
    # the stream by available ext4 space and an operator-specified reserve.
    available="$(df -B1 --output=avail "$parent" | tail -n 1 | tr -d '[:space:]')"
    reserve="$OP_BTRFS_STAGING_RESERVE_BYTES"
    [[ "$available" =~ ^[0-9]+$ && "$reserve" =~ ^[0-9]+$ ]]
    (( available > reserve + 16777216 )) || { echo "Insufficient staging capacity" >&2; exit 1; }
    cap=$(((available-reserve-16777216)/4))
    ((cap>0))
    if ((cap>1099511627776)); then cap=1099511627776; fi
    rate="$OP_BTRFS_SEND_RATE"
    work="$(mktemp -d "$parent/.btrfs-blob-pack.XXXXXXXX")"
    echo "Staging $uuid: $work (raw-stream cap $cap bytes, reserve $reserve)" >&2
    stream="$work/stream.raw"; payload="$work/payload.zst"; temp="$work/stream.blob"
    if [[ -n "$rate" ]]; then
        command -v pv >/dev/null
        btrfs send "${send_args[@]}" "$source" | pv -q -L "$rate" | head -c "$((cap+1))" > "$stream"
    else
        btrfs send "${send_args[@]}" "$source" | head -c "$((cap+1))" > "$stream"
    fi
    test "$(size "$stream")" -le "$cap"
    zstd -1 -T1 -q -c -- "$stream" > "$payload"
    header="$(jq -cn --argjson schema "$active_schema" --arg uuid "$uuid" --arg parent "$parent_uuid" --argjson rb "$(size "$stream")" --arg rh "$(hash "$stream")" --argjson pb "$(size "$payload")" --arg ph "$(hash "$payload")" '{schema:$schema,source_uuid:$uuid,raw_bytes:$rb,raw_sha256:$rh,payload_bytes:$pb,payload_sha256:$ph} + (if $parent == "" then {} else {parent_uuid:$parent} end)')"
    { printf '%s\n' "$header"; cat -- "$payload"; } > "$temp"
    sync -f "$temp"
    verify "$temp" "$work/reconstructed.raw"
    cmp -- "$stream" "$work/reconstructed.raw"
    test "$(btrfs property get -ts "$source" ro)" = ro=true
    if [[ -n "$send_parent" ]]; then test "$(btrfs property get -ts "$send_parent" ro)" = ro=true; fi
    # Atomic publication, no overwriting; destination remains absent on
    # verification failure. Temporary output is on the same filesystem.
    ln -- "$temp" "$dest"; sync -f "$parent"
    rm -- "$payload" "$stream" "$work/reconstructed.raw" "$temp"
    rmdir -- "$work"
    echo "PACK_VERIFIED source_uuid=$uuid blobs=1 blob=$dest"
}
verify() {
    local blob="$1" dest="$2" parent scratch out header start uuid raw_bytes raw_hash payload_bytes payload_hash
    blob="$(realpath -e -- "$blob")"; test -f "$blob"
    parent="$(realpath -e -- "$(dirname "$dest")")"; dest="$parent/$(basename "$dest")"
    check_ext4 "$parent"; test ! -e "$dest"
    # Bound the header read even with malformed input; JSON is one line.
    header="$(dd if="$blob" bs=4096 count=1 status=none | LC_ALL=C head -n 1)"
    test "$(printf '%s' "$header" | wc -c)" -lt 4096
    jq -e --argjson schema "$schema" --argjson inc "$incremental_schema" '((.schema==$schema and (has("parent_uuid")|not)) or (.schema==$inc and (.parent_uuid|test("^[0-9a-f-]{36}$")) and .parent_uuid != .source_uuid)) and (.source_uuid|test("^[0-9a-f-]{36}$")) and (.raw_bytes|type=="number" and .>=1 and .<=1099511627776 and floor==.) and (.payload_bytes|type=="number" and .>=1 and .<=1099511627776 and floor==.) and (.raw_sha256|test("^[0-9a-f]{64}$")) and (.payload_sha256|test("^[0-9a-f]{64}$"))' <<< "$header" >/dev/null
    uuid="$(jq -r '.source_uuid' <<< "$header")"
    raw_bytes="$(jq -r '.raw_bytes' <<< "$header")"; raw_hash="$(jq -r '.raw_sha256' <<< "$header")"
    payload_bytes="$(jq -r '.payload_bytes' <<< "$header")"; payload_hash="$(jq -r '.payload_sha256' <<< "$header")"
    start=$(( $(printf '%s' "$header" | wc -c) + 2 ))
    test "$(( $(size "$blob") - start + 1 ))" = "$payload_bytes"
    test "$(tail -c +"$start" -- "$blob" | sha256sum | cut -d' ' -f1)" = "$payload_hash"
    scratch="$(mktemp -d "$parent/.btrfs-blob-verify.XXXXXXXX")"
    out="$scratch/reconstructed"
    # Bound decompression to the recorded raw length plus one byte, and
    # pipefail rejects overlong/malformed streams. No in-memory full stream.
    tail -c +"$start" -- "$blob" | zstd -q -d -c | head -c "$((raw_bytes+1))" > "$out"
    test "$(size "$out")" = "$raw_bytes"; test "$(hash "$out")" = "$raw_hash"
    sync -f "$out"; ln -- "$out" "$dest"; sync -f "$parent"
    rm -- "$out"; rmdir -- "$scratch"
    echo "STREAM_VERIFIED source_uuid=$uuid blobs=1 bytes=$raw_bytes sha256=$raw_hash"
}
case "${1:-}" in
    pack) test "$#" = 3; pack "$2" "$3";;
    pack-incremental) test "$#" = 4; pack "$3" "$4" "$2";;
    verify) test "$#" = 3; verify "$2" "$3";;
    *) echo "usage: $0 pack READONLY_SUBVOLUME NEW_EXT4_BLOB | pack-incremental READONLY_PARENT READONLY_SUBVOLUME NEW_EXT4_BLOB | verify BLOB NEW_EXT4_STREAM" >&2; exit 2;;
esac

