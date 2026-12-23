#!/bin/bash
# Convert a read-only Btrfs subvolume to independently described compressed
# stream frames on ordinary ext4. This is filesystem transport, NOT a Cozo
# logical cell serializer. No receive, mounting, formatting, or LXD changes.
set -euo pipefail
umask 077
schema='{"name":"opdbus-btrfs-send-frame","version":1,"codec":"zstd","fields":{"source_uuid":"uuid","sequence":"u64","raw_bytes":"u64","raw_sha256":"sha256","payload_bytes":"u64","payload_sha256":"sha256"}}'
hash() { sha256sum -- "$1" | cut -d' ' -f1; }
size() { stat -c %s -- "$1"; }
check_ext4() { test "$(findmnt -n -o FSTYPE -T "$1")" = ext4 || { echo "Staging must be on ext4: $1" >&2; exit 1; }; }
pack() {
    local source="$1" dest="$2" parent work uuid stream n=0 data payload header name
    source="$(realpath -e -- "$source")"; parent="$(realpath -e -- "$(dirname "$dest")")"
    dest="$parent/$(basename "$dest")"; check_ext4 "$parent"
    test ! -e "$dest"; test "$(btrfs property get -ts "$source" ro)" = ro=true
    test -z "$(btrfs subvolume list -o "$source")" || { echo "Nested subvolumes require separate streams" >&2; exit 1; }
    uuid="$(btrfs subvolume show "$source" | awk '$1=="UUID:" {print $2; exit}')"
    [[ "$uuid" =~ ^[0-9a-f-]{36}$ ]]
    work="$(mktemp -d "$parent/.btrfs-blob-pack.XXXXXXXX")"
    echo "Staging $uuid: $work" >&2
    stream="$work/stream.raw"; btrfs send -f "$stream" "$source"
    split -b 4M -d -a 9 -- "$stream" "$work/raw-"
    mkdir "$work/bundle"
    for data in "$work"/raw-*; do
        printf -v name '%09d.blob' "$n"; payload="$work/payload"
        zstd -1 -T1 -q -c -- "$data" > "$payload"
        header="$(jq -cn --argjson schema "$schema" --arg uuid "$uuid" --argjson seq "$n" --argjson rb "$(size "$data")" --arg rh "$(hash "$data")" --argjson pb "$(size "$payload")" --arg ph "$(hash "$payload")" '{schema:$schema,source_uuid:$uuid,sequence:$seq,raw_bytes:$rb,raw_sha256:$rh,payload_bytes:$pb,payload_sha256:$ph}')"
        { printf '%s\n' "$header"; cat -- "$payload"; } > "$work/bundle/$name"
        n=$((n+1))
    done
    jq -cn --argjson schema "$schema" --arg uuid "$uuid" --argjson count "$n" --argjson bytes "$(size "$stream")" --arg sha "$(hash "$stream")" '{schema:$schema,source_uuid:$uuid,frames:$count,stream_bytes:$bytes,stream_sha256:$sha}' > "$work/bundle/manifest.json"
    verify "$work/bundle" "$work/reconstructed.raw"
    cmp -- "$stream" "$work/reconstructed.raw"
    test "$(btrfs property get -ts "$source" ro)" = ro=true
    mv -T --no-clobber -- "$work/bundle" "$dest"
    test -d "$dest" && test ! -e "$work/bundle"
    sync -f "$dest"
    # Only remove our generated staging intermediates after independent verification.
    rm -- "$work"/raw-* "$work/payload" "$stream" "$work/reconstructed.raw"
    rmdir -- "$work"
    echo "PACK_VERIFIED source_uuid=$uuid frames=$n bundle=$dest"
}
verify() {
    local bundle="$1" dest="$2" parent scratch out manifest uuid count expected_size expected_sha i name frame header data payload
    bundle="$(realpath -e -- "$bundle")"
    parent="$(realpath -e -- "$(dirname "$dest")")"; dest="$parent/$(basename "$dest")"
    check_ext4 "$parent"; test ! -e "$dest"
    manifest="$bundle/manifest.json"; test -f "$manifest"; test "$(size "$manifest")" -lt 8192
    jq -e --argjson schema "$schema" '.schema==$schema and (.source_uuid|type=="string") and (.frames|type=="number" and .>=1 and .<=1000000 and floor==.) and (.stream_bytes|type=="number" and .>=1 and floor==.) and (.stream_sha256|test("^[0-9a-f]{64}$"))' "$manifest" >/dev/null
    uuid="$(jq -r '.source_uuid' "$manifest")"; count="$(jq -r '.frames' "$manifest")"
    expected_size="$(jq -r '.stream_bytes' "$manifest")"; expected_sha="$(jq -r '.stream_sha256' "$manifest")"
    test "$(find "$bundle" -mindepth 1 -maxdepth 1 -type f -name '*.blob' | wc -l)" = "$count"
    scratch="$(mktemp -d "$parent/.btrfs-blob-verify.XXXXXXXX")"
    out="$scratch/reconstructed"; : > "$out"
    for ((i=0;i<count;i++)); do
        printf -v name '%09d.blob' "$i"; frame="$bundle/$name"
        test -f "$frame"; [ "$(size "$frame")" -lt 5000000 ]
        IFS= read -r header < "$frame"; test "$(printf '%s' "$header" | wc -c)" -lt 4096
        jq -e --argjson schema "$schema" --arg uuid "$uuid" --argjson i "$i" '.schema==$schema and .source_uuid==$uuid and .sequence==$i and (.raw_bytes|type=="number" and .>=1 and .<=4194304 and floor==.) and (.payload_bytes|type=="number" and .>=1 and .<=4500000 and floor==.) and (.raw_sha256|test("^[0-9a-f]{64}$")) and (.payload_sha256|test("^[0-9a-f]{64}$"))' <<< "$header" >/dev/null
        payload="$scratch/payload"; data="$scratch/raw"
        tail -n +2 -- "$frame" > "$payload"
        test "$(size "$payload")" = "$(jq -r '.payload_bytes' <<< "$header")"
        test "$(hash "$payload")" = "$(jq -r '.payload_sha256' <<< "$header")"
        zstd -q -d -c -- "$payload" | head -c 4194305 > "$data"
        test "$(size "$data")" = "$(jq -r '.raw_bytes' <<< "$header")"
        test "$(hash "$data")" = "$(jq -r '.raw_sha256' <<< "$header")"
        cat -- "$data" >> "$out"
    done
    test "$(size "$out")" = "$expected_size"; test "$(hash "$out")" = "$expected_sha"
    sync -f "$out"; ln -- "$out" "$dest"; sync -f "$parent"
    rm -- "$out" "$scratch/payload" "$scratch/raw"; rmdir -- "$scratch"
    echo "STREAM_VERIFIED source_uuid=$uuid frames=$count bytes=$expected_size sha256=$expected_sha"
}
case "${1:-}" in
    pack) test "$#" = 3; pack "$2" "$3";;
    verify) test "$#" = 3; verify "$2" "$3";;
    *) echo "usage: $0 pack READONLY_SUBVOLUME NEW_EXT4_BUNDLE | verify BUNDLE NEW_EXT4_STREAM" >&2; exit 2;;
esac

