#!/bin/sh
# Byte-oracle shape sweep for 26 (Den gode gamle web server).
#
# The counter page proved byte-stable across reps: two reps of the same shape differ only in
# the Date and Set-Cookie header bytes, never in the body. So instead of asking the coarse
# question "did the length change", this compares each response body against a golden copy
# byte for byte and reports the offsets that differ. Any differing byte means the corrupted
# allocator word reached the printed output, which is the observable the whole hunt needs.
#
# The .htaccess entry shape is itself a dimension, so each config regenerates it from a spec.
#
# usage: PORT=<port> DOC=<dir> [REPS=<n>] sh tmp/lab/bytewatch.sh
set -u
cd . || exit 1
LAB=tmp/lab
PORT="${PORT:-8630}"
DOC="${DOC:-$PWD/tmp/lab/htdocs}"
REPS="${REPS:-1}"
BW=$LAB/bw
GOLD=$LAB/bw-golden
mkdir -p "$BW" "$GOLD"

# run <tag> <len> <count> <extra labfuzz flags>
# Two fresh workers on the same shape, bodies compared to each other. A difference means this
# shape lets the corrupted allocator word reach the printed output.
run() {
    tag=$1; len=$2; count=$3; shift 3
    printf '{"len":%s,"count":%s,"values":{}}\n' "$len" "$count" > "$LAB/bw-spec.json"
    DOC="$DOC" python3 "$LAB/mkht2.py" "$LAB/bw-spec.json" >/dev/null 2>&1
    rm -rf "$BW/$tag-a" "$BW/$tag-b"; mkdir -p "$BW/$tag-a" "$BW/$tag-b"
    for side in a b; do
        out=$(PORT=$PORT DOC="$DOC" N=1 TAG="bw-$tag$side" ARGS="-chunked -mode mix -cmode progress \
            -size 1048576 -timeout 40s -ckurl -cklen $len -dump $BW/$tag-$side $*" sh "$LAB/fast.sh" 2>&1)
        case "$out" in
            *CORE*) echo "CRASH tag=$tag len=$len count=$count side=$side $* :: $(echo "$out" | grep -m1 CORE | cut -c1-90)"
                    return ;;
        esac
    done
    for f in "$BW/$tag-a"/*.html; do
        [ -f "$f" ] || continue
        base=$(basename "$f")
        other="$BW/$tag-b/$base"
        [ -f "$other" ] || continue
        if ! cmp -s "$f" "$other"; then
            diffs=$(cmp -l "$f" "$other" 2>/dev/null | head -6 | awk '{printf "%s ",$1}')
            echo "DIFF tag=$tag len=$len count=$count file=$base $* bytes=[$diffs]"
        fi
    done
}

for char in B C; do
    for groom in 0 4 8 16 26; do
        run "ch$char-g$groom" 24 26 "-ckgroom $groom -ckchar $char"
    done
done
for count in 7 26 60; do
    run "n$count" 24 "$count" "-ckgroom 26 -ckchar B"
done
for len in 16 24 28 31; do
    run "L$len" "$len" 26 "-ckgroom 26 -ckchar B"
done
CK=$(tr -d '\n\r ' < "$LAB/probe-ckseq.txt")
run "chain" 24 26 "-ckgroom 26 -ckchar B -ckseq $CK"
echo "BYTEWATCHDONE"
