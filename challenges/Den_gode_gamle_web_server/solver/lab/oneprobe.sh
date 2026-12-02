#!/bin/sh
# One producer/consumer exchange against a freshly started prefork worker, then read back the
# oracle page. The managed-browser sandbox periodically sweeps detached processes, so httpd has to
# live inside this command: start, probe, kill, all in one invocation.
#
#   PORT=8137 PPATH='/heap.php?a=...' SHAPE='-ckgroom 26 -cklen 24' sh tmp/lab/oneprobe.sh
#
# Output: the dump file's path on STDOUT followed by the response body, so a caller can grep HIT.
set -eu
ROOT=$(pwd)
PORT=${PORT:-8137}
PPATH=${PPATH:-/index.php}
CPATH=${CPATH:-/leak.php}
SHAPE=${SHAPE:-}
CK=${CK:-}
OUT=${OUT:-tmp/lab/oneprobe}
CONF=${CONF:-$ROOT/tmp/lab/httpd.conf}
LAB=${LAB:-$ROOT/tmp/lab}
PFX=${PFX:-$ROOT/tmp/httpd-lab}
CMODE=${CMODE:-get}
SIZE=${SIZE:-1048576}
N=${N:-1}

pkill -9 -x httpd 2>/dev/null || true
sleep 1
rm -rf "$OUT"
mkdir -p "$OUT"
# One config per port so parallel probes and retries do not fight over the listening socket.
RC=$(mktemp "$ROOT/tmp/lab/httpd-XXXXXX.conf")
sed "s/^Listen .*/Listen 127.0.0.1:$PORT/" "$CONF" > "$RC"
setsid sh -c "cd '$LAB/htdocs' && ulimit -c unlimited; exec env LD_LIBRARY_PATH=$PFX/lib setarch -R '$PFX/bin/httpd' -d '$LAB' -f '$RC' -DFOREGROUND" </dev/null >/dev/null 2>&1 &
HP=$!
i=0
while [ $i -lt 40 ]; do
    if ss -ltn 2>/dev/null | grep -q ":$PORT "; then
        break
    fi
    i=$((i + 1))
    sleep 0.25
done
# shellcheck disable=SC2086
env LD_LIBRARY_PATH=$PFX/lib "$ROOT/bin/labfuzz" -host "127.0.0.1:$PORT" ${TLS:+-tls} -repeat "$N" \
    -timeout 15s -chunked -mode mix -cmode "$CMODE" -size "$SIZE" $SHAPE -ckurl -ckseq "$CK" \
    -path "$PPATH" -cpath "$CPATH" -dump "$OUT" >/dev/null 2>&1 || true
kill -9 "$HP" 2>/dev/null || true
pkill -9 -x httpd 2>/dev/null || true
BIG=$(grep -l 'HEAP lo=' "$OUT"/*.html 2>/dev/null | head -1)
[ -z "$BIG" ] && BIG=$(ls -S "$OUT"/*.html 2>/dev/null | head -1)
echo "FILE $BIG"
[ -n "$BIG" ] && cat "$BIG"
