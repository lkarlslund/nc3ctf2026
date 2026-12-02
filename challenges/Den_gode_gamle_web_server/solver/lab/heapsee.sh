#!/bin/sh
# Read the live worker's brk heap and locate every per-directory ini value string in it.
#
# Sweeping Cookie parameters has produced three consecutive flat results, which means the shape
# parameters are being chosen from an unmeasured picture. This harness measures the picture: one
# prefork worker answers one exchange, and while it is still alive heapgrep reads its [heap] out
# of /proc/<pid>/mem and reports, for each ini value string, its address and the 16-byte ZendMM
# chunk header in front of it. From that we get the entry count that .htaccess really registers,
# which entry sits next to which, and whether a neighbour's header carries the one-byte write.
#
# usage: [PORT=8850] [TAG=heap] [NEEDLES="str str"] [ARGS=<labfuzz flags>] sh tmp/lab/heapsee.sh
# A missing NEEDLES defaults to the 26 ruler strings mkht2.py writes, letter A..Z.
set -u
cd . || exit 1
PFX=./tmp/httpd-lab
LAB=./tmp/lab
PORT="${PORT:-8850}"
DOC="${DOC:-$LAB/htdocs}"
TAGNAME="${TAG:-heap}"
CDIR=$LAB/cores-heapsee-$TAGNAME
CONF=$LAB/fast.conf.$PORT
PIDF=$LAB/fast.$PORT.pid
OUT=$LAB/heapsee-$TAGNAME.out
mkdir -p "$CDIR" "$LAB/logs"
[ -f "$PIDF" ] && kill -9 "$(cat "$PIDF")" 2>/dev/null
rm -f "$CONF" "$PIDF" "$OUT"
sed -e "s/^Listen 127.0.0.1:[0-9]*/Listen 127.0.0.1:$PORT/" \
    -e "s#^PidFile .*#PidFile \"$PIDF\"#" \
    -e "s#^ErrorLog .*#ErrorLog \"$LAB/fast_log.$PORT\"#" \
    -e "s#^DocumentRoot .*#DocumentRoot \"$DOC\"#" \
    -e "s#^<Directory \"[^\"]*htdocs\">#<Directory \"$DOC\">#" \
    "$LAB/gdb.conf" > "$CONF"
setsid sh -c "cd '$CDIR' && ulimit -c unlimited; exec env LD_LIBRARY_PATH=$PFX/lib setarch -R \
    '$PFX/bin/httpd' -d '$LAB' -f '$CONF' -DFOREGROUND" >/dev/null 2>&1 &
SPID=$!
bin/portwait 127.0.0.1:$PORT 25s || echo "WARN httpd did not listen on $PORT"

LD_LIBRARY_PATH=$PFX/lib ./bin/labfuzz -timeout 30s -host "127.0.0.1:$PORT" \
    ${ARGS:--chunked -mode mix -cmode progress -size 1048576 -ckgroom 26 -cklen 24 -ckurl} \
    2>&1 | tr '\n' ' '
echo

# The parent reaps finished workers lazily, so a plain --ppid listing often hands back a zombie,
# whose /proc files have no heap at all. Take the newest worker that is actually running.
CHILD=$(ps -o pid=,stat= --ppid "$SPID" 2>/dev/null | awk '$2 !~ /Z/ {print $1}' | tail -1 | tr -d ' ')
if [ -z "$CHILD" ]; then
    echo "NOCHILD parent=$SPID"
else
    echo "WORKER pid=$CHILD (heap read by heapgrep from /proc/$CHILD/mem)"
    NARGS=""
    if [ -n "${NEEDLES:-}" ]; then
        for nd in $NEEDLES; do NARGS="$NARGS -needle $nd"; done
    else
        i=0
        while [ "$i" -lt "${COUNT:-26}" ]; do
            L=$(printf "\\$(printf '%03o' $((65 + i)))")
            NARGS="$NARGS -needle ${L}${L}${L}${L}${L}${L}${L}${L}0123456789ABCDEF"
            i=$((i + 1))
        done
    fi
    LD_LIBRARY_PATH=$PFX/lib bin/heapgrep -pid "$CHILD" $NARGS -before 24 -after 40 \
        -label "$TAGNAME" > "$OUT" 2>&1
    sed -n '1,4p;/NEEDLE/p' "$OUT"
    echo "--- hits with headers (first 40):"
    grep -A2 '^HIT' "$OUT" | head -120
fi
kill -9 "$SPID" 2>/dev/null
echo "HEAPSEEDONE tag=$TAGNAME out=$OUT"
