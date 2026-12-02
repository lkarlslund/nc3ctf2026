#!/bin/sh
# Measure the lab worker's real bases instead of assuming them.
#
# chainbuild takes -base (where libphp.so is mapped) and -heap (the brk heap the ZendMM block comes
# from). Both were guesses until now, and a wrong -base means the chain's first word calls into
# unmapped memory, which would look like "the shape never corrupts anything". This reads them from a
# worker that is alive: the prefork parent forks one child, that child answers the request, and its
# maps stay readable until the next rep kills it.
#
# usage: [PORT=8800] [ARGS=<labfuzz flags>] sh tmp/lab/readbase.sh
set -u
cd . || exit 1
PFX=./tmp/httpd-lab
LAB=./tmp/lab
PORT="${PORT:-8800}"
DOC="${DOC:-$PWD/$LAB/htdocs}"
CDIR=$LAB/cores-readbase
CONF=$LAB/fast.conf.$PORT
PIDF=$LAB/fast.$PORT.pid
mkdir -p "$CDIR" "$LAB/logs"
[ -f "$PIDF" ] && kill -9 "$(cat "$PIDF")" 2>/dev/null
rm -f "$CONF" "$PIDF"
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

CHILD=$(ps -o pid= --ppid "$SPID" 2>/dev/null | head -1 | tr -d ' ')
if [ -z "$CHILD" ]; then
    echo "NOCHILD parent=$SPID"
else
    echo "WORKER pid=$CHILD"
    # Snapshot first and analyse after: the prefork child can be reaped between the two, which made
    # an earlier version of this script print nothing at all.
    MAPS=$LAB/maps.$PORT.$CHILD.txt
    cp "/proc/$CHILD/maps" "$MAPS" 2>/dev/null || echo "(maps unreadable)"
    ENV=$LAB/environ.$PORT.$CHILD.txt
    tr '\0' '\n' < "/proc/$CHILD/environ" > "$ENV" 2>/dev/null
    echo "--- file-backed mappings"
    awk 'NF>=6 {print}' "$MAPS" | head -14
    echo "--- libphp or httpd text"
    grep -E 'libphp|httpd' "$MAPS" | head -6 || echo "(none: libphp is linked into httpd)"
    echo "--- heap and first anonymous regions"
    grep -n '\[heap\]' "$MAPS" || echo "(no [heap] label)"
    awk 'NF==5 {print}' "$MAPS" | head -6
    echo "--- total mappings: $(wc -l < "$MAPS")"
fi
kill -9 "$SPID" 2>/dev/null
echo "READBASEDONE port=$PORT"
