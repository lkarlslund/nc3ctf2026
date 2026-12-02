#!/bin/sh
# Fast shape probe for the 26 (Den gode gamle web server) ZendMM one-byte bug.
#
# The interesting stop only appears on the first request a prefork worker handles, because
# that is when Apache parses .htaccess and PHP registers the per-directory ini entries. So a
# measurement needs a fresh server per rep. one5.sh pays about 50 s per rep for gdb; this
# harness runs plain Apache with core dumps enabled and lets the kernel write the core, which
# brings a rep down to about two seconds. A core file appearing means this shape crashed.
#
# usage: PORT=<port> DOC=<dir> N=<reps> [ARGS=<labfuzz flags>] [TAG=<name>] sh tmp/lab/fast.sh
# example: PORT=8330 DOC=$PWD/tmp/lab/htdocs.six N=40 ARGS="-cklen 24" TAG=six24 sh tmp/lab/fast.sh
set -u
PFX=./tmp/httpd-lab
LAB=./tmp/lab
BIN=$PFX/bin/httpd
PORT="${PORT:-8330}"
DOC="${DOC:-$LAB/htdocs}"
N="${N:-40}"
TAGNAME="${TAG:-shape}"
CONF=$LAB/fast.conf.$PORT
PIDF=$LAB/fast.$PORT.pid
CDIR=$LAB/cores-$TAGNAME
OUT=$LAB/fast-$TAGNAME.out

mkdir -p "$CDIR"
[ -f "$PIDF" ] && kill -9 "$(cat "$PIDF")" 2>/dev/null
rm -f "$OUT" "$CONF" "$PIDF"

r=0
cores=0
while [ "$r" -lt "$N" ]; do
    sed -e "s/^Listen 127.0.0.1:[0-9]*/Listen 127.0.0.1:$PORT/" \
        -e "s#^PidFile .*#PidFile \"$PIDF\"#" \
        -e "s#^ErrorLog .*#ErrorLog \"$LAB/fast_log.$PORT\"#" \
        -e "s#^DocumentRoot .*#DocumentRoot \"$DOC\"#" \
        -e "s#^<Directory \"[^\"]*htdocs\">#<Directory \"$DOC\">#" \
        "$LAB/gdb.conf" > "$CONF"
    rm -f "$CDIR/core"
    ( cd "$CDIR" && ulimit -c unlimited && LD_LIBRARY_PATH=$PFX/lib setarch -R \
        "$BIN" -d "$LAB" -f "$CONF" -DFOREGROUND >/dev/null 2>&1 & )
    i=0
    while [ "$i" -lt 80 ]; do
        if (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null; then break; fi
        i=$((i + 1)); sleep 0.25
    done
    res=$(cd . && LD_LIBRARY_PATH=$PFX/lib ./bin/labfuzz -timeout 30s \
        -host "127.0.0.1:$PORT" ${ARGS:-} 2>&1 | tr '\n' ' ')
    echo "$res" >> "$OUT"
    bin/portwait 127.0.0.1:$PORT 8s || echo "WARN httpd did not listen on $PORT"
    if [ -f "$CDIR/core" ]; then
        mv "$CDIR/core" "$CDIR/core.$r"
        # The crash signal is recorded in the core's ELF notes; read it without gdb.
        sig=$(readelf -n "$CDIR/core.$r" 2>/dev/null | grep -m1 -oE 'SIG[A-Z]+')
        cores=$((cores + 1))
        echo "CORE rep=$r sig=${sig:-?} $res"
    else
        echo "ok   rep=$r $res"
    fi
    kill -9 "$(cat "$PIDF" 2>/dev/null)" 2>/dev/null
    r=$((r + 1))
done
echo "RESULT tag=$TAGNAME doc=$DOC args='${ARGS:-}' reps=$N cores=$cores"
