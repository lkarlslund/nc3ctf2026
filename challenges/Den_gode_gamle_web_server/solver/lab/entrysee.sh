#!/bin/sh
# Print every per-directory ini entry the worker restores at request end, with its chunk header.
#
# zend_restore_ini_entry_cb() runs once per per-directory entry at request shutdown and is where the
# chain's hijack happens: it calls entry->on_modify(entry, entry->value, ...). Printing name, value
# pointer, value length, on_modify and the two words of ZendMM chunk header in front of the value
# answers the three questions the length oracle cannot: how many entries this .htaccess really
# registers, where in the brk heap their value strings sit, and whether the one-byte write is
# visible in a neighbour's header. A header size word that is off by a byte, or a value pointer
# that is not in the entry's own region, is the corruption.
#
# usage: [PORT=8840] [TAG=entry] [ARGS=<labfuzz flags>] sh tmp/lab/entrysee.sh
set -u
cd . || exit 1
PFX=./tmp/httpd-lab
LAB=./tmp/lab
BIN=$PFX/bin/httpd
TAG="${TAG:-entry}"
PORT="${PORT:-8840}"
DOC="${DOC:-$LAB/htdocs}"
CONF=$LAB/gdb.conf.$PORT
GLOG=$LAB/entrysee-$TAG.log
PIDF=$LAB/entrysee.$PORT.pid
[ -f "$PIDF" ] && kill -9 "$(cat "$PIDF")" 2>/dev/null
rm -f "$GLOG" "$PIDF" "$CONF"
sed -e "s/^Listen 127.0.0.1:[0-9]*/Listen 127.0.0.1:$PORT/" \
    -e "s#^PidFile .*#PidFile \"$PIDF\"#" \
    -e "s#^ErrorLog .*#ErrorLog \"$LAB/fast_log.$PORT\"#" \
    -e "s#^DocumentRoot .*#DocumentRoot \"$DOC\"#" \
    -e "s#^<Directory \"[^\"]*htdocs\">#<Directory \"$DOC\">#" \
    "$LAB/gdb.conf" > "$CONF"

cat > "$LAB/entrysee.gdb.$TAG" <<GDB
set pagination off
set debuginfod enabled off
set auto-load safe-path /
set breakpoint pending on
set follow-fork-mode child
set logging file $GLOG
set logging overwrite on
set logging enabled on
break zend_restore_ini_entry_cb
commands
silent
break zend_restore_ini_entry_cb
commands
silent
printf "==ENTRY== rdi=%p\n", \$rdi
x/16gx \$rdi
printf "==VALHDR==\n"
x/6gx *(unsigned long*)(\$rdi+0x48)-0x20
printf "==VALTXT==\n"
x/4gx *(unsigned long*)(\$rdi+0x48)
continue
end
run
printf "==DONE==\n"
GDB

setsid sh -c "ulimit -c unlimited; exec env LD_LIBRARY_PATH=$PFX/lib setarch -R \
    gdb -q -x '$LAB/entrysee.gdb.$TAG' --args '$BIN' -d '$LAB' -f '$CONF' -DFOREGROUND" \
    >"$LAB/entrysee-$TAG.gdbout" 2>&1 &
SPID=$!
# gdb takes far longer to bring the worker up than a plain httpd: it resolves the whole libphp
# symbol table first, and the box is loaded, so a fixed 10 s wait was what made the first run
# report connection refused rather than anything about the request path.
i=0
while [ $i -lt 1400 ]; do
    if (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null; then break; fi
    i=$((i + 1)); sleep 0.25
done
[ $i -ge 600 ] && echo "WARN gdb httpd did not listen on $PORT after 350s"

LD_LIBRARY_PATH=$PFX/lib ./bin/labfuzz -timeout 60s -host "127.0.0.1:$PORT" \
    ${ARGS:--chunked -mode mix -cmode progress -size 1048576 -ckgroom 26 -cklen 24 -ckurl} \
    2>&1 | tr '\n' ' '
echo
sleep 2
echo "--- entries restored: $(grep -c '^==ENTRY==' "$GLOG" 2>/dev/null)"
grep -E '^==ENTRY==|^0x' "$GLOG" 2>/dev/null | head -80
kill -9 "$SPID" 2>/dev/null
for c in $(ps -o pid= --ppid "$SPID" 2>/dev/null); do kill -9 "$c" 2>/dev/null; done
echo "ENTRYSEEDONE tag=$TAG"
