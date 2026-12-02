#!/bin/sh
# Live-vs-lab shape comparison for 26 (Den gode gamle web server).
#
# The remote instance ships no files and has no heap oracle, so the only remote observable is
# the counter page itself: it is byte-stable across reps apart from Date/Set-Cookie. The lab
# runs the same index.php with a .htaccess we control. If a shape gives the same body in both,
# the lab heap map for that shape is a fair model of the remote one; if it differs, the remote
# ini set places something different in the printed string.
#
# usage: [PORT=<port>] [RULERS="8 16 24 ..."] [LENS="16 24"] [GROOM=26] [SIZE=1048576] [HOST=host:port] sh tmp/lab/cmplive.sh
set -u
cd . || exit 1
LAB=tmp/lab
PFX=$PWD/tmp/httpd-lab
BIN=$PFX/bin/httpd
PORT="${PORT:-8370}"
LENS="${LENS:-16 24}"
RULERS="${RULERS:-8 16 24 32 40 48 56 64 72}"
GROOM="${GROOM:-26}"
SIZE="${SIZE:-1048576}"
HOSTL="${HOST:-den-gode-gamle-web-server-8c26bda6ba880cb3-ctf.challs.challenges-nc3ctf.dk:1337}"
PPATH="${PPATH:-/index.php}"
CPATH="${CPATH:-/leak.php}"
CK=$(tr -d '\n\r ' < "$LAB/ck-v5.hex")
CONF=$PWD/$LAB/cmplive.conf
OUT=$LAB/cmplive

cat > "$CONF" <<EOF
ServerRoot "$PFX"
Listen $PORT
PidFile $PWD/$LAB/cmplive.pid
ErrorLog $PWD/$LAB/cmplive-error.log
LoadModule unixd_module modules/mod_unixd.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule authz_host_module modules/mod_authz_host.so
LoadModule dir_module modules/mod_dir.so
LoadModule mime_module modules/mod_mime.so
LoadModule alias_module modules/mod_alias.so
ServerName localhost
LoadModule php_module "$PWD/challenges/Den_gode_gamle_web_server/work/libphp.so"
TypesConfig conf/mime.types
AddType application/x-httpd-php .php
DocumentRoot "$PWD/$LAB/htdocs"
<Directory "$PWD/$LAB/htdocs">
    Options Indexes FollowSymLinks
    AllowOverride All
    Require all granted
</Directory>
DirectoryIndex index.php
LimitRequestBody 0
StartServers 1
MinSpareServers 0
MaxSpareServers 0
MaxRequestsPerChild 0
EOF

probe() {                      # probe <side> <cklen> -> "status-len md5"
    side=$1; cklen=$2
    O=$OUT/$side-$cklen
    rm -rf "$O"; mkdir -p "$O"
    if [ "$side" = lab ]; then
        env LD_LIBRARY_PATH=$PFX/lib "$BIN" -d "$PFX" -f "$CONF" -k stop >/dev/null 2>&1
        sleep 0.5
        env LD_LIBRARY_PATH=$PFX/lib "$BIN" -d "$PFX" -f "$CONF" -k start 2>/dev/null
        sleep 1
        env LD_LIBRARY_PATH=$PFX/lib ./bin/labfuzz -host "127.0.0.1:$PORT" -repeat 1 -timeout 20s \
            -mode mix -cmode get -size "$SIZE" -ckgroom "$GROOM" -cklen "$cklen" -ckurl \
            -ckseq "$CK" -path "$PPATH" -cpath "$CPATH" -dump "$O" >/dev/null 2>&1
        env LD_LIBRARY_PATH=$PFX/lib "$BIN" -d "$PFX" -f "$CONF" -k graceful >/dev/null 2>&1
    else
        env LD_LIBRARY_PATH=$PFX/lib ./bin/labfuzz -host "$HOSTL" -tls -repeat 1 -timeout 25s \
            -mode mix -cmode get -size "$SIZE" -ckgroom "$GROOM" -cklen "$cklen" -ckurl \
            -ckseq "$CK" -path "$PPATH" -cpath "$CPATH" -dump "$O" >/dev/null 2>&1
    fi
    F=$(ls -S "$O" 2>/dev/null | head -1)
    if [ -z "$F" ]; then echo "none"; return; fi
    printf "%s %s" "${F%%-*}-${F#*-}" "$(md5sum "$O/$F" | awk '{print substr($1,1,10)}')"
}

mkdir -p "$OUT"
printf 'groom=%s size=%s path=%s\n' "$GROOM" "$SIZE" "$PPATH"

# The remote .htaccess is fixed and unknown, so it is probed once and cached. The lab ruler is
# the free parameter: a ruler whose body differs from the cached remote body is a shape to test
# remotely, and a ruler whose body matches is consistent with the remote ini set.
LIVECACHE=$LAB/cmplive.livecache
mkdir -p "$LIVECACHE"
for L in $LENS; do
    r=$(probe live "$L")
    printf '%s\n' "$r" > "$LIVECACHE/$L"
done
printf 'remote baseline: %s\n' "$(cat "$LIVECACHE/$(echo $LENS | awk '{print $1}')")"

printf '%-6s %-6s %-26s %s\n' ruler cklen lab vs-remote
for R in $RULERS; do
    sh $LAB/setruler.sh "$R" >/dev/null 2>&1
    for L in $LENS; do
        labr=$(probe lab "$L")
        cached=$(cat "$LIVECACHE/$L")
        if [ "$labr" = "$cached" ]; then tag="same as remote"; else tag="DIFFERS"; fi
        printf '%-6s %-6s %-26s %s\n' "$R" "$L" "${labr##*/}" "$tag"
    done
done
env LD_LIBRARY_PATH=$PFX/lib "$BIN" -d "$PFX" -f "$CONF" -k stop >/dev/null 2>&1
exit 0
