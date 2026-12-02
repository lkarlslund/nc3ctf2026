#!/bin/sh
# Grid search for a crashing shape on the corrected lab (.htaccess values quoted, latin-1).
#
# Each config regenerates htdocs/.htaccess (entry count x entry length) and then runs N reps
# of one cookie shape against a fresh prefork server, because only the first request a worker
# handles parses .htaccess and registers the per-directory ini entries. A core means the
# corrupted free-list chunk was read back as an ini entry.
#
# usage: sh tmp/lab/grid2.sh [reps-per-config]
set -u
LAB=./tmp/lab
N="${1:-3}"
PORTBASE="${PORTBASE:-8420}"
cd "$LAB" || exit 1

tag=0
for hlen in 16 24 28 31; do
    for hcount in 7 26 60; do
        printf '{"len":%d,"count":%d}\n' "$hlen" "$hcount" > "grid-spec.json"
        DOC=$LAB/htdocs python3 mkht2.py grid-spec.json >/dev/null || exit 1
        for groom in 0 4 8 26; do
            for cklen in 24 28; do
                for ckchar in B C; do
                    tag=$((tag + 1))
                    p=$((PORTBASE + (tag % 40)))
                    name=g2-$tag
                    rm -f "fast-$name.out"
                    out=$(PORT=$p DOC=$LAB/htdocs N=$N TAG=$name \
                        ARGS="-ckgroom $groom -cklen $cklen -ckchar $ckchar -size 1048576" \
                        sh fast.sh 2>&1)
                    cores=$(echo "$out" | grep -c '^CORE')
                    shape=$(echo "$out" | grep -m1 '^ok\|^CORE' | \
                        awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]{3}$/ && $(i+1) ~ /^[0-9]+$/) printf "%s/%s ",$i,$(i+1)}')
                    if [ "$cores" != "0" ]; then
                        sig=$(echo "$out" | grep -m1 '^CORE' | grep -oE 'SIG[A-Z]+')
                        echo "HIT tag=$tag hlen=$hlen hcount=$hcount groom=$groom cklen=$cklen ckchar=$ckchar cores=$cores sig=${sig:-?} shape=$shape"
                    else
                        echo ".. tag=$tag hlen=$hlen hcount=$hcount groom=$groom cklen=$cklen ckchar=$ckchar shape=$shape"
                    fi
                done
            done
        done
    done
done
echo "GRIDDONE configs=$tag reps=$N"
