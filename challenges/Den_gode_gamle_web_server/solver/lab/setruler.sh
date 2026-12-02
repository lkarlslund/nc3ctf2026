#!/bin/sh
# Rewrite the lab .htaccess with ruler values of an exact length. The entry count and the ini name
# length are free knobs too: php_value accepts any name, so the array's footprint can be moved in
# bigger steps than the value length alone allows.
#
#   sh tmp/lab/setruler.sh 64                        # 26 session.* entries, 64-char values
#   COUNT=8 sh tmp/lab/setruler.sh 64                # only the first 8
#   NAMELEN=4 sh tmp/lab/setruler.sh 64 /dev/stdout  # short arbitrary names
set -eu
L=${1:-26}
OUT=${2:-$(pwd)/tmp/lab/htdocs/.htaccess}
COUNT=${COUNT:-26}
NAMELEN=${NAMELEN:-0}
awk -v L="$L" -v COUNT="$COUNT" -v NAMELEN="$NAMELEN" -v REPEAT="${REPEAT:-1}" 'BEGIN {
    split("session.name session.save_path session.serialize_handler session.referer_check session.cookie_path session.cookie_domain session.cookie_samesite session.cache_limiter include_path default_charset mbstring.internal_encoding session.upload_progress.prefix session.upload_progress.name session.sid_length session.sid_bits_per_character session.gc_maxlifetime session.cookie_lifetime session.cookie_secure session.use_strict_session session.use_cookies session.use_only_cookies session.cache_expire session.gc_divisor session.gc_probability max_execution_time html_errors", k, " ")
    keys = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if (COUNT > 26) COUNT = 26
    REPEAT = (REPEAT == "" ? 1 : REPEAT + 0)
    for (rep = 0; rep < REPEAT; rep++) for (i = 1; i <= COUNT; i++) {
        name = k[i]
        if (NAMELEN > 0) {
            name = substr(keys, i, 1)
            while (length(name) < NAMELEN) name = name "z"
            name = substr(name, 1, NAMELEN)
        }
        r = substr(keys, i, 1)
        while (length(r) < L - 1) r = r "a"
        print "php_value " name " \"" r "\""
    }
}' > "$OUT"
