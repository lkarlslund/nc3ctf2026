#!/bin/sh
# One-byte free-list sweep. Compare only the numeric status/length signature of the
# producer and the three consumers, so any real length or status change is a HIT.
L=${LIVE:?}
CK=$(tr -d '\n' < tmp/lab/probe-ckseq.txt)
OFF=$1
STEP=${STEP:-1}
GOOD='200 3431 200 3431 200 3431 200 3431 '
D="tmp/lab/b4d-$OFF"
mkdir -p "$D"
i=0
while [ "$i" -lt 256 ]; do
  b=$(printf '%02x' "$i")
  case "$OFF" in
    head) A="-ckhead $b" ;;
    mid)  A="-ckmid $b" ;;
    tail) A="-cktail $b" ;;
  esac
  raw=$(bin/labfuzz -host "$L" -tls -size 1048576 -cklen 24 -ckgroom 26 -ckurl -ckseq "$CK" -repeat 1 -dump "$D" $A 2>&1)
  sig=$(printf '%s' "$raw" | grep -o -E '[0-9]{3} [0-9]+' | tr '\n' ' ')
  [ "$sig" = "$GOOD" ] || echo "HIT off=$OFF b=$b sig=[$sig] :: $(printf '%s' "$raw" | tr -s ' \n' ' ')"
  i=$((i+STEP))
done
echo "B4-DONE $OFF"
