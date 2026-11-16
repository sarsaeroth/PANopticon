#!/usr/bin/env bash
# Decompile a whole section, in resumable passes.
#
# decomp_blob.py journals its progress, so a killed run costs only the function
# in flight -- but each invocation rebuilds the current window's CFG before the
# journal skips what is finished, so one long run is far cheaper than many short
# ones. This loops until a pass adds nothing, which is what "done" looks like.
#
#   decomp_batch.sh <image> <section> <outdir> [chunk-bytes] [pass-seconds]
#
# CHUNK SIZE DOMINATES THROUGHPUT, by about eighty to one. On vgk .grfn1:
#
#     2 MB windows      ~70 functions per 9-minute pass
#   512 KB windows    6,041 functions per 9-minute pass
#
# A larger window spends the whole pass building its CFG and finishes almost
# nothing; a smaller one builds quickly and completes. 512 KB is the default for
# that reason -- do not raise it expecting fewer, cheaper passes.
set -u
cd "$(dirname "$0")/../.."
IMG=$1
SEC=$2
OUT=$3
CHUNK=${4:-524288}
PASS=${5:-3600}
PY=tools/decomp/.venv/bin/python

# loop passes until one adds no functions
prev=-1
while true; do
    n=$(ls "$OUT"/*.c 2>/dev/null | wc -l)
    if [ "$n" -le "$prev" ]; then
        echo "no progress in the last pass -- stopping at $n functions"
        break
    fi
    prev=$n
    echo "$(date +%H:%M:%S)  $n functions so far; starting a ${PASS}s pass"
    timeout "$PASS" "$PY" tools/decomp/decomp_blob.py "$IMG" \
        --section "$SEC" --out "$OUT" --chunk "$CHUNK" \
        --cfg-timeout 180 --limit 100000 >/dev/null 2>&1
done
final=$(ls "$OUT"/*.c 2>/dev/null | wc -l)
echo "final: $final functions in $OUT"
