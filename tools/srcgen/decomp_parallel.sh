#!/usr/bin/env bash
# Sweep a section in parallel, one worker per address range.
#
# decomp_blob is single-threaded and spends ~0.6 s per function, so vgk .grfn1
# at an estimated 110,000 functions is on the order of eighteen hours in one
# process. The journal is per output directory, so ranges can be swept
# independently and merged afterwards -- no shared state, no locking.
#
#   decomp_parallel.sh <image> <section> <outdir> [workers] [seconds]
#
# Each worker gets its own directory under <outdir>/w<N> and its own journal, so
# interrupting the sweep costs only the functions in flight. Re-running resumes.
# Merge with: cp -n <outdir>/w*/*.c <outdir>/merged/
#
# GIVE IT HOURS, NOT MINUTES. Every worker builds a CFG for its first window
# before decompiling anything, so a short run is all startup: a 420-second test
# with 8 cold workers produced 410 functions, against 925 from one already-warm
# process in 540 seconds. The parallelism only pays once that cost is amortised,
# which is the regime this is for -- the whole section, overnight -- and not the
# regime a quick check measures.
set -u
cd "$(dirname "$0")/../.."
IMG=$1
SEC=$2
OUT=$3
W=${4:-8}
SECS=${5:-3600}
PY=tools/decomp/.venv/bin/python

# section VA and raw size, from the PE header
read -r VA SZ < <("$PY" - "$IMG" "$SEC" <<'PYEOF'
import struct, sys
d=open(sys.argv[1],'rb').read()
pe=struct.unpack('<I',d[0x3c:0x40])[0]; n=struct.unpack('<H',d[pe+6:pe+8])[0]
o0=pe+24; base=struct.unpack('<Q',d[o0+24:o0+32])[0]
so=o0+struct.unpack('<H',d[pe+20:pe+22])[0]
for i in range(n):
    o=so+i*40
    if d[o:o+8].rstrip(b'\0').decode('latin1')==sys.argv[2]:
        vsz,va,rsz,ro=struct.unpack('<IIII',d[o+8:o+24]); print(f'{base+va:x} {rsz:x}')
PYEOF
)
lo=$((16#$VA))
size=$((16#$SZ))
# per-worker span, rounded up
span=$(( (size + W - 1) / W ))
end=$((lo + size))
echo "section $SEC at 0x$VA, $size bytes; $W workers, $((span/1048576)) MB each"
mkdir -p "$OUT"
for ((i=0; i<W; i++)); do
    a=$((lo + i * span))
    b=$((a + span))
    if [ "$b" -gt "$end" ]; then
        b=$end
    fi
    if [ "$a" -ge "$end" ]; then
        break
    fi
    d="$OUT/w$i"
    mkdir -p "$d"
    range=$(printf '%x-%x' "$a" "$b")
    ( timeout "$SECS" "$PY" tools/decomp/decomp_blob.py "$IMG" --section "$SEC" \
        --out "$d" --chunk 524288 --cfg-timeout 60 --limit 100000 \
        --only-range "$range" >"$d/log" 2>&1 ) &
    printf '  worker %d: 0x%x-0x%x\n' $i $a $b
done
wait
tot=$(ls "$OUT"/w*/*.c 2>/dev/null | wc -l)
echo "sweep finished: $tot functions across $W workers"
