#!/usr/bin/env bash
# Sweep the UNCOVERED windows of vgk.sys .grfn1.
#
# The 2026-08-30 sweep looks like 36,041 functions but touched only 27 of the
# section's 120 512-KB windows: every worker was killed by its pass timeout
# inside its FIRST window, so 46.5 MB has never been decompiled at all. Counting
# .c files hides that completely -- one window contributed 9,712 of them.
#
# So this does not re-sweep the section. It takes the gap list measured from the
# existing corpora and gives each worker a contiguous run of untouched windows.
#
#   sweep_vgk_gaps.sh [workers] [pass-seconds]
#
# Each worker loops until a pass adds no new functions, because decomp_blob only
# journals a window when it FINISHES it -- one long pass per window is the unit
# of progress, and a worker killed mid-window keeps its per-function entries but
# repeats the CFG build. Resumable: re-running skips journaled windows.
#
# Two different memory limits, and they are not interchangeable. --max-gb sets
# RLIMIT_AS (address space); MemoryMax is a cgroup RSS cap. A smoke test with
# --max-gb 2.0 died with MemoryError inside save_state at trivial RSS, because
# angr reserves far more address space than it touches. So: address space stays
# generous and the cgroup does the real containing -- if a worker's RSS actually
# runs away, only that worker is killed and its journal survives (save_state is
# atomic), where an RLIMIT_AS failure just aborts the pass early.
#
# 6 x 3G against 23G leaves the QEMU guest and the OS room. This box has been
# killed four times by the analysis cgroup.
set -u
cd "$(dirname "$0")/../.."
PY=tools/decomp/.venv/bin/python
# 2026-08-04, NOT 08-25. The existing corpus is at .grfn1 base 0x14018f000; the
# 08-25 build put .grfn1 at 0x14019f000 and grew it to 69 MB, so the gap list
# below names different code there. Sweeping 08-25 into this corpus would mix two
# address spaces in one directory -- the exact defect SEEDED-README warns about
# for the old blob-based vgk corpus.
IMG=vanguard/binaries/2026-08-04/vgk.sys
SEC=.grfn1
OUT=docs/decomp-output/vgk-grfn1-gaps
W=${1:-6}
PASS=${2:-5400}

[ -f "$IMG" ] || { echo "no image at $IMG" >&2; exit 1; }
mkdir -p "$OUT"

# The gaps, as measured. Contiguous runs of 512-KB windows holding zero
# recovered functions across vgk-grfn1-fresh and vgk-grfn1-sweep.
GAPS=(
  0x140a8f000-0x140b0f000
  0x140b8f000-0x14150f000
  0x14168f000-0x141f0f000
  0x141f8f000-0x14290f000
  0x14298f000-0x14330f000
  0x14348f000-0x143d8f000
)

# Flatten the gaps into 512-KB windows, then deal them round-robin so no worker
# draws only the cheap end of the section. Dealing contiguously would give one
# worker the 0.5 MB gap and another 9.5 MB.
mapfile -t WINDOWS < <(
  for g in "${GAPS[@]}"; do
    lo=$((${g%-*})); hi=$((${g#*-}))
    for ((a=lo; a<hi; a+=524288)); do
      b=$((a+524288)); [ $b -gt $hi ] && b=$hi
      printf '%x-%x\n' $a $b
    done
  done
)
echo "$(date +%H:%M:%S)  ${#WINDOWS[@]} uncovered windows, $W workers, ${PASS}s passes"

for ((i=0; i<W; i++)); do
  d="$OUT/w$i"; mkdir -p "$d"
  # this worker's share, round-robin
  mine=()
  for ((k=i; k<${#WINDOWS[@]}; k+=W)); do mine+=("${WINDOWS[$k]}"); done
  [ ${#mine[@]} -eq 0 ] && continue
  printf '  worker %d: %d windows\n' $i ${#mine[@]}
  (
    for r in "${mine[@]}"; do
      prev=-1
      while :; do
        n=$(ls "$d"/*.c 2>/dev/null | wc -l)
        [ "$n" -le "$prev" ] && break
        prev=$n
        echo "$(date +%H:%M:%S) w$i range $r: $n functions, starting pass" >>"$d/log"
        systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=0 -- \
          timeout "$PASS" "$PY" -u tools/decomp/decomp_blob.py "$IMG" \
            --section "$SEC" --out "$d" --chunk 524288 --cfg-timeout 180 \
            --limit 100000 --max-gb 6.0 --only-range "$r" >>"$d/log" 2>&1
      done
    done
    echo "$(date +%H:%M:%S) w$i done: $(ls "$d"/*.c 2>/dev/null | wc -l) functions" >>"$d/log"
  ) &
done
wait
echo "$(date +%H:%M:%S)  sweep finished: $(ls "$OUT"/w*/*.c 2>/dev/null | wc -l) functions"
