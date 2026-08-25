#!/usr/bin/env bash
# Phase 2: the parts of the corpus that CFGFast cannot reach.
#
# Waits for the phase-1 queue to finish rather than running beside it -- three
# concurrent jobs at 10/10/12 GB against a 24 GB WSL ceiling already took the VM
# down once. One job at a time, 8 GB, and the sum never approaches the ceiling.
#
# vgk.sys .grfn1 is 62.6 MB of MBA with dispersed blocks, `ret` used as a
# computed jump, and 409 indirect branches. CFGFast is useless there. The
# trace is not: 6,138 executed block starts cluster into 2,359 fragments, and
# each linearises into straight-line code the pipeline handles.
set -u
cd "$(dirname "$0")/../.."
PY=tools/decomp/.venv/bin/python
OUT=docs/decomp-output/corpus

WAIT_PID="${1:-}"
if [[ -n "$WAIT_PID" ]]; then
  echo "phase2: waiting for phase-1 pid $WAIT_PID"
  while kill -0 "$WAIT_PID" 2>/dev/null; do sleep 30; done
  echo "phase2: phase-1 finished at $(date +%H:%M:%S)"
fi

echo "=== $(date +%H:%M:%S)  vgk .grfn1 (trace-anchored) ==="
systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -- \
  timeout 21600 "$PY" -u tools/decomp/decomp_grfn1.py \
  vanguard/binaries/2026-08-04/vgk.sys \
  --coverage harness/state/artifacts/vgk-coverage-run1.bin \
  --out "$OUT/vgk-grfn1" --python "$PY" \
  2>&1 | grep -vE 'RuntimeWarning|frozen site' | tail -6

echo "=== $(date +%H:%M:%S)  corpus totals ==="
tot=0
for d in "$OUT"/*/; do
  n=$(ls "$d"/*.c 2>/dev/null | wc -l)
  tot=$((tot + n))
  printf '  %-16s %6s C files\n' "$(basename "$d")" "$n"
done
echo "  TOTAL: $tot decompiled functions/regions"
