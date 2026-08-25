#!/usr/bin/env bash
# vgc.exe and vgm.exe sections, via blob loading.
#
# Both declare NumberOfRvaAndSizes = 11 (SizeOfOptionalHeader 200) against the
# usual 16 / 240. Windows tolerates the short data directory; cle indexes past
# the end and raises IndexError, so the ordinary path loaded neither binary and
# reported zero functions in about two seconds each -- a silent total loss.
#
# Loading each section as a flat blob at its virtual address sidesteps the
# header. vgc .riot1 alone yields 33,093 functions that way.
set -u
cd "$(dirname "$0")/../.."
PY=tools/decomp/.venv/bin/python
OUT=docs/decomp-output/corpus
B=vanguard/binaries/2026-08-04

WAIT_PID="${1:-}"
if [[ -n "$WAIT_PID" ]]; then
  echo "blob: waiting for pid $WAIT_PID"
  while kill -0 "$WAIT_PID" 2>/dev/null; do sleep 30; done
fi

run() {  # name image section
  echo "=== $(date +%H:%M:%S)  $1 ==="
  systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -- \
    timeout 14400 "$PY" -u tools/decomp/decomp_blob.py "$B/$2" \
    --section "$3" --out "$OUT/$1" 2>&1 \
    | grep -vE 'RuntimeWarning|frozen site' | tail -3
}

run vgc-riot1 vgc.exe .riot1
run vgm-riot1 vgm.exe .riot1
run vgc-grfn1 vgc.exe .grfn1
run vgc-riot0 vgc.exe .riot0
run vgm-riot0 vgm.exe .riot0

echo "=== $(date +%H:%M:%S)  blob phase complete ==="
