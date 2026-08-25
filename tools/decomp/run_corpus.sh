#!/usr/bin/env bash
# Decompile the whole Riot corpus, one job at a time.
#
# Sequential on purpose. Three parallel jobs capped at 10/10/12 GB against a
# 24 GB WSL ceiling took the VM down: per-process cgroup caps bound each job but
# nothing bounds the sum. One job actually resides in ~1.2 GB, so 8 GB is ample
# headroom and the ceiling is never approached.
#
# Every job checkpoints, so a kill costs ~20 functions rather than the run, and
# re-running this script resumes rather than restarts.
set -u
cd "$(dirname "$0")/../.."
PY=tools/decomp/.venv/bin/python
OUT=docs/decomp-output/corpus
B=vanguard/binaries/2026-08-04

run() {   # name image [sections]
  local name="$1" img="$2" secs="${3:-}"
  local args=(--out "$OUT/$name")
  [[ -n "$secs" ]] && args+=(--sections "$secs")
  echo "=== $(date +%H:%M:%S)  $name ==="
  systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -- \
    timeout 7200 "$PY" -u tools/decomp/decomp_binary.py "$B/$img" "${args[@]}" \
    2>&1 | grep -vE 'RuntimeWarning|frozen site' | tail -4
}

run vgk-plain    vgk.sys          .text,.stub0
run vgtray       vgtray.exe
run log-uploader log-uploader.exe
run vgk-riot1    vgk.sys          .riot1
run vgc-riot1    vgc.exe          .riot1
run vgm-riot1    vgm.exe          .riot1
run vgrl         vgrl.dll         .stub1

echo "=== $(date +%H:%M:%S)  queue complete ==="
for d in "$OUT"/*/; do
  printf '  %-16s %6s C files\n' "$(basename "$d")" "$(ls "$d"/*.c 2>/dev/null | wc -l)"
done
