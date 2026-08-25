#!/usr/bin/env bash
# Decompile the 2026-08-25 Vanguard build.
#
# Vanguard shipped a new build on 2026-08-21 (every component rebuilt within
# seven minutes of each other) and the host kept the previous one as .old. Our
# original corpus is that .old build, so this is the current one.
#
# The growth is concentrated in the protected components: vgc .grfn1 +21.9 MB,
# vgk .grfn1 +6.6 MB, vgm .grfn1 +6.3 MB, while vgtray -- the unprotected UI --
# moved 1,216 bytes.
#
# vgc.exe and vgm.exe still declare NumberOfRvaAndSizes = 11, so cle still
# cannot load them and they still need the blob path. The .grfn1 sections are
# larger than before, so they get chunked from the start rather than after
# burning half an hour discovering CFGFast cannot take them whole.
#
# Sequential, 8 GB each. Concurrent heavy jobs took the VM down once already.
set -u
cd "$(dirname "$0")/../.."
PY=tools/decomp/.venv/bin/python
OUT=docs/decomp-output/corpus-0825
B=vanguard/binaries/2026-08-25

WAIT_PID="${1:-}"
if [[ -n "$WAIT_PID" ]]; then
  echo "0825: waiting for pid $WAIT_PID"
  while kill -0 "$WAIT_PID" 2>/dev/null; do sleep 60; done
fi

pe() {   # name image [sections]
  echo "=== $(date +%H:%M:%S)  $1 ==="
  local args=(--out "$OUT/$1")
  [[ -n "${3:-}" ]] && args+=(--sections "$3")
  systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -- \
    timeout 14400 "$PY" -u tools/decomp/decomp_binary.py "$B/$2" "${args[@]}" \
    2>&1 | grep --line-buffered -vE 'RuntimeWarning|frozen site' | tail -3
}

blob() {  # name image section [chunk]
  echo "=== $(date +%H:%M:%S)  $1 (blob) ==="
  local args=(--section "$3" --out "$OUT/$1" --no-complete-scan)
  [[ -n "${4:-}" ]] && args+=(--chunk "$4")
  systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -- \
    timeout 21600 "$PY" -u tools/decomp/decomp_blob.py "$B/$2" "${args[@]}" \
    2>&1 | grep --line-buffered -vE 'RuntimeWarning|frozen site' | tail -3
}

pe   uninstall    uninstall.exe
pe   vgtray       vgtray.exe
pe   log-uploader log-uploader.exe
pe   vgrl         vgrl.dll
pe   vgk-plain    vgk.sys           .text,.stub0
pe   vgk-riot1    vgk.sys           .riot1
blob vgc-riot1    vgc.exe  .riot1
blob vgm-riot1    vgm.exe  .riot1
blob vgc-riot0    vgc.exe  .riot0
blob vgm-riot0    vgm.exe  .riot0
blob vgk-grfn1    vgk.sys  .grfn1  8388608
blob vgm-grfn1    vgm.exe  .grfn1  8388608
blob vgc-grfn1    vgc.exe  .grfn1  8388608

echo "=== $(date +%H:%M:%S)  0825 build complete ==="
tot=0
for d in "$OUT"/*/; do
  n=$(ls "$d"/*.c 2>/dev/null | wc -l); tot=$((tot + n))
  printf '  %-14s %6s\n' "$(basename "$d")" "$n"
done
echo "  TOTAL: $tot"
