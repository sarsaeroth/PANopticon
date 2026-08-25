#!/usr/bin/env bash
# Phase 3: Tier 3 -- the encrypted sections, reachable only at runtime.
#
# vgc.exe and vgm.exe ship .text, .data, .pdata -- and vgm's entire 14.9 MB
# .grfn1 -- as ciphertext, flat at H 7.94-7.97. Roughly 100 MB of the corpus is
# simply not in the files. The invariant packing cannot avoid is that plaintext
# must be resident to execute, so the guest runs and the dump is taken while it
# is.
#
# Chained after phase 2 rather than run alongside it. Concurrent heavy jobs
# already took the VM down once: a TCG guest is ~5 GB and a decompile job ~5 GB,
# and nothing bounds the sum of separate cgroups.
set -u
cd "$(dirname "$0")/../.."

WAIT_PID="${1:-}"
if [[ -n "$WAIT_PID" ]]; then
  echo "phase3: waiting for phase-2 pid $WAIT_PID"
  while kill -0 "$WAIT_PID" 2>/dev/null; do sleep 60; done
  echo "phase3: phase-2 finished at $(date +%H:%M:%S)"
fi

echo "=== $(date +%H:%M:%S)  Tier 3: runtime capture of vgc/vgm ==="
tools/vanguard/capture-vgc.sh --confirm-run-vanguard --dump-after=2400

DUMP=harness/state/artifacts/vgc-runtime.elf
if [[ -s "$DUMP" ]]; then
  echo "=== resident images in the runtime dump ==="
  tools/decomp/.venv/bin/python tools/vanguard/find_unpacked.py "$DUMP" | tail -30
else
  echo "no runtime dump produced"
fi
echo "=== $(date +%H:%M:%S)  phase3 complete ==="
