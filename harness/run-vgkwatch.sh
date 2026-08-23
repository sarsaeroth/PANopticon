#!/usr/bin/env bash
# Boot the staged guest under TCG with the vgk watcher.
#
# State lives under harness/state/runs rather than /tmp: a TCG boot takes the
# better part of an hour, and /tmp is cleared between sessions, which has
# already cost one complete run.
set -euo pipefail
cd "$(dirname "$0")/.."
export QEMU_BIN="$PWD/vendor/qemu/build-opt/qemu-system-x86_64"
STATE="${1:-$PWD/harness/state/runs/vgkwatch}"
rm -rf "$STATE"; mkdir -p "$STATE"
exec tools/netlab/netlab.sh exec -- ./harness/t1-qemu.sh \
  --state "$STATE" --cpu 'EPYC,-hypervisor' --accel tcg --smp 1 --mem 4096 \
  --disk harness/state/win10/disk-vanguard.qcow2 --net lab \
  -- -panda vgkwatch
