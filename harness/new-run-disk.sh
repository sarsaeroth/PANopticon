#!/usr/bin/env bash
# Create a throwaway qcow2 overlay over the experiment base image.
#
# Hypervisor experiments crash the guest routinely, and a crashed Windows
# rewrites its boot-failure counters and pending-servicing state. Running each
# experiment on a fresh overlay keeps the base pristine, so a bad run costs a
# few seconds instead of a KVM heal cycle.
set -euo pipefail
BASE="${BASE:-$(dirname "$0")/state/win10/disk-amd-hv.qcow2}"
OUT="${1:-$(dirname "$0")/state/win10/run.qcow2}"
rm -f "$OUT"
qemu-img create -q -f qcow2 -b "$(realpath "$BASE")" -F qcow2 "$OUT"
echo "$OUT  (overlay on $(basename "$BASE"))"
