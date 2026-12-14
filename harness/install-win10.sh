#!/usr/bin/env bash
# Drive an unattended Windows install to completion under the T1 harness.
#
# Two things the bare harness does not handle on its own:
#
#  1. The retail Windows UEFI ISO boots through cdboot.efi, which prints
#     "Press any key to boot from CD or DVD" and gives up after ~5s. Nothing is
#     attached to press it, so the first boot times out and the firmware falls
#     through to an empty disk. We watch the firmware serial log and inject a
#     keypress over QMP when the prompt appears.
#
#  2. Under TCG a Windows install runs for hours, so the VM must outlive the
#     shell that started it — setsid, not just nohup.
#
# Only the CD prompt is answered, and only while the disk is still blank. Once
# Windows Boot Manager exists on disk it wins the boot order (bootindex=0) and
# the prompt never appears again.

set -euo pipefail
cd "$(dirname "$0")/.."

STATE="$PWD/harness/state/win10"
mkdir -p "$STATE/shots"
: > "$STATE/serial.log"

# LAUNCH_PREFIX exists so the VM can be started through `sudo -n -u $USER`,
# which re-initialises supplementary groups. After `usermod -aG kvm`, the
# running login session still lacks the group until it is recreated; going
# through sudo picks it up without restarting WSL. -cpu stays pinned either
# way, so PCRs from a KVM install remain comparable to a TCG run.
# LAUNCH_PREFIX is deliberately unquoted: it must word-split into a command.
# A QMP socket left by an earlier run would end the wait below early.
rm -f "$STATE/qmp.sock"
setsid nohup ${LAUNCH_PREFIX:-} ./harness/t1-qemu.sh \
  --state "$STATE" \
  --disk "$STATE/disk.qcow2" \
  --cdrom "$PWD/harness/iso/Win10_21H1_English_x64.iso" \
  --unattend "$PWD/harness/iso/unattend.iso" \
  --accel "${ACCEL:-tcg}" --smp "${SMP:-4}" --mem "${MEM:-3072}" \
  > "$STATE/launch.log" 2>&1 < /dev/null &

echo "vm launched, state=$STATE"

# wait up to 120s for the QMP socket
for ((i = 1; i <= 120; i++)); do
  if [[ -S "$STATE/qmp.sock" ]]; then
    break
  fi
  sleep 1
done
if [[ ! -S "$STATE/qmp.sock" ]]; then
  echo "qmp socket never appeared" >&2
  exit 1
fi
echo "qmp up"

# Answer the CD prompt. Poll rather than sleep-and-hope: the window is short and
# TCG boot timing is not predictable.
setsid nohup bash -c '
  STATE="'"$STATE"'"
  sent=0
  for _ in $(seq 1 600); do
    if [[ $sent -lt 6 ]] && tr -d "\000" < "$STATE/serial.log" 2>/dev/null | grep -q "Press any key to boot"; then
      python3 harness/qmp.py "$STATE/qmp.sock" hmp "sendkey ret" >/dev/null 2>&1 && sent=$((sent+1))
      sleep 1
      continue
    fi
    # Once setup starts writing, the CD prompt is behind us.
    if [[ $(stat -c %s "$STATE/disk.qcow2") -gt 52428800 ]]; then
      echo "setup is writing to disk; keypress watcher done (sent=$sent)" >> "$STATE/launch.log"
      exit 0
    fi
    sleep 2
  done
' > /dev/null 2>&1 < /dev/null &

echo "keypress watcher running"
