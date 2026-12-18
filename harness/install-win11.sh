#!/usr/bin/env bash
# Unattended Windows 11 install onto a new single base image, guest clock pinned.
#
#   WIN11_ISO=/path/to/win11.iso IDENTITY_FROM=harness/state/identities/multi-6 \
#     harness/install-win11.sh OUT.qcow2
#
# Writes OUT.qcow2, OUT.OVMF_VARS.fd and OUT.clock, then exits when the guest
# powers itself off after its first logon.
#
# The clock. The install runs with the guest clock pinned at INSTALL_RTC, a
# little before the date analysis runs pin, and OUT.clock records it.
# t1-qemu.sh reads OUT.clock and refuses to boot the image unpinned or before
# that date: Windows never moves its clock back once it has seen a later time
# (it jumps forward to the last shutdown it recorded), so one unpinned boot
# committed into the base would leave every later run's date off.
#
# Licensing: the Enterprise evaluation is TIMEBASED_EVAL with no offline grace.
# A fresh install reads "Notification, 0xC004F009 grace time expired" at its
# first logon (2026-12-17), so no install date or clock window avoids the
# "license is expired" state; only online activation does, and the lab has no
# route out. The first-logon command records slmgr /dlv in
# C:\Windows\Temp\slmgr-dlv.txt.
#
# Two phases. Phase 1 is Windows PE copying the image to the disk: under KVM
# (--smm off, which WSL2 KVM needs) it takes minutes. QEMU runs with
# -no-reboot and exits when PE restarts, because after that restart the
# non-SMM firmware under KVM stalls in a timer delay before it prints anything
# (2026-12-17). Phase 2 is setup's specialize and OOBE passes and the first
# logon, under TCG with the secure-boot firmware the analysis runs use; it ends
# when the guest powers itself off. -cpu is the EPYC model the analysis runs
# use, minus SVM so no hypervisor is attempted during setup; the answer file
# turns Hyper-V and VBS off for later runs.
#
# Environment:
#   WIN11_ISO       Windows 11 install ISO (required for phase 1)
#   IDENTITY_FROM   identity directory with identity.env and tpm/ (required for phase 1)
#   INSTALL_RTC     guest date for the install (default 2026-09-26T12:00:00)
#   WIN_USER        local account name (default user)
#   DISK_SIZE       virtual disk size (default 64G)
#   START_PHASE     2 resumes from a disk whose phase 1 finished (default 1)
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $# -ne 1 ]]; then
  sed -n '2,8p' "$0"
  exit 2
fi
OUT="$(realpath -m "$1")"
OUT_BASE="${OUT%.qcow2}"
INSTALL_RTC="${INSTALL_RTC:-2026-09-26T12:00:00}"
WIN_USER="${WIN_USER:-user}"
DISK_SIZE="${DISK_SIZE:-64G}"
START_PHASE="${START_PHASE:-1}"
STATE="$PWD/harness/state/win11/install"
CPU='EPYC,-hypervisor,-svm'

if [[ "$START_PHASE" == 1 ]]; then
  ISO="${WIN11_ISO:?WIN11_ISO is required}"
  IDENT_DIR="${IDENTITY_FROM:?IDENTITY_FROM is required}"
  if [[ -e "$OUT" ]]; then
    echo "$OUT exists; refusing to overwrite a base image" >&2
    exit 1
  fi
  if [[ ! -f "$IDENT_DIR/identity.env" || ! -d "$IDENT_DIR/tpm" ]]; then
    echo "$IDENT_DIR needs identity.env and tpm/" >&2
    exit 1
  fi
  rm -rf "$STATE"
  mkdir -p "$STATE/unattend"

  # Guest account password: generated once, kept out of the repo.
  PASSFILE="$PWD/harness/state/win11/guest-password"
  if [[ ! -f "$PASSFILE" ]]; then
    ( umask 077; head -c 12 /dev/urandom | base64 | tr -d '/+=' > "$PASSFILE" )
  fi
  PASSWORD="$(cat "$PASSFILE")"

  # Identity for the install: SMBIOS, disk serial, MAC and TPM as the runs will
  # see them. GPT GUIDs, MachineGuid and the computer name are applied to the
  # finished disk by t1-qemu.sh on each run, so they are left out here (the
  # disk is blank); the computer name goes into the answer file instead.
  COMPUTER_NAME="$(sed -n 's/^COMPUTER_NAME=//p' "$IDENT_DIR/identity.env")"
  if [[ -z "$COMPUTER_NAME" ]]; then
    COMPUTER_NAME="DESKTOP-$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n' | tr 'a-f' 'A-F')"
  fi
  grep -vE '^(GPT_DISK_GUID|GPT_PART_GUIDS|MACHINE_GUID|COMPUTER_NAME)=' "$IDENT_DIR/identity.env" > "$STATE/identity.env"
  cp -r "$IDENT_DIR/tpm" "$STATE/tpm"

  # Answer file
  sed -e "s|@COMPUTER_NAME@|$COMPUTER_NAME|g" -e "s|@USER@|$WIN_USER|g" -e "s|@PASSWORD@|$PASSWORD|g" \
    harness/unattend/win11/autounattend.xml > "$STATE/unattend/autounattend.xml"
  genisoimage -quiet -J -r -V UNATTEND -o "$STATE/unattend.iso" "$STATE/unattend/autounattend.xml"
  rm -rf "$STATE/unattend"

  qemu-img create -q -f qcow2 "$OUT" "$DISK_SIZE"

  # Phase 1: Windows PE under KVM, exits at PE's restart.
  rm -f "$STATE/qmp.sock"
  ./harness/t1-qemu.sh --state "$STATE" --disk "$OUT" --cdrom "$(realpath "$ISO")" --unattend "$STATE/unattend.iso" \
    --rtc-base "$INSTALL_RTC" --accel kvm --smm off --cpu "$CPU" --smp 4 --mem 4096 -- -no-reboot \
    > "$STATE/launch1.log" 2>&1 < /dev/null &
  QEMU_PID=$!

  # The install ISO boots through cdboot.efi, which waits ~5 s for a key before
  # falling through to the blank disk. Its prompt is drawn on the screen only,
  # not on the serial log, so press Enter once a second for the first two
  # minutes, stopping as soon as setup is writing to the disk (from then on
  # the focused button is Cancel).
  sent=0
  for _ in $(seq 1 120); do
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
      break
    fi
    if [[ $(stat -c %s "$OUT") -gt 52428800 ]]; then
      break
    fi
    if [[ -S "$STATE/qmp.sock" ]]; then
      python3 harness/qmp.py "$STATE/qmp.sock" hmp "sendkey ret" > /dev/null 2>&1 || true
      sent=$((sent + 1))
    fi
    sleep 1
  done
  echo "phase 1: cd prompt answered $sent time(s); waiting for Windows PE to restart"
  set +e
  wait "$QEMU_PID"
  rc=$?
  set -e
  echo "phase 1: qemu exited ($rc)"
  if [[ $(stat -c %s "$OUT") -lt 4294967296 ]]; then
    echo "phase 1 wrote under 4 GiB to $OUT; setup did not get far enough" >&2
    exit 1
  fi
fi

if [[ ! -f "$STATE/OVMF_VARS.fd" || ! -f "$STATE/identity.env" ]]; then
  echo "$STATE has no phase 1 state to continue from" >&2
  exit 1
fi

# Phase 2: specialize, OOBE and the first logon under TCG, until power-off.
rm -f "$STATE/qmp.sock"
set +e
./harness/t1-qemu.sh --state "$STATE" --disk "$OUT" --rtc-base "$INSTALL_RTC" \
  --accel tcg --cpu "$CPU" --smp 2 --mem 4096 > "$STATE/launch2.log" 2>&1 < /dev/null
rc=$?
set -e
echo "phase 2: qemu exited ($rc)"

cp "$STATE/OVMF_VARS.fd" "$OUT_BASE.OVMF_VARS.fd"
{
  echo "# Guest clock window for $(basename "$OUT"); read by harness/t1-qemu.sh."
  echo "# Runs must pin --rtc-base inside [CLOCK_MIN, CLOCK_MAX]."
  echo "INSTALLED=$INSTALL_RTC"
  echo "CLOCK_MIN=$INSTALL_RTC"
} > "$OUT_BASE.clock"
echo "wrote $OUT_BASE.clock"
