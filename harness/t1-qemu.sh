#!/usr/bin/env bash
# T1 bring-up: QEMU under TCG with a software TPM 2.0 and Secure Boot firmware.
#
# TCG is deliberate, not a fallback. PANDA's record/replay is a TCG facility, so
# every T1 property has to hold without hardware virtualization or it will not
# survive the move onto PANDA. Running this under KVM would prove nothing.
#
# State layout (per-instance, so runs are reproducible and disposable):
#   $STATE/tpm/         swtpm NVRAM — the thing T1 has to get into the rr2 journal
#   $STATE/OVMF_VARS.fd writable copy of the pre-enrolled MS key variable store
#   $STATE/swtpm.sock   control channel between swtpm and QEMU
#
# Usage:
#   t1-qemu.sh [--state DIR] [--disk IMG] [--cdrom ISO] [--debug] [--mem N] [-- ...]
#     --debug   halt at reset and expose the gdbstub on :1234 (breakpoint loop)
#     anything after -- is passed through to QEMU verbatim

set -euo pipefail

STATE="${PWD}/harness/state/default"
DISK=""; CDROM=""; DEBUG=0; MEM=4096
PASSTHRU=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --state) STATE="$2"; shift 2 ;;
    --disk)  DISK="$2";  shift 2 ;;
    --cdrom) CDROM="$2"; shift 2 ;;
    --mem)   MEM="$2";   shift 2 ;;
    --debug) DEBUG=1;    shift ;;
    --)      shift; PASSTHRU=("$@"); break ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

OVMF_CODE=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd
OVMF_VARS_SRC=/usr/share/OVMF/OVMF_VARS_4M.ms.fd   # MS keys pre-enrolled
for f in "$OVMF_CODE" "$OVMF_VARS_SRC"; do
  [[ -r "$f" ]] || { echo "missing firmware: $f" >&2; exit 1; }
done

mkdir -p "$STATE/tpm"
[[ -f "$STATE/OVMF_VARS.fd" ]] || cp "$OVMF_VARS_SRC" "$STATE/OVMF_VARS.fd"

# swtpm runs as a separate process reachable over a unix socket. Under KVM that
# is unremarkable; under record/replay every response it sends is a
# non-deterministic input crossing into the guest, which is precisely the T1
# problem (PLAN.md 1.1 / 9 Q1). Keeping it isolated per-instance here so its
# state is inspectable after a run.
swtpm socket \
  --tpmstate dir="$STATE/tpm" \
  --ctrl type=unixio,path="$STATE/swtpm.sock" \
  --tpm2 \
  --log file="$STATE/swtpm.log",level=20 \
  --flags startup-clear &
SWTPM_PID=$!
trap 'kill $SWTPM_PID 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do [[ -S "$STATE/swtpm.sock" ]] && break; sleep 0.1; done
[[ -S "$STATE/swtpm.sock" ]] || { echo "swtpm socket never appeared; see $STATE/swtpm.log" >&2; exit 1; }

ARGS=(
  -machine q35,smm=on
  -accel tcg
  -cpu qemu64
  -m "$MEM"
  -global driver=cfi.pflash01,property=secure,value=on
  -drive if=pflash,format=raw,unit=0,readonly=on,file="$OVMF_CODE"
  -drive if=pflash,format=raw,unit=1,file="$STATE/OVMF_VARS.fd"
  -chardev socket,id=chrtpm,path="$STATE/swtpm.sock"
  -tpmdev emulator,id=tpm0,chardev=chrtpm
  -device tpm-crb,tpmdev=tpm0
  -display none
  -serial file:"$STATE/serial.log"
  -qmp unix:"$STATE/qmp.sock",server=on,wait=off
  -no-reboot
)
[[ -n "$DISK"  ]] && ARGS+=(-drive file="$DISK",if=none,id=hd0,format=qcow2 -device ide-hd,drive=hd0,bus=ide.0)
[[ -n "$CDROM" ]] && ARGS+=(-drive file="$CDROM",media=cdrom,readonly=on)
[[ "$DEBUG" == 1 ]] && ARGS+=(-s -S)

echo "state:   $STATE"
echo "gdbstub: $([[ $DEBUG == 1 ]] && echo 'tcp::1234 (halted at reset)' || echo disabled)"
exec qemu-system-x86_64 "${ARGS[@]}" "${PASSTHRU[@]}"
