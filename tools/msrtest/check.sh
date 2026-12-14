#!/usr/bin/env bash
# Boot msrtest.elf under each configuration and check what the guest saw.
#   tools/msrtest/check.sh [qemu-system-x86_64]
# Default binary: vendor/qemu/build-opt/qemu-system-x86_64. Exits 1 on any FAIL.
set -uo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
QEMU="${1:-$ROOT/vendor/qemu/build-opt/qemu-system-x86_64}"
make -s || exit 1
FAILS=0

# boot CPU EXTRA [ENV=VAL ...]: run the kernel once; its key=value lines go to $OUT.
boot() {
  local cpu=$1 extra=$2
  shift 2
  # A QEMU stuck re-firing a timer ignores SIGTERM: -k sends SIGKILL after 5 s.
  OUT=$(env -u PANOPT_HW_MSRS -u PANOPT_MSR_GP -u PANOPT_TRACE_CPU "$@" \
    timeout -k 5 60 "$QEMU" -L "$ROOT/vendor/qemu/pc-bios" -machine q35 -accel tcg \
    -cpu "$cpu" -m 64 -display none -no-reboot -kernel msrtest.elf \
    -debugcon file:/dev/stdout -device isa-debug-exit,iobase=0xf4,iosize=4 \
    -serial none -monitor none $extra 2>&1)
}

# get KEY: the value the guest printed for KEY, as a decimal number.
get() {
  local line
  line=$(printf '%s\n' "$OUT" | grep "^$1=")
  if [[ -z "$line" ]]; then
    echo -1
    return
  fi
  echo $((16#${line#*=}))
}

# expect NAME CONDITION: CONDITION is an arithmetic expression over $(get ...) values.
expect() {
  if (( $2 )); then
    echo "ok   $1"
  else
    echo "FAIL $1"
    FAILS=$((FAILS + 1))
  fi
}

echo "== EPYC, PANOPT_HW_MSRS=1 (as recorded: APERF = MPERF = TSC)"
boot EPYC "" PANOPT_HW_MSRS=1
expect "finished" "$(printf '%s' "$OUT" | grep -c '^done')"
expect "CPUID 6 ECX[0] set" "$(get cpuid6_ecx0) == 1"
expect "MPERF counts through HLT" "$(get dmperf) * 10 > $(get dtsc) * 9"
expect "DEBUGCTL bit 6 masked, no #GP" "$(get debugctl_w40_gp) == 0"

echo "== EPYC, PANOPT_HW_MSRS=2 (hardware-like)"
boot EPYC "" PANOPT_HW_MSRS=2
expect "finished" "$(printf '%s' "$OUT" | grep -c '^done')"
expect "HLT woken by the APIC timer" "$(get hlt_woke_timer) == 1"
expect "MPERF stops in HLT" "$(get dmperf) * 10 < $(get dtsc)"
expect "MPERF write takes" "$(get mperf_after_write5) >= 5 && $(get mperf_after_write5) < 1000000"
expect "DEBUGCTL bit 0 reads back" "$(get debugctl_r) == 1"
expect "DEBUGCTL bit 6 #GP (AMD)" "$(get debugctl_w40_gp) == 1"
expect "DEBUGCTL bit 16 #GP" "$(get debugctl_w10000_gp) == 1"

echo "== EPYC, PANOPT_HW_MSRS=0 (off)"
boot EPYC "" PANOPT_HW_MSRS=0
expect "finished" "$(printf '%s' "$OUT" | grep -c '^done')"
expect "CPUID 6 ECX[0] clear" "$(get cpuid6_ecx0) == 0"

for ic in "" "-icount shift=0,sleep=off"; do
  echo "== Skylake-Client (TSC-deadline) ${ic:-without icount}"
  boot Skylake-Client "$ic" PANOPT_HW_MSRS=2
  expect "finished" "$(printf '%s' "$OUT" | grep -c '^done')"
  expect "TSC-deadline in CPUID" "$(get tscdl_cpuid) == 1"
  expect "MSR reads 0 outside deadline mode" "$(get tscdl_oneshot_readback) == 0"
  expect "armed deadline reads back" "$(get tscdl_armed_readback_nonzero) == 1"
  expect "fires exactly once" "$(get tscdl_fires) == 1"
  expect "MSR reads 0 after firing" "$(get tscdl_after_fire) == 0"
  expect "past deadline fires once" "$(get tscdl_past_fires) == 1"
  expect "MSR reads 0 after that" "$(get tscdl_past_after) == 0"
done

if (( FAILS > 0 )); then
  echo "RESULT FAIL ($FAILS)"
  exit 1
fi
echo "RESULT PASS"
