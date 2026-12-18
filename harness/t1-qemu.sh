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
#     --cpu     CPU model (default qemu64). Use an AMD model such as EPYC to
#               expose SVM, which TCG implements; it does not implement VMX.
#     --iommu   amd-iommu | intel-iommu. VBS wants an IOMMU for its
#               DMA-protection platform security level (PLAN.md 3.4); QEMU
#               emulates both, so this needs no new device model.
#     --accel   tcg (default) or kvm. Install under kvm for speed, then run the
#               same disk under tcg for analysis — -cpu is pinned either way.
#               On WSL2, kvm needs --smm off (see the firmware selection below).
#     --smm     on (default) | off. off also switches to the non-SMM firmware.
#     --record F  record a deterministic session into F
#     --replay F  replay F. The external swtpm is not consulted: TPM responses
#                 come out of the journal, so a fresh empty TPM is fine.
#     --identity stable|fresh (default stable)
#               stable: SMBIOS UUID, disk serial, MAC and TPM state persist in
#                 $STATE/identity.env and are reused every run.
#               fresh: regenerate all of them and wipe the TPM.
#               Default is stable because wiping is the destructive act: a
#               target that derives identity from the TPM sees a brand new
#               machine every boot, which is anomalous in itself and destroys
#               continuity across an analysis.
#     --net none|lab (default none)
#               none: no NIC, the structural no-egress posture.
#               lab:  a NIC on the contained lab network. Requires the harness
#                     to be run inside it:
#                       tools/netlab/netlab.sh exec -- ./harness/t1-qemu.sh --net lab ...
#                     The namespace has only loopback, so there is no route out
#                     regardless of what the guest or the responders do.
#     --rtc-base DATE  start the guest RTC at DATE (e.g. 2026-09-28T12:00:00)
#               instead of the host clock. The analyst password expires 42 days
#               after it was set (2026-08-20 -> 2026-10-01); past that, autologon
#               fails (Winlogon result 1327), the logon-triggered capture task
#               never runs, and vgk is never started. Pinning the date keeps the
#               guest inside the validity window and makes the guest date
#               reproducible. netlab has no time source, so it does not resync.
#     --debug   halt at reset and expose the gdbstub on :1234 (breakpoint loop)
#     anything after -- is passed through to QEMU verbatim

set -euo pipefail

STATE="${PWD}/harness/state/default"
DISK=""; CDROM=""; DEBUG=0; MEM=4096; ACCEL=tcg; SMP=2; UNATTEND=""
RR_MODE=""; RR_FILE=""; ICOUNT_SHIFT=7; CPU=qemu64; IOMMU=""; SMM=on; DEBUG_SERIAL=""; RTC_BASE=""
IDENTITY=stable; NETMODE=none

# Prefer the patched tree: upstream QEMU does not journal TPM traffic, so
# record/replay of a measured boot only works with harness/patches applied.
#
# Order matters. harness/panopticon-vmm is the optimised, patched build we
# actually ship and test against: a symlink to vendor/qemu/build-opt (-O2), so
# rebuilding build-opt updates it, and PANDA plugins resolve next to the real
# binary (panda-load.c follows /proc/self/exe). Since 2026-12-10; the copy it
# replaced lagged the patch series by months (pan-ljj). The old binary is kept
# as harness/state/panopticon-vmm-2026-08-21. vendor/qemu/build is the --enable-debug tree,
# which is roughly 2x slower (5.5s vs 2.7s just to reach the firmware prompt)
# and was the old default -- so every run had to remember to override QEMU_BIN,
# and a forgotten override cost half the throughput silently. Stock
# qemu-system-x86_64 is the last resort and cannot do T1 at all.
for _cand in "$PWD/harness/panopticon-vmm" \
             "$PWD/vendor/qemu/build-opt/qemu-system-x86_64" \
             "$PWD/vendor/qemu/build/qemu-system-x86_64"; do
  [[ -n "${QEMU_BIN:-}" ]] && break
  [[ -x "$_cand" ]] && QEMU_BIN="$_cand"
done
QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
[[ -x "$QEMU_BIN" ]] || command -v "$QEMU_BIN" >/dev/null || QEMU_BIN=qemu-system-x86_64

# QEMU locates pc-bios relative to its own executable, so a binary copied out of
# the build tree cannot find its ROMs. Point -L at the source tree explicitly.
# (The binary is deliberately not named qemu-system-* so that a stray
# `pkill -f qemu-system-...` from an unrelated project cannot kill our VMs.)
QEMU_DATA="${QEMU_DATA:-$PWD/vendor/qemu/pc-bios}"
PASSTHRU=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --state) STATE="$2"; shift 2 ;;
    --disk)  DISK="$2";  shift 2 ;;
    --cdrom) CDROM="$2"; shift 2 ;;
    --mem)   MEM="$2";   shift 2 ;;
    --smp)   SMP="$2";   shift 2 ;;
    --accel) ACCEL="$2"; shift 2 ;;
    --cpu)   CPU="$2";   shift 2 ;;
    --iommu) IOMMU="$2"; shift 2 ;;
    # COM2 as a TCP server, for Windows kernel debugging. kd.exe lives on the
    # Windows side and speaks named pipes, not TCP, so a relay bridges the two;
    # WSL listening ports are reachable from Windows over localhost, which is
    # the property that makes this work at all. Serial only -- the guest gets
    # no network path out, so containment is unchanged.
    --debug-serial) DEBUG_SERIAL="$2"; shift 2 ;;
    --rtc-base) RTC_BASE="$2"; shift 2 ;;
    --unattend) UNATTEND="$2"; shift 2 ;;
    --smm)
      # SMM interacts badly with a guest hypervisor: QEMU enters SMM while
      # still in guest mode, so the SMRAM fetch at SMBASE+0x8000 is translated
      # through the guest's nested page tables. See docs/t2-hyperv-blocker.md.
      SMM="$2"; shift 2;;
    --record) RR_MODE=record; RR_FILE="$2"; shift 2 ;;
    --replay) RR_MODE=replay; RR_FILE="$2"; shift 2 ;;
    --icount-shift) ICOUNT_SHIFT="$2"; shift 2 ;;
    # stable  keep the machine's identity across runs (default)
    # fresh   regenerate it, and wipe the TPM with it
    --identity) IDENTITY="$2"; shift 2 ;;
    # none: no NIC at all (the old posture). lab: the contained lab network,
    # which must be entered via tools/netlab/netlab.sh exec.
    --net) NETMODE="$2"; shift 2 ;;
    --debug) DEBUG=1;    shift ;;
    --)      shift; PASSTHRU=("$@"); break ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

# ---------------------------------------------------------------------------
# Guest clock window
#
# A Windows image may carry IMAGE.clock (written by harness/install-win11.sh)
# next to it or next to any image in its backing chain. Windows will not move
# its clock back once it has seen a later date (it jumps forward to the last
# shutdown time it recorded), so a single unpinned boot committed into the
# base leaves every later run's guest date wrong. With a .clock file the run
# must pin --rtc-base inside
# [CLOCK_MIN, CLOCK_MAX]. PANOPT_CLOCK_CHECK=0 skips the check.
# ---------------------------------------------------------------------------
if [[ -n "$DISK" && "${PANOPT_CLOCK_CHECK:-1}" != 0 ]]; then
  CLOCK_FILE=""
  CHAIN="$(qemu-img info --backing-chain --output=json "$DISK" 2>/dev/null \
    | python3 -c 'import json, sys
for layer in json.load(sys.stdin):
    print(layer["filename"])' || true)"
  while read -r layer; do
    if [[ -n "$layer" && -f "${layer%.qcow2}.clock" ]]; then
      CLOCK_FILE="${layer%.qcow2}.clock"
    fi
  done <<< "$CHAIN"
  if [[ -n "$CLOCK_FILE" ]]; then
    CLOCK_MIN="$(sed -n 's/^CLOCK_MIN=//p' "$CLOCK_FILE")"
    CLOCK_MAX="$(sed -n 's/^CLOCK_MAX=//p' "$CLOCK_FILE")"
    if [[ -z "$RTC_BASE" ]]; then
      echo "$CLOCK_FILE: this image must run with --rtc-base in [$CLOCK_MIN, ${CLOCK_MAX:-?}]" >&2
      exit 2
    fi
    rtc_s="$(date -d "$RTC_BASE" +%s)"
    if [[ -n "$CLOCK_MIN" && "$rtc_s" -lt "$(date -d "$CLOCK_MIN" +%s)" ]]; then
      echo "--rtc-base $RTC_BASE is before $CLOCK_MIN ($CLOCK_FILE)" >&2
      exit 2
    fi
    if [[ -n "$CLOCK_MAX" && "$rtc_s" -gt "$(date -d "$CLOCK_MAX" +%s)" ]]; then
      echo "--rtc-base $RTC_BASE is after $CLOCK_MAX ($CLOCK_FILE)" >&2
      exit 2
    fi
  fi
fi

# The secboot build is compiled with SMM_REQUIRE and hangs before the display
# comes up on a machine without SMM, so --smm off needs the plain build. That
# build still enforces Secure Boot from the same pre-enrolled variable store;
# it just does not protect the store with SMM. It is also a different firmware
# image, so PCR0 differs from an SMM boot.
#
# --smm off is what makes --accel kvm usable on WSL2: the SMI Windows raises
# for a runtime variable write makes KVM enter SMM, and the nested VMRUN for
# that state is rejected (KVM: entry failed, hardware error 0xffffffff,
# SMM=1 EIP=8000). Captures stay on TCG with SMM on.
if [[ "$SMM" == off ]]; then
  OVMF_CODE=/usr/share/OVMF/OVMF_CODE_4M.fd
else
  OVMF_CODE=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd
fi
OVMF_VARS_SRC=/usr/share/OVMF/OVMF_VARS_4M.ms.fd   # MS keys pre-enrolled
for f in "$OVMF_CODE" "$OVMF_VARS_SRC"; do
  [[ -r "$f" ]] || { echo "missing firmware: $f" >&2; exit 1; }
done

mkdir -p "$STATE/tpm"
[[ -f "$STATE/OVMF_VARS.fd" ]] || cp "$OVMF_VARS_SRC" "$STATE/OVMF_VARS.fd"

# ---------------------------------------------------------------------------
# Machine identity
#
# Without this QEMU invents a fresh SMBIOS UUID on every boot and leaves the
# disk serial at its default, so "the same machine" is a different machine each
# run. That is wrong for anything that derives identity from the platform, and
# it silently invalidates differential experiments -- you cannot bisect one
# attribute if the others move underneath you.
#
# Values are synthetic and generated locally. Nothing here is copied from a real
# machine: under an anti-cheat, a rule that lands on the analyst's own hardware
# identity is a real cost. See docs/network-posture.md.
# ---------------------------------------------------------------------------
IDENT_FILE="$STATE/identity.env"
case "$IDENTITY" in
  fresh)
    rm -f "$IDENT_FILE"
    rm -rf "${STATE:?}/tpm" && mkdir -p "$STATE/tpm"
    ;;
  stable) ;;
  *) echo "--identity must be stable or fresh (got '$IDENTITY')" >&2; exit 2 ;;
esac

if [[ ! -f "$IDENT_FILE" ]]; then
  # A locally-administered MAC (bit 1 of the first octet) in QEMU's own OUI is
  # honest about being virtual; masquerading as a specific vendor's OUI is a
  # separate decision and belongs with the rest of the transparency work, not
  # buried in identity generation.
  {
    echo "SMBIOS_UUID=$(cat /proc/sys/kernel/random/uuid)"
    echo "DISK_SERIAL=$(head -c 10 /dev/urandom | od -An -tx1 | tr -d ' \n' | tr 'a-f' 'A-F')"
    printf 'MAC_ADDR=52:54:00:%02x:%02x:%02x\n' $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256))
    echo "SYSTEM_SERIAL=$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n' | tr 'a-f' 'A-F')"
    echo "GPT_DISK_GUID=$(cat /proc/sys/kernel/random/uuid)"
    echo "GPT_PART_GUIDS=$(cat /proc/sys/kernel/random/uuid),$(cat /proc/sys/kernel/random/uuid),$(cat /proc/sys/kernel/random/uuid),$(cat /proc/sys/kernel/random/uuid)"
  } > "$IDENT_FILE"
fi
GPT_DISK_GUID=""
GPT_PART_GUIDS=""
# SMBIOS type 0/1 strings: identity.env may override any of them. The defaults
# are what every identity had before these were knobs, so older identity.env
# files keep producing the same tables.
BIOS_VENDOR="American Megatrends Inc."
BIOS_VERSION="5.17"
BIOS_DATE="04/12/2024"
SYS_MANUFACTURER="System manufacturer"
SYS_PRODUCT="System Product Name"
SYS_VERSION="System Version"
SYS_SKU="SKU"
SYS_FAMILY="To be filled by O.E.M."
# SMBIOS type 2/3/4 strings. Empty means QEMU's own table: no type 2 at all,
# and type 3/4 with QEMU's fixed placeholders. A type is emitted from these
# knobs only when its MANUFACTURER is set, so older identities are unchanged.
BOARD_MANUFACTURER=""
BOARD_PRODUCT=""
BOARD_VERSION=""
BOARD_SERIAL=""
BOARD_ASSET=""
CHASSIS_MANUFACTURER=""
CHASSIS_VERSION=""
CHASSIS_SERIAL=""
CHASSIS_ASSET=""
CHASSIS_SKU=""
PROC_MANUFACTURER=""
PROC_VERSION=""
PROC_SOCKET="CPU"
# CPUID knobs, applied on top of --cpu. Empty keeps the model's own values.
# CPU_MODEL_ID is the brand string (leaves 0x80000002-4); CPU_FMS is
# "family/model/stepping" in decimal (leaf 1 EAX, and so the SMBIOS type 4
# processor ID).
CPU_MODEL_ID=""
CPU_FMS=""
# Install-state knobs, written into the disk's registry hives before boot
# (tools/hive_set.py). Empty keeps the image's own values. MACHINE_GUID is
# HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid; COMPUTER_NAME sets
# ComputerName and the Tcpip Hostname / NV Hostname, and must fit the image's
# value cells (2 or more characters).
MACHINE_GUID=""
COMPUTER_NAME=""
# TPM identity knobs. Empty keeps swtpm's own (manufacturer IBM, libtpms
# firmware version, no EK certificate). TPM_MANUFACTURER is the vendor ID (up
# to 4 characters, e.g. AMD, INTC, IFX, NTC), TPM_VENDOR the vendor string (up
# to 16), TPM_FIRMWARE a.b.c.d. QEMU presents them in TPM2_GetCapability
# (PANOPT_TPM_PROPS); when the TPM state is new, harness/tpm-provision.sh also
# manufactures it with EK certificates naming them, issued by a CA whose
# subject is TPM_EK_CA (kept in $STATE/tpm/ca, so it travels with the
# identity). TPM_MODEL is the certificate's model string (default TPM_VENDOR).
TPM_MANUFACTURER=""
TPM_VENDOR=""
TPM_FIRMWARE=""
TPM_MODEL=""
TPM_EK_CA=""
# shellcheck disable=SC1090
source "$IDENT_FILE"
if [[ -n "$CPU_MODEL_ID" ]]; then
  CPU="$CPU,model-id=${CPU_MODEL_ID//,/,,}"
fi
if [[ -n "$CPU_FMS" ]]; then
  IFS=/ read -r CPU_FAMILY CPU_MODEL CPU_STEPPING <<< "$CPU_FMS"
  CPU="$CPU,family=$CPU_FAMILY,model=$CPU_MODEL,stepping=$CPU_STEPPING"
fi
# QEMU option values escape a comma by doubling it.
BIOS_VENDOR="${BIOS_VENDOR//,/,,}"
BIOS_VERSION="${BIOS_VERSION//,/,,}"
BIOS_DATE="${BIOS_DATE//,/,,}"
SYS_MANUFACTURER="${SYS_MANUFACTURER//,/,,}"
SYS_PRODUCT="${SYS_PRODUCT//,/,,}"
SYS_VERSION="${SYS_VERSION//,/,,}"
SYS_SKU="${SYS_SKU//,/,,}"
SYS_FAMILY="${SYS_FAMILY//,/,,}"
BOARD_MANUFACTURER="${BOARD_MANUFACTURER//,/,,}"
BOARD_PRODUCT="${BOARD_PRODUCT//,/,,}"
BOARD_VERSION="${BOARD_VERSION//,/,,}"
BOARD_SERIAL="${BOARD_SERIAL//,/,,}"
BOARD_ASSET="${BOARD_ASSET//,/,,}"
CHASSIS_MANUFACTURER="${CHASSIS_MANUFACTURER//,/,,}"
CHASSIS_VERSION="${CHASSIS_VERSION//,/,,}"
CHASSIS_SERIAL="${CHASSIS_SERIAL//,/,,}"
CHASSIS_ASSET="${CHASSIS_ASSET//,/,,}"
CHASSIS_SKU="${CHASSIS_SKU//,/,,}"
PROC_MANUFACTURER="${PROC_MANUFACTURER//,/,,}"
PROC_VERSION="${PROC_VERSION//,/,,}"
PROC_SOCKET="${PROC_SOCKET//,/,,}"

# GPT GUIDs: every clone of a base image shares the disk and partition GUIDs,
# and Windows reports them (IOCTL_DISK_GET_DRIVE_LAYOUT_EX). When identity.env
# names them, rewrite the disk (GPT, BCD, SYSTEM hive and logs) and NVRAM to
# match before boot (tools/gpt_reguid.py; a no-op once applied). Identities
# made before this have no GPT_* lines and keep the image's GUIDs. GPT_REGUID=0
# skips it, as a run resumed from a RAM snapshot must.
if [[ -n "$DISK" && -n "$GPT_DISK_GUID" && -n "$GPT_PART_GUIDS" && "${GPT_REGUID:-1}" != 0 ]]; then
  REGUID_PY="$PWD/harness/state/dissect-venv/bin/python"
  if [[ ! -x "$REGUID_PY" ]]; then
    echo "GPT_* in identity.env needs $REGUID_PY (python -m venv; pip install dissect.hypervisor dissect.volume dissect.ntfs)" >&2
    exit 1
  fi
  "$REGUID_PY" "$PWD/tools/gpt_reguid.py" "$DISK" --nvram "$STATE/OVMF_VARS.fd" \
    --disk-guid "$GPT_DISK_GUID" --part-guids "$GPT_PART_GUIDS" || exit 1
fi
if [[ -n "$DISK" && ( -n "$MACHINE_GUID" || -n "$COMPUTER_NAME" ) ]]; then
  HIVE_PY="$PWD/harness/state/dissect-venv/bin/python"
  if [[ ! -x "$HIVE_PY" ]]; then
    echo "MACHINE_GUID/COMPUTER_NAME in identity.env need $HIVE_PY (dissect.hypervisor, dissect.volume, dissect.ntfs, dissect.regf)" >&2
    exit 1
  fi
  HIVE_SETS=()
  if [[ -n "$MACHINE_GUID" ]]; then
    HIVE_SETS+=(--set "Windows/System32/config/SOFTWARE|Microsoft\Cryptography|MachineGuid|$MACHINE_GUID")
  fi
  if [[ -n "$COMPUTER_NAME" ]]; then
    HIVE_SETS+=(--set "Windows/System32/config/SYSTEM|ControlSet001\Control\ComputerName\ComputerName|ComputerName|$COMPUTER_NAME")
    HIVE_SETS+=(--set "Windows/System32/config/SYSTEM|ControlSet001\Services\Tcpip\Parameters|Hostname|$COMPUTER_NAME")
    HIVE_SETS+=(--set "Windows/System32/config/SYSTEM|ControlSet001\Services\Tcpip\Parameters|NV Hostname|$COMPUTER_NAME")
  fi
  "$HIVE_PY" "$PWD/tools/hive_set.py" "$DISK" "${HIVE_SETS[@]}" || exit 1
fi

# Record/replay must start both runs from the same machine state. The UEFI
# variable store is written during boot, so the store as it is now (after the
# NVRAM rewrite above) is kept next to the recording, and each run boots from
# a scratch copy of it: recording leaves $STATE/OVMF_VARS.fd untouched, and
# replay starts from exactly what the recording started from.
VARS_FILE="$STATE/OVMF_VARS.fd"
if [[ "$RR_MODE" == record ]]; then
  cp "$STATE/OVMF_VARS.fd" "$RR_FILE.vars.fd"
  cp "$RR_FILE.vars.fd" "$STATE/OVMF_VARS.rr.fd"
  VARS_FILE="$STATE/OVMF_VARS.rr.fd"
fi
if [[ "$RR_MODE" == replay ]]; then
  if [[ ! -f "$RR_FILE.vars.fd" ]]; then
    echo "replay needs $RR_FILE.vars.fd, the variable store the recording started from" >&2
    exit 2
  fi
  cp "$RR_FILE.vars.fd" "$STATE/OVMF_VARS.rr.fd"
  VARS_FILE="$STATE/OVMF_VARS.rr.fd"
fi

if [[ -n "$TPM_MANUFACTURER" ]]; then
  if [[ -z "$TPM_VENDOR" || -z "$TPM_FIRMWARE" || -z "$TPM_EK_CA" ]]; then
    echo "TPM_MANUFACTURER needs TPM_VENDOR, TPM_FIRMWARE and TPM_EK_CA in identity.env" >&2
    exit 1
  fi
  if (( ${#TPM_VENDOR} > 16 )); then
    echo "TPM_VENDOR is at most 16 characters" >&2
    exit 1
  fi
  if [[ ! -f "$STATE/tpm/tpm2-00.permall" ]]; then
    TPM_MANUFACTURER="$TPM_MANUFACTURER" TPM_VENDOR="$TPM_VENDOR" TPM_MODEL="$TPM_MODEL" \
      TPM_FIRMWARE="$TPM_FIRMWARE" TPM_EK_CA="$TPM_EK_CA" \
      "$PWD/harness/tpm-provision.sh" "$STATE/tpm" "$STATE/tpm/ca" "$(basename "$STATE")" \
      > "$STATE/tpm-provision.log" 2>&1 || { echo "TPM provisioning failed; see $STATE/tpm-provision.log" >&2; exit 1; }
  fi
  # TPM property IDs (TPM 2.0 Part 2, TPM_PT): 0x105 manufacturer, 0x106-0x109
  # vendor string in 4-byte pieces, 0x10b/0x10c firmware version 1/2.
  # Each value is 4 ASCII bytes, NUL-padded, big-endian as the TPM sends it.
  PROPS=""
  WORD=""
  for (( i = 0; i < 4; i++ )); do
    if (( i < ${#TPM_MANUFACTURER} )); then
      WORD+=$(printf '%02x' "'${TPM_MANUFACTURER:i:1}")
    else
      WORD+="00"
    fi
  done
  PROPS="105=0x$WORD"
  for (( piece = 0; piece < 4; piece++ )); do
    WORD=""
    for (( i = 0; i < 4; i++ )); do
      k=$(( piece * 4 + i ))
      if (( k < ${#TPM_VENDOR} )); then
        WORD+=$(printf '%02x' "'${TPM_VENDOR:k:1}")
      else
        WORD+="00"
      fi
    done
    PROPS+=",$(printf '%x' $(( 0x106 + piece )))=0x$WORD"
  done
  IFS=. read -r FW_A FW_B FW_C FW_D <<< "$TPM_FIRMWARE"
  PROPS+=",10b=$(printf '0x%04x%04x' "$FW_A" "$FW_B"),10c=$(printf '0x%04x%04x' "$FW_C" "$FW_D")"
  export PANOPT_TPM_PROPS="$PROPS"
  echo "tpm:     $TPM_MANUFACTURER / $TPM_VENDOR / $TPM_FIRMWARE (PANOPT_TPM_PROPS=$PROPS)"
fi

# swtpm runs as a separate process reachable over a unix socket. Under KVM that
# is unremarkable; under record/replay every response it sends is a
# non-deterministic input crossing into the guest, which is precisely the T1
# problem (PLAN.md 1.1 / 9 Q1). Keeping it isolated per-instance here so its
# state is inspectable after a run.
# A socket left by an earlier run would satisfy the wait below before this
# swtpm binds, so remove it first. The script ends in exec, which drops the
# EXIT trap once QEMU starts: --terminate makes swtpm exit when QEMU closes
# the data channel, so it cannot outlive QEMU. The trap still covers a failure
# before the exec.
rm -f "$STATE/swtpm.sock"
swtpm socket \
  --tpmstate dir="$STATE/tpm" \
  --ctrl type=unixio,path="$STATE/swtpm.sock" \
  --tpm2 \
  --terminate \
  --log file="$STATE/swtpm.log",level=20 \
  --flags startup-clear &
SWTPM_PID=$!
trap 'kill $SWTPM_PID 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do [[ -S "$STATE/swtpm.sock" ]] && break; sleep 0.1; done
[[ -S "$STATE/swtpm.sock" ]] || { echo "swtpm socket never appeared; see $STATE/swtpm.log" >&2; exit 1; }

# Keep -cpu identical across install and analysis. If the guest is installed
# under KVM for speed and later run under TCG, a differing CPU model changes
# CPUID, which changes what the firmware measures and therefore the PCRs.
# Record/replay constrains the machine: it needs TCG (no hardware
# virtualisation to be nondeterministic about), a single vCPU (MTTCG has no
# deterministic instruction ordering across threads), and icount as the clock.
if [[ -n "$RR_MODE" ]]; then
  if [[ "$ACCEL" != tcg ]]; then
    echo "record/replay requires --accel tcg (got $ACCEL)" >&2; exit 2
  fi
  if [[ "$SMP" != 1 ]]; then
    echo "note: forcing --smp 1 for record/replay" >&2; SMP=1
  fi
  if [[ -n "$CDROM" || -n "$UNATTEND" ]]; then
    echo "record/replay does not take install media (--cdrom/--unattend)" >&2; exit 2
  fi
fi

ARGS=(
  -machine q35,smm=$SMM
  # SMBIOS type 0 must be supplied here rather than left to QEMU's built-in
  # defaults. OVMF installs its own Type 0 from PcdFirmwareVendor, and Windows
  # then reports Win32_BIOS.Manufacturer as "Ubuntu distribution of EDK II",
  # naming both the firmware and the distro that built it. Only a table passed
  # on the command line -- a user blob -- takes precedence over the firmware's.
  # Verified in-guest; see docs/transparency-inventory.md.
  -smbios "type=0,vendor=$BIOS_VENDOR,version=$BIOS_VERSION,date=$BIOS_DATE,uefi=on"
  # Type 1 carries the UUID Windows surfaces as Win32_ComputerSystemProduct.UUID
  # and the serial it surfaces as Win32_BIOS.SerialNumber. -uuid alone sets the
  # former but leaves the latter empty, which is itself unusual on real hardware.
  -uuid "$SMBIOS_UUID"
  -smbios "type=1,manufacturer=$SYS_MANUFACTURER,product=$SYS_PRODUCT,version=$SYS_VERSION,serial=$SYSTEM_SERIAL,uuid=$SMBIOS_UUID,sku=$SYS_SKU,family=$SYS_FAMILY"
  -accel "$ACCEL"
  -L "$QEMU_DATA"
  -cpu "$CPU"
  -smp "$SMP"
  -m "$MEM"
  -global driver=cfi.pflash01,property=secure,value=on
  -drive if=pflash,format=raw,unit=0,readonly=on,file="$OVMF_CODE"
  -drive if=pflash,format=raw,unit=1,file="$VARS_FILE"
  -chardev socket,id=chrtpm,path="$STATE/swtpm.sock"
  -tpmdev emulator,id=tpm0,chardev=chrtpm
  -device tpm-crb,tpmdev=tpm0
  # Backs QMP dump-guest-memory format=win-dmp (a WinDbg-native crash dump).
  # Necessary but not sufficient: the guest must also publish the vmcoreinfo
  # ELF note, which on Windows comes from the virtio-win fwcfg driver. Without
  # that driver the device is inert and win-dmp still fails; elf/kdump-raw work.
  -device vmcoreinfo
  -display none
  -serial file:"$STATE/serial.log"
  -qmp unix:"$STATE/qmp.sock",server=on,wait=off
)
case "$NETMODE" in
  none) ARGS+=(-nic none) ;;
  lab)
    if [[ "${NETLAB_INSIDE:-0}" != 1 ]]; then
      echo "--net lab must be run inside the lab network:" >&2
      echo "  tools/netlab/netlab.sh exec -- $0 --net lab ..." >&2
      exit 2
    fi
    # MAC comes from identity.env so it is stable across runs like the rest of
    # the machine's identity.
    mapfile -t _netargs < <(MAC_ADDR="$MAC_ADDR" "$PWD/tools/netlab/netlab.sh" args)
    ARGS+=("${_netargs[@]}")
    # Frames the guest receives are recorded, and replayed from the log
    # instead of the lab network.
    if [[ -n "$RR_MODE" ]]; then
      ARGS+=(-object filter-replay,id=labreplay,netdev=labnet)
    fi
    ;;
  *) echo "--net must be none or lab (got '$NETMODE')" >&2; exit 2 ;;
esac

# Windows Setup reboots several times; -no-reboot would end the run at the
# first one. Opt-in, for smoke tests that should stop at firmware.
[[ "${NO_REBOOT:-0}" == 1 ]] && ARGS+=(-no-reboot)
# q35 exposes SATA through an AHCI controller; Windows 10 has an inbox AHCI
# driver, so no virtio media is needed at install time.
if [[ -n "$DISK" || -n "$CDROM" || -n "$UNATTEND" ]]; then
  ARGS+=(-device ahci,id=ahci)
fi
# Under record/replay the disk is a throwaway snapshot (recording must not
# change what replay reads) behind blkreplay, which journals when each
# request completes so replay delivers them at the same instruction.
if [[ -n "$DISK" && -n "$RR_MODE" ]]; then
  ARGS+=(
    -drive file="$DISK",if=none,id=hd0-img,format=qcow2,snapshot=on
    -drive driver=blkreplay,if=none,image=hd0-img,id=hd0
    -device ide-hd,drive=hd0,bus=ahci.0,bootindex=0,serial="$DISK_SERIAL")
fi
if [[ -n "$DISK" && -z "$RR_MODE" ]]; then
  ARGS+=(
    -drive file="$DISK",if=none,id=hd0,format=qcow2,cache=writeback
    -device ide-hd,drive=hd0,bus=ahci.0,bootindex=0,serial="$DISK_SERIAL")
fi
[[ -n "$CDROM" ]] && ARGS+=(
  -drive file="$CDROM",if=none,id=cd0,media=cdrom,readonly=on
  -device ide-cd,drive=cd0,bus=ahci.1,bootindex=1)
# Windows Setup scans attached media for autounattend.xml at the root.
[[ -n "$UNATTEND" ]] && ARGS+=(
  -drive file="$UNATTEND",if=none,id=cd1,media=cdrom,readonly=on
  -device ide-cd,drive=cd1,bus=ahci.2)
[[ -n "$IOMMU" ]] && ARGS+=(-device "$IOMMU")
if [[ -n "$BOARD_MANUFACTURER" ]]; then
  ARGS+=(-smbios "type=2,manufacturer=$BOARD_MANUFACTURER,product=$BOARD_PRODUCT,version=$BOARD_VERSION,serial=$BOARD_SERIAL,asset=$BOARD_ASSET")
fi
if [[ -n "$CHASSIS_MANUFACTURER" ]]; then
  ARGS+=(-smbios "type=3,manufacturer=$CHASSIS_MANUFACTURER,version=$CHASSIS_VERSION,serial=$CHASSIS_SERIAL,asset=$CHASSIS_ASSET,sku=$CHASSIS_SKU")
fi
if [[ -n "$PROC_MANUFACTURER" ]]; then
  ARGS+=(-smbios "type=4,sock_pfx=$PROC_SOCKET,manufacturer=$PROC_MANUFACTURER,version=$PROC_VERSION")
fi
[[ -n "$DEBUG_SERIAL" ]] && ARGS+=(-serial "tcp:127.0.0.1:$DEBUG_SERIAL,server,nowait")
# Under record/replay the RTC runs on the virtual (instruction) clock. With
# the default host clock QEMU takes the base offset from a host-clock read at
# startup that the replay log does not cover, so the guest's wall time differs
# between record and replay and the replay diverges (pan-rbz.2).
if [[ -n "$RTC_BASE" && -n "$RR_MODE" ]]; then
  ARGS+=(-rtc "base=$RTC_BASE,clock=vm")
elif [[ -n "$RTC_BASE" ]]; then
  ARGS+=(-rtc "base=$RTC_BASE")
fi
# sleep=off: an idle guest jumps the virtual clock to the next timer instead
# of letting host time pass. With sleep=on the rr vCPU loop writes a
# CHECKPOINT_CLOCK_WARP_ACCOUNT every iteration; a Windows boot logged
# millions of them, some every ~40 instructions, and replay crawled at
# ~0.3 MIPS because each one is a vCPU/main-loop handoff. sleep=off writes
# none, and keeps host time out of the guest clock altogether.
[[ -n "$RR_MODE" ]] && ARGS+=(
  -icount "shift=$ICOUNT_SHIFT,sleep=off,rr=$RR_MODE,rrfile=$RR_FILE")
[[ "$DEBUG" == 1 ]] && ARGS+=(-s -S)

# PANOPT_* settings change what the guest sees (MSRs, CPUID timing, TPM
# properties, ACPI) and are not in the replay log, so a recording keeps
# them beside it and replay refuses to run with different ones.
if [[ -n "$RR_MODE" ]]; then
  PANOPT_NOW=$(env | grep '^PANOPT_' | sort || true)
  if [[ "$RR_MODE" == record ]]; then
    printf '%s\n' "$PANOPT_NOW" > "$RR_FILE.panopt-env"
  fi
  if [[ "$RR_MODE" == replay ]]; then
    if [[ ! -f "$RR_FILE.panopt-env" ]]; then
      echo "replay needs $RR_FILE.panopt-env, the PANOPT_* settings of the recording" >&2
      exit 2
    fi
    PANOPT_RECORDED=$(cat "$RR_FILE.panopt-env")
    if [[ "$PANOPT_RECORDED" != "$PANOPT_NOW" ]]; then
      echo "PANOPT_* settings differ from the recording's; replay would diverge:" >&2
      diff <(printf '%s\n' "$PANOPT_RECORDED") <(printf '%s\n' "$PANOPT_NOW") >&2
      exit 2
    fi
  fi
fi

echo "qemu:    $QEMU_BIN"
echo "state:   $STATE"
echo "cpu:     $CPU"
echo "accel:   $ACCEL$([[ $ACCEL == tcg ]] && echo '  (emulated — required for PANDA record/replay)')"
[[ -n "$RR_MODE" ]] && echo "rr:      $RR_MODE -> $RR_FILE (icount shift=$ICOUNT_SHIFT)"
echo "gdbstub: $([[ $DEBUG == 1 ]] && echo 'tcp::1234 (halted at reset)' || echo disabled)"
exec "$QEMU_BIN" "${ARGS[@]}" "${PASSTHRU[@]}"
