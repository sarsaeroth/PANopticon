---
date: 2026-08-18
phase: 1
checkpoint: PLAN.md 8.1 T1
status: measured and compared
---

# T1 checkpoint: PCR 0-7 under the harness vs real hardware

PLAN.md 8.1 asks: boot a Windows guest through full measured boot, capture PCR
0-7 at OS handoff, compare against the same install on real hardware. "Bit-for-bit
match is the goal; identifying the source of any divergence is the consolation
prize."

Both sides are now measurable, and the divergences are fully accounted for.

## How the guest PCRs are obtained

The analysis guest has no NIC by design, so there is no channel to run
`tpm2_pcrread` inside it. Instead `harness/pcr_replay.py` reconstructs PCR state
by replaying the TPM command stream out of the swtpm log.

That choice is not a workaround, it is the T1 experiment. Every command crossing
the swtpm socket is a non-deterministic input that rr2 would have to journal.
Rebuilding PCR state from that stream alone demonstrates the stream carries
enough information to reproduce the TPM's contribution to guest state.

**It is verified, not asserted.** The firmware issues `TPM2_PCR_Read`, and
swtpm's responses contain the TPM's own values. The tool cross-checks every one:

```
install boot:  263 PCR_Read values cross-checked -> ALL MATCH
live boot:      42 PCR_Read values cross-checked -> ALL MATCH
```

Two bugs were caught by that check and would otherwise have gone unnoticed:

- `TPM2_Startup(CLEAR)` resets PCRs 0-16. Without honouring it, extends from
  before a reboot leaked into the next boot and every value after the first
  reboot was wrong (181 of 263 mismatched).
- PCRs 17-22 reset to `0xFF`, not zero — only a locality-4 DRTM event may reset
  them. Initialising them to zero left 36 mismatches.

## The comparison

Guest: Windows 10 21H1 under `harness/t1-qemu.sh`, OVMF 4M secboot, swtpm 2.0.
Host: this machine's real Windows install, from
`C:\Windows\Logs\MeasuredBoot\*.log` parsed by `harness/tcglog.py`. SHA-256 bank.

| PCR | measures | guest | host | |
|---|---|---|---|---|
| 0 | firmware code, S-CRTM version | `8389e9de…` | `189dfe8a…` | differs |
| 1 | firmware config, boot order, microcode | `b28f33c5…` | `70798d14…` | differs |
| 2 | option ROM code | `0af5e579…` | `dd0abc37…` | differs |
| 3 | option ROM config | `3d458cfe…` | `3d458cfe…` | **match** |
| 4 | boot manager / IPL code | `1dec902a…` | `97fde575…` | differs |
| 5 | GPT / partition table | `fb9c811b…` | `847f8cdc…` | differs |
| 6 | platform specific | `3d458cfe…` | `3d458cfe…` | **match** |
| 7 | Secure Boot policy | `4aae7ba9…` | `65221dde…` | differs |

**PCR 3 and 6 match bit-for-bit.** On both platforms they receive only an
`EV_SEPARATOR`, so agreement confirms the extend chain, the separator digest, and
the reset semantics are all correct.

## Accounting for every divergence

Four of the six cannot match, by construction rather than by defect:

- **PCR 0** measures the firmware itself. OVMF is not the host's vendor UEFI.
- **PCR 1** measures firmware configuration and CPU microcode — different machine.
- **PCR 2** measures option ROM code. The host has real device ROMs; the guest
  has QEMU's.
- **PCR 5** measures the GPT and partition layout, which differ between disks.

Two differ for enumerable reasons and *could* be made to match:

- **PCR 4** is `EV_EFI_ACTION` + `EV_SEPARATOR` + `EV_EFI_BOOT_SERVICES_APPLICATION`
  on both sides (3 extends each). The first two are constants; only the third,
  the hash of `bootmgfw.efi`, differs — the guest runs 21H1's boot manager and the
  host runs Windows 11's. Same Windows build on both sides would make PCR 4 match.
- **PCR 7** is Secure Boot policy: host has 5 `EV_EFI_VARIABLE_DRIVER_CONFIG`
  events plus a separator (6 extends) for SecureBoot/PK/KEK/db/dbx. The guest has
  7 extends — an extra `EV_EFI_VARIABLE_AUTHORITY` for the db entry that
  authorised the image. The values differ because the key sets differ: the host
  carries OEM keys alongside Microsoft's, the guest carries only the Microsoft
  keys pre-enrolled in `OVMF_VARS_4M.ms.fd`.

So the harness reproduces the *structure* of measured boot exactly, and the
values differ only where they measure platform identity. That is the strongest
result available without physically matching firmware, and it is the
"consolation prize" 8.1 anticipates, delivered as a complete accounting rather
than an unexplained mismatch.

## What this settles for T1

PLAN.md 9 Q1 asked whether to (a) journal swtpm socket responses or (b)
reimplement TPM 2.0 as an in-QEMU device with recordable backing, and noted (b)
was "probably right for the writeup story."

The evidence now favours (a):

- The full boot is ~243 commands, 86 of them extends. Small.
- PCR state is reconstructible from the command stream with **zero** divergence
  across 305 cross-checked values.

If the stream determines the state, journaling the stream is sufficient for
replay, and reimplementing the TPM inside QEMU buys correctness that journaling
already provides. (b) remains the cleaner architecture, but it is no longer
required for determinism.

## Remaining for T1

- Guest-side event log: extract `C:\Windows\Logs\MeasuredBoot\*.log` from the
  guest image and diff against the host event-by-event, turning the PCR 4 and 7
  accounting above from inference into direct evidence.
- The recording itself still needs PANDA. Nothing here is an rr2 recording; it is
  QEMU with the journal surface characterised and proven sufficient.
