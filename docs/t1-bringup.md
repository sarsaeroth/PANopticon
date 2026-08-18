---
date: 2026-08-17
phase: 1
status: measured-boot-working
---

# T1 bring-up: measured boot under TCG

`harness/t1-qemu.sh` boots OVMF with Secure Boot firmware and a software TPM 2.0
under **TCG**, and the firmware performs a full measured boot.

TCG is the point, not a fallback. PANDA's record/replay is a TCG facility, so any
T1 property that only holds under KVM does not survive the move onto PANDA.

## Result

First run, no guest disk:

```
26  PCR_Extend      <- the measured-boot chain is live
27  PCR_Read
64  GetCapability
 2  Startup / Shutdown
 2  ChangeEPS / ChangePPS
 1  SelfTest, ReadClock, HierarchyChangeAuth, SetCommandCodeAuditStatus
```

swtpm NVRAM persisted (`tpm2-00.permall`, 4,473 bytes), the OVMF variable store
was modified by the firmware, and BdsDxe reached "No bootable option or device
was found" — a correct UEFI boot to the point where a disk would be needed.

## The Proxmox step in PLAN.md 3.4 is unnecessary

That section plans a throwaway Proxmox box, a Win11 VM, and `qm showcmd --pretty`
to harvest a known-good flag set. Its purpose was obtaining the correct QEMU
invocation. Every component is installable directly:

- `OVMF_CODE_4M.secboot.fd` + `OVMF_VARS_4M.ms.fd` — 4M Secure Boot firmware with
  Microsoft keys pre-enrolled, i.e. Proxmox's `efitype=4m,pre-enrolled-keys=1`
- `swtpm` 0.10.1 with the `emulator` backend, `tpm-crb` device — Proxmox's
  `-tpmstate0 ...,version=v2.0`
- `q35,smm=on` with the `secure` pflash property for Secure Boot variable
  protection

Constructing and testing it directly is faster than standing up Proxmox to read
the answer off a working config, and it produces a harness we control. The
Proxmox *diagnostic* use in 3.4 — instrumenting why VBS half-starts, to size T3 —
is unaffected and still worth doing.

## The T1 problem now has a number

Section 1.1 states T1's real content is "get the TPM's contribution to guest state
into the recording." Those 26 PCR extends and ~124 total transactions crossed a
unix socket from a **separate process** (swtpm) into the guest. Under rr2 every
one of those responses is a non-deterministic input that must be journaled or the
replay diverges.

So the journal surface for firmware boot alone is ~124 transactions, of which 26
mutate TPM state. A Windows guest performing its own measured boot and any
BitLocker sealing will add more. This is the first empirical measurement against
PLAN.md 9 Q1, which previously had no number attached — and it is small enough
that option (a), journaling swtpm socket responses, looks tractable rather than
merely cheaper.

## Inspection surface available today

Ahead of any PANDA work, the script already provides the loop this platform
exists for:

- `--debug` -> `-s -S`: gdbstub on `tcp::1234`, halted at reset. Breakpoints,
  single-step, register and memory reads against guest physical/virtual memory.
- QMP socket at `$STATE/qmp.sock`: scripted `savevm`/`loadvm` snapshots,
  `pmemsave`/`memsave` memory dumps, `human-monitor-command` passthrough.
- Per-instance state directories, so a run is disposable and its TPM NVRAM is
  inspectable afterwards.

What is missing versus the T1 goal is determinism: QEMU snapshots are not rr2
recordings, and swtpm state is not in the journal. That gap is the work.

## Next

1. Windows guest install onto a qcow2 through this harness, Secure Boot enforcing.
2. Read PCR 0-7 from inside the guest and compare against the same install on
   real hardware (PLAN.md 8.1 T1 checkpoint).
3. Journal design: intercept at `-tpmdev emulator` and record responses.
