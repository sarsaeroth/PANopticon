---
date: 2026-08-20
tier: T2
status: root-caused
---

# The Hyper-V launch blocker: CPUID.01H:EDX.VME

## Result

Windows' hypervisor loader refuses to launch `hvax64.exe` under TCG because
QEMU does not advertise **VME** (Virtual-8086 Mode Extensions, CPUID leaf 1,
EDX bit 1). Windows treats CPUID.01H:EDX as a *baseline mask* and compares it
whole; a single missing bit anywhere in that mask aborts the launch before any
virtualisation-specific capability is queried.

This closes a long investigation that had eliminated, by experiment, every
Windows-visible requirement: the Hyper-V feature state, the BCD entry, the
CPUID hypervisor bit, the entire SVM feature set, NRIPSAVE, `phys_bits`, the
CPU vendor, DMA protection, and the absence of anything requesting a
hypervisor. None of those were the cause.

## The evidence

Windows records the reason in the `System` log under provider
`Microsoft-Windows-Hyper-V-Hypervisor`, event ID **48**:

```
Hypervisor launch failed; Processor does not provide the features necessary
to run the hypervisor (leaf 0x1, register 0x3:
 features needed 0x078BFBFF, features supported 0x078BFBFD).
```

`register 0x3` is EDX. `0x...BFBFF` vs `0x...BFBFD` differ in exactly one
place: **bit 1 = VME**. (Boots with more vCPUs report `0x178BFBFF` /
`0x178BFBFD` — the same single-bit difference, plus HTT in bit 28.)

The same disk booted under **KVM** fails differently — event ID **41**,
"Either VMX not present or not enabled in BIOS" — because KVM *does* expose
VME, so that boot cleared the leaf-1 mask and only then failed on the absent
virtualisation extension. That contrast is what identifies VME as the
TCG-specific gate rather than a general Windows requirement.

### Why this was invisible for so long

- `hvax64` appears in **0 of 13** MeasuredBoot logs — winload *declines to
  load* it, so nothing is measured and nothing appears in any boot log.
- A CPUID/MSR trace showed winload querying only leaves
  `0,1,7,B,D,80000000,80000001,80000008` — never `8000000A` (the SVM leaf),
  never `C001xxxx`, never `4000xxxx`. That is consistent: the decision is made
  at leaf 1, so the SVM leaf is never reached. Earlier I read this as "the
  refusal is not based on any CPU capability query"; it is, and leaf 1 was in
  the trace all along.
- Device Guard reported `AvailableSecurityProperties` including `1`
  ("hypervisor support available") under TCG+EPYC, which is *not* the same
  check and does not gate the launch.

## Two independent gates in QEMU

Advertising VME required patching **two** unrelated places. Patching either
one alone leaves the guest seeing bit 1 clear.

1. `target/i386/cpu.c` — `CPUID_VME` was listed under the `/* missing: */`
   comment on `TCG_FEATURES`, so the feature-word filter stripped it.
   → `harness/patches/0006-tcg-vme.patch`

2. `target/i386/tcg/tcg-cpu.c` — `x86_tcg_default_props[]` contained
   `{ "vme", "off" }`, a TCG-specific override applied to every builtin cpudef
   model at instance-init, *after* feature filtering.
   → `harness/patches/0006b-tcg-vme-default.patch`

The second gate is easy to miss because it is invisible to the usual probes:
`-cpu EPYC,enforce` stops warning about `vme` once gate 1 is patched, and
`-cpu max` (not a builtin cpudef, so not subject to the override) shows VME
set — while every real model still reports it clear. The reliable check is to
read the value the guest is actually handed:

```
PANOPT_TRACE_CPU=1 ./harness/panopticon-vmm ... -cpu EPYC -display none 2>&1 \
  | grep -m1 'in=00000001/'
```

| build state | `-cpu EPYC` leaf 1 EDX |
|---|---|
| stock | `0x078BFBFD` |
| gate 1 patched only | `0x078BFBFD` |
| both gates patched | `0x078BFBFF` ✅ |

`query-cpu-model-expansion` is **not** a reliable check here: it reports
`vme: false` and `pcid: false` even when both are implemented and in use.

## Is advertising VME honest?

VME is not implemented in TCG — there are no VIF/VIP semantics, no interrupt
redirection bitmap, no `CR4.VME`/`PVI` behaviour (`VIF_MASK`/`VIP_MASK` appear
in `seg_helper.c` only as writable bits with nothing attached).

Advertising it anyway is the right call for this platform:

- **Withholding it is itself the tell.** Every x86 part since the 486 sets
  VME. A cleared bit 1 does not look like a conservative CPU; it looks like an
  emulator, and it is exactly the kind of signal this project exists to remove.
- **The semantics are unreachable from a long-mode guest.** VME governs
  virtual-8086 mode, which does not exist in IA-32e; `CR4.PVI` governs
  protected-mode CPL=3 virtual interrupts, which 64-bit Windows does not use.
- **No new fault path.** `CR4_VME_MASK`/`CR4_PVI_MASK` are already outside
  `CR4_RESERVED_MASK`, so writes to those bits already succeeded before this
  change.

The gap is real for a 16/32-bit guest that actually enters v8086 mode and
relies on VME. Implementing the semantics (CLI/STI → VIF, PUSHF/POPF, `INT n`
redirection bitmap, IRET) is tracked separately; see `pan-mdk`.

## What this unblocked, and the next blocker

With both gates patched, Windows **passes** the leaf-1 check: the VME-on boots
produce no event 48 at all, where every VME-off boot produces one. It then
fails further along, with a repeating

```
Stop code: 0xC000021A   (STATUS_SYSTEM_PROCESS_TERMINATED)
```

bugcheck loop. This is a *new and later* blocker, not the old one.

It is currently opaque to Windows-side forensics: those boots wrote **no**
event 48, **no** event 156, **no** BugCheck 1001 record, and **no**
MeasuredBoot log — they die before the event log service runs. Host-side
observation (CPUID/MSR tracing, gdbstub) is the only remaining view. Tracked
as `pan-mdk` follow-up.

## Harness notes learned here

- **Fast Startup silently invalidates firmware experiments.** Windows 10's
  hybrid shutdown hibernates the kernel session, so the next "boot" resumes it
  and `winload` never re-runs the hypervisor check. A run can look like a clean
  negative result while nothing was re-evaluated. Symptom:
  `(gcim Win32_OperatingSystem).LastBootUpTime` does not advance. Fix:
  `powercfg /h off`, or drive changes with `shutdown /r` (a restart is always a
  full boot).
- **VME can be toggled from the command line** (`-cpu EPYC,vme=off`) once the
  patches are in, so reverting a bad experiment needs no rebuild.
- `qmp.py type` now honours `PANOPT_TYPE_DELAY`; the default 0.03 s outruns a
  TCG guest and drops characters. Use ~0.12–0.15 s under TCG, or do interactive
  work under KVM and switch to TCG only for the experiment.
