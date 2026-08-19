---
date: 2026-08-19
phase: 3
tier: T2
status: major scope change
---

# T2: TCG already runs a guest hypervisor — on AMD

PLAN.md Phase 3 scopes T2 as implementing Intel VMX inside TCG: VMCS shadowing,
VMLAUNCH/VMRESUME, an EPT walker, exit handlers. The tier table sizes it as
"Large", several times T1, and 3.2 warns the T2/T3 boundary is blurry.

That is the right description of the *Intel* path. It is not the only path.

## QEMU's TCG implements AMD SVM, and it works

`target/i386/tcg/system/svm_helper.c` is 926 lines of SVM implementation, with
nested paging state (`nested_cr3`, `nested_pg_mode`) in `CPUX86State`. There is
no VMX equivalent — no `vmx_helper.c` exists at all.

Unlike `vmx`, TCG does **not** filter `svm` out of CPUID. `qemu64,+svm`, `EPYC`
and `Opteron_G5` all retain it under `-accel tcg`.

Verified functionally, not just by feature bit. Booting the Phase 0 Debian image
under `-accel tcg -cpu EPYC` and loading Linux's KVM:

```
grep svm /proc/cpuinfo        ->  svm present
modprobe kvm_amd              ->  RC=0
lsmod                         ->  kvm_amd 42055 0 / kvm 239054 1 kvm_amd
dmesg                         ->  kvm: Nested Virtualization enabled
                                  kvm: Nested Paging enabled
ls /dev/kvm                   ->  present
```

A real hypervisor initialised inside an emulated CPU, brought up nested
virtualisation *and* nested paging, and exposed its device node.

## This is Phase 3's stated success criterion

8.1 defines the T2 checkpoint as: "Run a small open-source hypervisor
(HyperPlatform or SimpleVisor) as a guest under the harness; verify it
initializes." Linux KVM is a larger and more demanding hypervisor than either,
and it initialises today with no patches.

So **T2's headline capability already exists**, provided the guest is willing to
run on an AMD CPU.

## Why that is acceptable

Hyper-V and VBS/HVCI both support AMD-V; VBS is not Intel-only. The target
category in 1 — attestation-aware kernel drivers — does not require Intel
either. Choosing `-cpu EPYC` over `-cpu Skylake` is a configuration decision,
not a capability loss.

The cost is transparency, and it is a T3+ concern rather than a T2 blocker: CPU
vendor is trivially fingerprintable, so a target that specifically probes for
GenuineIntel would notice. That matters for the anti-cheat corpus in 6.1, not
for EDR or DRM drivers, and not for bring-up.

## What this does to the plan

Phase 3's checklist should be re-ordered around a question it never asked:
**what actually fails when a real target runs on TCG+SVM?**

1. Does **Hyper-V** initialise under `-cpu EPYC` with
   `bcdedit /set hypervisorlaunchtype auto`? KVM initialising proves the SVM
   implementation is functional, not that it is complete enough for Hyper-V,
   which is considerably more demanding.
2. If it does, T2 collapses to filling gaps found empirically rather than
   building VMX from nothing, and most of the remaining work is T3
   (enlightenments, MSRs, SynIC) exactly as 3.4 predicted from the Proxmox
   evidence.
3. Intel VMX becomes **optional** — needed only when a target must see
   GenuineIntel, which is a transparency requirement, not a platform one.
4. The vIOMMU gap from 3.4 is unaffected and still owed.

## Still true from the earlier baseline

`docs/t2-baseline.md` found TCG also lacks `pcid`/`invpcid`, `tsc-deadline`,
`spec-ctrl`/`ssbd`, `rtm`/`hle` and `xsavec`. Those gaps are orthogonal to
SVM-vs-VMX and will still bite: Windows and Hyper-V use PCID for TLB management
and query speculation-control MSRs. They remain worth landing first, and they
are now the *only* prerequisite work rather than a preamble to writing VMX.

## Next

Finish the Windows guest, enable Hyper-V, and boot it under `-cpu EPYC` on the
patched QEMU. That single test decides whether T2 is nearly done or still large.
