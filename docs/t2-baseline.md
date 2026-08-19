---
date: 2026-08-18
phase: 3
tier: T2
status: baseline established
---

# T2 baseline: what QEMU's TCG already provides

Before implementing anything, the question is what the substrate gives us for
free. PLAN.md Phase 3 assumes VMX must be built in TCG; this confirms it and
finds the scope is larger than VMX alone.

Measured on QEMU 10.2.1 (Ubuntu 1:10.2.1+ds-1ubuntu3.2).

## VMX is entirely absent

```
$ qemu-system-x86_64 -accel tcg -cpu qemu64,+vmx
warning: TCG doesn't support requested feature: CPUID[eax=01h].ECX.vmx [bit 5]
```

Asking for a CPU model that normally advertises it does not help — TCG filters
the bit out rather than faulting:

```
Haswell under TCG -> "vmx": false
```

So there is no VMCS, no VMLAUNCH/VMRESUME, no EPT, and no exit machinery to
extend. T2 is a from-scratch implementation of the VMX architecture inside TCG,
exactly as Phase 3 scopes it. Nothing can be enabled into existence.

## The prerequisites are missing too

Running modern CPU models under TCG reveals what else is unavailable. Excluding
AVX-512 (throughput, not correctness for this purpose), the relevant gaps:

| feature | why it matters for T2/T3 |
|---|---|
| `vmx` | the tier itself |
| `pcid`, `invpcid` | Windows 10+ and Hyper-V use PCID for TLB management; address-space isolation under VBS leans on it |
| `tsc-deadline` | Hyper-V synthetic timers and SynIC timer paths commonly use deadline mode |
| `spec-ctrl`, `ssbd` | Hyper-V queries speculation-control MSRs; VBS reports mitigation status from them |
| `rtm`, `hle` (TSX) | HyperDbg uses TSX as a fast page-validity check; less critical for Hyper-V itself |
| `xsavec` | compacted XSAVE matters for guest state save/restore across entry and exit |

Counts: Skylake-Server loses 11 features under TCG, Icelake-Server loses 20.

## Consequence for the plan

Phase 3's first checklist item is "empirically trace what VMX subset Hyper-V
actually uses during initialization via Intel PT on real hardware." That is still
the right question for sizing the *exit handler* work, but this establishes the
floor beneath it: **TCG lacks not just VMX but several features Hyper-V expects
of any CPU it runs on.** Implementing VMCS and EPT against a CPU with no PCID, no
TSC-deadline and no speculation-control MSRs will surface failures that are not
VMX bugs, and separating those two classes of failure will be most of the
debugging effort.

This also sharpens PLAN.md 3.2's warning that the T2/T3 boundary is blurry. The
Proxmox evidence said VBS fails there for want of enlightenments and MSR
handling rather than VMX. Here, even the CPU-feature substrate beneath VMX is
incomplete, so more of the work lands earlier than the tier table implies.

## Recommended order

1. `pcid`/`invpcid` and `tsc-deadline` in TCG first — small, independently
   useful, and removes a whole class of confounding failure from VMX bring-up.
2. VMXON/VMXOFF plus VMCS field read/write (`vmread`/`vmwrite`/`vmptrld`/
   `vmclear`), with no entry path. A guest hypervisor that probes for VMX and
   sets up a VMCS gets that far before anything executes.
3. VMLAUNCH/VMRESUME and the exit path, initially with a deliberately small set
   of exit reasons (CPUID, CR access, MSR access, EPT violation, hypercall) as
   Phase 3 specifies.
4. EPT walker on top of TCG's existing software MMU.
5. Only then Hyper-V itself; SimpleVisor or HyperPlatform is the intermediate
   test target Phase 3 already names.
