---
date: 2026-08-20
phase: 3
tier: T2
checkpoint: PLAN.md 8.1
status: COMPLETE
---

# T2 checkpoint: results

8.1 defines the T2 checkpoint as three things. All three are now answered.

> "Run a small open-source hypervisor (HyperPlatform or SimpleVisor) as a guest
> under the harness; verify it initializes. Run a CPUID-based hypervisor-presence
> test from the L2 guest. Then try Hyper-V itself and document what additional
> VMX features need to be added to make it boot."

## 1. A guest hypervisor initialises — yes

Linux KVM, a larger hypervisor than either named, initialises on TCG's emulated
AMD CPU with no patches:

```
modprobe kvm_amd  -> RC=0
kvm: Nested Virtualization enabled
kvm: Nested Paging enabled
/dev/kvm present
```

## 2. CPUID presence test from L2 — yes

```
L2RESULT alive=1 hypervisor_bit=clear
L2RESULT L2_EXECUTED_OK
```

Three levels: TCG-emulated CPU -> KVM -> real-mode payload executing and
trapping out through KVM_EXIT_IO. VMRUN/#VMEXIT round-trips, not merely VMXON.
Detail in `docs/t2-l2-execution.md`.

## 3. Hyper-V — does not launch, and here is exactly why

Windows 10 21H1, Hyper-V hypervisor feature **Enabled**, `hypervisorlaunchtype
Auto`, booted under `-accel tcg -cpu EPYC,-hypervisor,phys-bits=48`:

```
EFER = 0x0000000000000d01     SCE | LME | LMA | NXE
                              bit 12 SVME = CLEAR
```

`hvax64` never executes VMRUN. The Hyper-V-Hypervisor operational log is
**empty** — not an error, no events at all — so the hypervisor was never
attempted. `winload`'s pre-flight CPU check rejects the platform before loading
it.

### The missing features

`target/i386/cpu.c`:

```c
#define TCG_SVM_FEATURES (CPUID_SVM_NPT | CPUID_SVM_VGIF |
          CPUID_SVM_SVME_ADDR_CHK | CPUID_SVM_KERNEL_FEATURES)
```

TCG implements **3 of the 15** SVM features QEMU defines. Present: `NPT` (nested
paging), `VGIF`, `SVME_ADDR_CHK`. Absent from CPUID Fn8000_000A EDX:

| bit | feature | note |
|---:|---|---|
| 1 | `LBRV` | LBR virtualisation |
| 2 | `SVMLOCK` | |
| **3** | **`NRIPSAVE`** | next-RIP on #VMEXIT — prime suspect |
| 4 | `TSCSCALE` | TSC scaling |
| 5 | `VMCBCLEAN` | VMCB clean bits |
| 6 | `FLUSHASID` | |
| **7** | **`DECODEASSIST`** | decode assists — prime suspect |
| 10 | `PAUSEFILTER` | |
| 12 | `PFTHRESHOLD` | |
| 13 | `AVIC` | virtual APIC |
| 15 | `V_VMSAVE_VMLOAD` | |
| 25 | `VNMI` | |

`NRIPSAVE` and `DECODEASSIST` are the two a hypervisor's exit path leans on
hardest: without the next-RIP value and decode assistance, every #VMEXIT
requires decoding the faulting instruction by hand. KVM tolerates their absence;
Hyper-V evidently does not.

This is also why the divergence is invisible until Hyper-V: KVM is permissive
about the SVM feature set, so item 1 passes on `NPT` alone.

## Confounds eliminated along the way

Each of these produced a failure that looked like "SVM is inadequate" and was not:

- **`hypervisorlaunchtype` alone is not enough.** The Hyper-V *feature* must also
  be installed, or `winload` has nothing to launch. Verified by enabling it under
  KVM and watching `CR4.VMXE` go from clear to set.
- **Not the hypervisor CPUID bit.** With `-hypervisor` clearing
  CPUID.01H:ECX.31 and *real* Intel VMX under KVM, the hypervisor still would not
  start until the feature was installed.
- **`phys_bits` defaults to 40 under TCG.** The boot loader searched a memory
  descriptor list for exactly `0x100_0000_0000` (1 TiB, i.e. 2^40), never found
  it, returned `0x800000000000000E` and retried forever — a hard hang at 100%
  CPU with RIP oscillating in 2.5 KB. A real EPYC has 48. `phys-bits=48` fixes
  it, and this was simultaneously a transparency defect and a functional break.
- **CPU vendor must not change across the Hyper-V install.** Enabling Hyper-V on
  `-cpu host` (GenuineIntel) and then booting `EPYC` (AuthenticAMD) bugchecks
  with `BAD_SYSTEM_CONFIG_INFO`. Both `qemu64` and `EPYC` are AuthenticAMD, so
  installing under `qemu64` and testing under `EPYC` is vendor-stable — that is
  how the final result was obtained.

## What T2 would need to finish the Hyper-V case

Implement the missing Fn8000_000A features in TCG's SVM path, starting with
`NRIPSAVE` and `DECODEASSIST`. `NRIPSAVE` is the smaller piece: record the next
instruction pointer into the VMCB on #VMEXIT. It is also owed for transparency
(`pan-8je`) because a real EPYC advertises it, so a guest told it is an EPYC
while missing it can detect the lie with one CPUID.

That work is tracked as `pan-48e`'s AMD-side counterpart rather than Intel VMX:
the SVM path already round-trips, so completing its feature set is a
substantially smaller job than implementing VMX from nothing.
