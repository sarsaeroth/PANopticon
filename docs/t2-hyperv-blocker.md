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

---

# Past the VME gate: the hypervisor runs

Advertising VME let `hvax64` launch. Host-side SVM tracing (`PANOPT_TRACE_CPU=1`
now logs VMRUN/VMEXIT/VMLOAD/VMSAVE/STGI/CLGI/VMMCALL and EFER.SVME changes)
shows it working: `EFER.SVME SET`, then sustained
`vmload → vmrun → vmexit → vmsave → stgi/clgi` cycles with real hypercalls
(`SVM_EXIT_VMMCALL`), NPT enabled, and multiple ASIDs in use. Over 100,000
VMRUNs in a ten-minute run.

Getting there took four distinct bugs, found in this order. Each was diagnosed
from the host side, because none of them leave a trace Windows can log.

## 1. NRIPSAVE published a stale nRIP (ours)

`0003-tcg-svm-nrip.patch` set `svm_next_eip` only in `gen_svm_check_intercept()`,
the translator-emitted intercept path — 15 sites. But most intercepts a
hypervisor actually takes are raised from *inside* the helper via
`cpu_svm_check_intercept_param()`: MSR, CPUID, RDTSC, HLT, MONITOR/MWAIT, and
the SVM instructions — about 20 sites, none of which set it. Those exits
published whatever `svm_next_eip` an unrelated earlier instruction had left
behind, and Hyper-V, which trusts nRIP, resumed its guest at a bogus address.

Symptom: `SVM_EXIT_SHUTDOWN` (0x7f) — a guest triple fault — within ~37 bytes
of guest entry, immediately after the first intercepted MSR access.

Fix: factor out `gen_svm_next_eip()` and emit it for every interceptable
instruction, not only those whose intercept check the translator emits.
Exception/interrupt intercepts deliberately skip it: AMD leaves nRIP undefined
for intercepts not taken on an instruction boundary.
→ `0007-tcg-svm-nrip-all-intercepts.patch`

Confirmed by the negative test: with `-cpu ...,-nrip-save` the triple fault
disappeared and the hypervisor ran 20× longer, because Hyper-V then decoded
instruction lengths itself instead of trusting our value.

## 2. `cpu_interrupt()` without the BQL (upstream QEMU)

`helper_write_crN()` case 8 takes the BQL for the APIC TPR update, drops it,
and then calls `cpu_interrupt()` — which asserts `bql_locked()`:

```
ERROR:../system/cpus.c:274:cpu_interrupt: assertion failed: (bql_locked())
```

It only fires once a guest hypervisor is running, because `ctl_has_irq()` reads
V_IRQ state that only SVM sets — and then it fires almost at once, since Windows
writes CR8 on every IRQL change. Not MTTCG-specific; `--smp 1` aborts too.

Fix: use `cpu_set_interrupt()`, exactly as `helper_vmrun()` does for the same
signal. It is a plain atomic; the target is always the current CPU, and every
MOV-to-CR ends its TB (`DISAS_EOB_NEXT`), so the interrupt is still re-checked
at the next TB boundary. Taking the BQL instead would put a global lock on the
IRQL fast path. → `0008-tcg-cr8-virq-bql.patch`

## 3. Guest EFER.SVME destroyed on #VMEXIT (upstream QEMU)

`is_efer_invalid_state()` rejects a VMRUN whose *guest* EFER has SVME clear.
But SVME is meaningless to a guest, and a guest that programs EFER itself — as
a real-mode AP trampoline does when it sets LME on the way to long mode —
writes it back as zero. `do_vmexit()` saved that verbatim, so the hypervisor's
next VMRUN for that vCPU failed a check it never had a hand in.

Symptom: exactly one `SVM_EXIT_ERR` (0xffffffff) per boot, immediately after
the real-mode VP trampoline, then a reboot. Instrumenting all 13 `SVM_EXIT_ERR`
sites pinned it to `is_efer_invalid_state()`, and dumping the state showed
`efer=0 cr0=0x50032 (pg=0 pe=0)` — a real-mode guest with EFER zeroed.

Fix: save `env->efer | MSR_EFER_SVME`, the mirror of what KVM does from the
other side (`svm_set_efer()`: `save.efer = efer | EFER_SVME`). The check keeps
its meaning for genuinely malformed state.
→ `0009-tcg-svm-efer-svme-and-trace.patch`

## 4. Where it stands: unresolvable NPF at the VP trampoline

With 1–3 fixed, `SVM_EXIT_SHUTDOWN` and `SVM_EXIT_ERR` are both gone, and the
TIME_REF_COUNT spin (below) with them. Windows still reboot-loops. The current
signature is a **nested page fault the hypervisor cannot resolve**:

```
SVM vmrun  vmcb=1068bd000 nested_ctl=1 (npt=1) asid=14
SVM vmexit code=00000400 info1=0000000100000004 rip=0000000000008000
   ... repeats, guest never advances past 0x8000 ...
EFER.SVME clear      <- Hyper-V gives up, machine reboots
```

`0x8000` is the real-mode VP startup trampoline. Logging `exit_info_2` (the
faulting GPA) and the guest paging state at the fault gives the full picture --
four NPFs per boot, identical every time:

```
NPF stage2=S2_GPA cr2=000000007c001000  cr0=50032 (pg=0) efer=0    lma=0 cpl=0
NPF stage2=S2_GPA cr2=fffff8053f70c048  cr0=50032 (pg=0) efer=1000 lma=0 cpl=0
NPF stage2=S2_GPA cr2=fffff8053f70c034  cr0=50032 (pg=0) efer=1000 lma=0 cpl=0
NPF stage2=S2_GPA cr2=fffff8053f70c020  cr0=50032 (pg=0) efer=1000 lma=0 cpl=0
segs: cs.base=7bff9000 cs.flags=00809300 ds.base=0 ss.base=0 es.base=0 vm86=0
```

The contradiction is the finding. All four are **final-translation** faults
(bit 32, `SVM_NPTEXIT_GPA` -- not the guest-page-table bit 33), so
`exit_info_2` is a guest *physical* address. But the guest has paging disabled
(`CR0.PG=0`, `EFER.LMA=0`), so GVA == GPA -- and `0xfffff8053f70c048` is not a
representable physical address at `phys-bits=48`. Three of the four sit `0x14`
apart, like fields at `+0x20/+0x34/+0x48` of one structure.

So either the guest is running with state it should not have, or TCG is
reporting an address the guest never accessed.

Two hypotheses were tested and **falsified**. Recorded so they are not retried:

- *The NPF error code's US bit is wrong.* It is set unconditionally, because
  the stage-2 walk deliberately uses a user `mmu_idx` so that NPT U/S bits are
  enforced -- so every NPF claims US=1 even at CPL 0. Reporting the true guest
  CPL instead changed nothing; the loop was byte-identical. Reverted rather
  than carried: it fixed nothing, and AMD may legitimately walk nested page
  tables with user privilege.
- *A stale 64-bit segment base is applied to the real-mode guest.* The `0x14`
  stride suggested a structure reached through a leftover long-mode base. The
  bases at the fault are sane (`ds`/`ss`/`es` zero), so the address does not
  come from a segment base.

Note that `efer=0x1000` in three of the four is *our* forced SVME bit (fix 3)
showing through where Hyper-V wrote zero. Worth holding in mind as a possible
confounder in this state, though it is not what produces the faulting address.

Tracked as `pan-31w.1`.

### A resolved red herring

Before fix 1, the guest spun ~30,000 times on `RDMSR 0x40000020`
(`HV_X64_MSR_TIME_REF_COUNT`) with EAX frozen at `0x00090004`, which read as
"Hyper-V's reference clock never advances". It was not a clock bug: the guest
was re-executing the same `rdmsr` forever because the hypervisor could not
advance past it. Fixing nRIP made the spin disappear. Worth remembering — a
frozen counter looked like a timekeeping fault and was an instruction-length
fault.

## Running it down: the hypervisor works, one path does not

Adding a nested-page-table walk to the fault path (`0014`) and the guest's
requested CR0/EFER to the VMRUN trace (`0009`) answered the remaining question
directly, instead of by elimination.

### The first fault is correct behaviour

Walking Hyper-V's *own* nested tables for the faulting GPA:

```
NPTWALK gpa=000000007c001000 ncr3=0000000100f91000
  pml4e [  0] = 6000000100f99627  P=1 RW=1 US=1 PS=0 NX=0
  pdpte [  1] = 6000000100fde427  P=1 RW=1 US=1 PS=0 NX=0
  pde   [480] = e00000007c0000e7  P=1 RW=1 US=1 PS=1 NX=1
```

The page is mapped and deliberately marked **no-execute**. Refusing the
instruction fetch is right — that is Hyper-V's own W^X policy on the trampoline
page, and it expects to take the fault and fix the mapping. TCG is not at fault
here, and `info1=0x...15` (present, user, instruction fetch) is the correct
report. Note also that `CS.base=0x7bff9000` plus `RIP=0x8000` is exactly
`0x7c001000`: the guest is a *segmented* trampoline, not a flat guest at
physical `0x8000`, which is what the earlier reading assumed.

### The hypervisor is substantially working

Logging what each VMRUN actually asks for:

| guest CR0 / EFER | VMRUNs |
|---|---:|
| `pg=1 pe=1`, `lme=1 lma=1` — long mode, paged | ~17,000 |
| `pg=0 pe=0`, `lme=0 lma=0` — the real-mode trampoline | 33 |

with `asid=566` and guest RIPs in kernel space (`fffff801...`). Hyper-V is
running the Windows root partition in long mode with paging enabled, thousands
of times over. This is not a hypervisor that fails to start.

### What actually remains

The failure is confined to the VP startup trampoline — 33 VMRUNs out of
~17,000. It executes (an `RDMSR` of `EFER` from `0x7c0030d6` proves Hyper-V
serviced the NX fault and resumed it), then references addresses like
`0xfffff800_44f0c048`. With `CR0.PG=0`, guest-virtual equals guest-physical, so
those kernel virtual addresses arrive at the nested walk as guest physical ones
and hit `pml4e[496] = 0`, genuinely unmapped.

So the trampoline appears not to complete its switch to paging, or the switch
does not survive the world switch. The concrete lead is the ordering in
`helper_vmrun()`: `cpu_x86_update_cr0/cr4/cr3` run before `cpu_load_efer`, so
`CR0.PG` is applied while `env->efer` still holds the *host's* EFER, and LMA is
derived from it. Tracked in `pan-31w.1`.

### A correction worth recording

An earlier version of the VMRUN trace printed `g_cr0=0` on every VMRUN, which
read as "the guest's paging state is being lost". It was reading `new_cr0`
before that local is assigned — the compiler warned and the warning was missed.
Reading `save.cr0` from the VMCB instead gives the table above. The lesson is
not subtle: an instrument that agrees with your hypothesis deserves more
suspicion than one that does not.

## Where it ends: the emulation is right, Hyper-V declines to fix its own mapping

The VP that fails is started at `CS.base=0x7bff9000`, `RIP=0x8000` — which sums
to `0x7c001000`, the faulting GPA. That is **not** an INIT-SIPI start: a SIPI
vector is 8 bits, so an AP started that way begins at `CS.base = vector << 12`,
at most `0xFF000`, with `IP=0`. This is Hyper-V's own paravirtual VP start.

Dumping the bytes at that GPA shows a perfectly ordinary 16-bit trampoline —
nothing corrupt, nothing mis-fetched:

```
bb 4d 80        mov bx, 0x804d
2e a1 38 fb     mov ax, cs:[0xfb38]
48              dec ax
2e 89 07        mov cs:[bx], ax
2e 66 a1 30 fb  mov eax, cs:[0xfb30]
```

And the page it lives on is marked no-execute **by Hyper-V**
(`pde[480] = e00000007c0000e7`, NX=1), which is why the fetch faults. The
hypervisor is expected to service that and clear NX. It does not: the same
fault repeats with the entry unchanged, until Hyper-V clears `EFER.SVME` and
the machine reboots.

The obvious suspicion was that TCG loses the fix-up — a stale nested TLB entry
would produce exactly this symptom. It does not. `svmtest` test 10 runs that
sequence deliberately: mark the code page NX, take the fault, clear NX, re-enter.

```
[test 10] NPF fix-up: clear NX after a fault, guest must proceed
   exit 0x400 info1=0x0000000100000015 info2=0x0000000000048000
   faulted as expected; clearing NX and resuming
   exit 0x81
ok  NPT update after a fault is honoured; guest proceeded
```

The fault code reproduced there — `info1=0x0000000100000015` — is byte-identical
to Hyper-V's. So the fault is delivered correctly, with the correct GPA and
error code, and an update to the nested tables is honoured on re-entry. The
emulation does its part.

That leaves the answer inside `hvax64`'s own nested-fault handler: it receives a
correct fault on a page it marked non-executable and declines to make it
executable. Why is a question about Hyper-V, not about TCG — it needs either
analysis of `hvax64` or an A/B against real AMD silicon, which is a different
kind of work from everything above. The plausible reading is that this
real-mode VP start is itself a *fallback* Hyper-V takes after something earlier
did not go as expected, and the handler declines because it does not believe
that VP should be executing there at all.

### It was never a VP trampoline: it is SMM

The "real-mode VP at `0x8000`" reading was wrong, and the register dump says so
plainly:

```
EIP=00008000  CPL=0  SMM=1
CS =f900 7bff9000 ffffffff 00809300
```

`SMM=1`. `CS.selector=0xf900` with `CS.base=0x7bff9000` is SMBASE with the
selector being SMBASE>>4 truncated to 16 bits, and SMM entry is at
SMBASE+0x8000 — which is `0x7c001000`, the faulting GPA exactly. This is an
**SMI**, not a VP startup. The harness runs `-machine q35,smm=on` because the
Secure Boot OVMF build needs SMM to protect variables, so SMIs happen.

QEMU enters SMM while still in guest mode, so the SMM handler fetch at
SMBASE+0x8000 is translated through the *guest's* nested page tables — where
Hyper-V has every reason to have marked SMRAM non-executable. Hence an NPF that
the hypervisor will never "fix", because from its point of view nothing is
wrong.

**Fix (0014):** SMM is more privileged than the hypervisor and SMRAM is
protected physically, not by the guest's NPT, so nested translation must not
apply while `HF_SMM_MASK` is set.

Two other approaches were tried and rejected:

- *`smm=off`.* The Secure Boot OVMF build hangs without SMM before it ever
  reaches `bootmgfw` (`boots=0`), so this is not available to us.
- *An unconditional `SVM_EXIT_SMI` on entering SMM from guest mode*, which is
  what KVM's `svm_enter_smm()` does. Wrong here: KVM is L0 emulating SVM for an
  L1 hypervisor and owns SMM itself, whereas we are L0. Handing a hypervisor an
  exit it never set an intercept for stops it dead — Hyper-V issued exactly one
  more VMRUN and then none, VMRUN count frozen at 1551.

### A second missed nRIP site, in our own patch

`0007` set out to publish nRIP for every helper-raised intercept and missed
one: `helper_write_crN()` raises `SVM_EXIT_CR0_SEL_WRITE` from inside itself,
but `gen_helper_write_crN` was not in the list. That leaves a stale nRIP on
exactly the CR0 write a guest uses to enter protected mode. Fixed, along with
`set_dr`/`get_dr`, which are intercepted for the same reason.

### Still not booting

With both fixes the failure has moved but not gone. Hyper-V now loops on
`SVM_EXIT_CR0_SEL_WRITE` (0x65) at a guest RIP that never advances, taking the
same intercept repeatedly without updating guest CR0 or clearing the intercept,
until the machine ends up in SMM and stops. The SMM handler does now execute —
it reaches a 64-bit RIP instead of faulting at SMBASE+0x8000 — so that part is
genuinely fixed; what remains is why Hyper-V's CR0 emulation does not stick.

Both fixes are kept because both are correct independently of this: SMM must
not be subject to guest paging, and a helper-raised intercept must publish a
correct nRIP. Neither is a workaround for the other.

### Falsified along the way

None of these are the cause; recorded so they are not retried.

| Hypothesis | Killed by |
|---|---|
| NPF error-code US bit is wrong | changed nothing; reverted |
| Stale 64-bit segment base | `ds`/`ss`/`es` bases are zero at the fault |
| TLB/ASID flushing | fixed properly; fault unchanged |
| Real-mode guest under NPT is broken | `svmtest` test 3 passes |
| Segmented guest, paging off | `svmtest` test 8 passes |
| 4 KiB nested pages | `svmtest` test 9 passes |
| AP startup path (`--smp 1` would avoid it) | identical failure with one CPU |
| Guest paging state lost across VMRUN | ~17,000 VMRUNs run `pg=1 lma=1` fine |
| TCG misses an NPT update after a fault | `svmtest` test 10 passes |

## Harness additions

- `harness/new-run-disk.sh` — creates a throwaway qcow2 overlay over the base
  image. Hypervisor experiments crash the guest routinely, and a crashed
  Windows rewrites its boot-failure counters and pending-servicing state; a bad
  run should cost seconds, not a KVM heal cycle. **Run experiments on the
  overlay, never the base.**
- `bcdedit /set bootstatuspolicy IgnoreAllFailures` + `recoveryenabled No` in
  the guest, so a failed experiment does not trip the `0xc0000001` Recovery
  screen and poison every subsequent run.
- Watch for stale `swtpm` processes holding the socket path — they cause
  "swtpm socket never appeared" on the next launch.
