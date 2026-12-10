---
date: 2026-08-19
status: current
---

# What this harness currently leaks

The goal is a platform that presents as bare-metal Windows, so that
attestation-aware and anti-analysis kernel code behaves as it would on real
hardware. Methodologically this is a malware detonation lab built in reverse:
the same anti-detection engineering, applied so that *defensive* drivers —
anti-cheat, EDR, DRM — run unmodified instead of so that malware does.

That makes transparency a property of every tier, not a late-stage concern.
`docs/t2-svm-finding.md` called CPU-vendor visibility "a T3+ concern rather than
a T2 blocker"; that is wrong and superseded by this page. The first concrete
proof is that the T2 test never got to exercise SVM at all — Windows saw one
CPUID bit, concluded it was already virtualised, and declined to launch its own
hypervisor. A single tell blocked the tier.

## Verified tells, with sources

| # | Tell | Where | Fix |
|---|---|---|---|
| 1 | `CPUID.01H:ECX.31` hypervisor-present, set unconditionally | `target/i386/cpu.c:7745` | **FIXED** — no longer forced; off by default, `+hypervisor` opts back in |
| 2 | CPUID leaf `0x40000000` returns `TCGTCGTCGTCG` | `target/i386/cpu.c:8321` | **FIXED** — `expose_tcg` now defaults false, so the leaf reads as absent |
| 3 | ACPI OEM IDs `BOCHS ` / `BXPC    ` | `include/hw/acpi/aml-build.h:7-8` | **FIXED** — default is now `ALASKA`/`A M I`; verified in-guest |
| 4 | ATA/ATAPI model strings `QEMU HARDDISK`, `QEMU DVD-ROM` | `hw/ide/core.c:2649,2655`, `hw/ide/atapi.c:802` | **FIXED** — defaults are now `SATA SSD` / `DVD-ROM SH-216BB` |
| 5 | Disk/UEFI boot entries showing `QM00013`-style serials | observed in our own firmware serial log | **FIXED** — serials now look like real drive serials |
| 6 | SMBIOS defaults identifying QEMU/SeaBIOS/EDK II | `hw/smbios/smbios.c` `smbios_set_defaults()` | **FIXED** — types 1/2/3/4/17 defaulted in QEMU; type 0 supplied by the harness, which is the only way to beat OVMF's own table |
| 7 | MAC OUI `52:54:00` | `net/net.c:183` | moot today: the harness attaches no NIC |

## The subtler one: an impossible CPU

Booting `-cpu EPYC` under TCG emits:

```
TCG doesn't support requested feature: CPUID[8000000Ah].EDX.nrip-save
TCG doesn't support requested feature: CPUID[80000001h].ECX.topoext
TCG doesn't support requested feature: CPUID[80000001h].ECX.osvw
TCG doesn't support requested feature: CPUID[80000001h].ECX.misalignsse
TCG doesn't support requested feature: CPUID[80000001h].EDX.fxsr-opt
TCG doesn't support requested feature: CPUID[0Dh,ecx=01h].EAX.xsavec
```

**Resolved.** All six are now implemented or honestly advertised, and `-cpu
EPYC,enforce` under TCG drops nothing. The text below is kept as the record of
what the problem was.

The guest was therefore told it is an EPYC while missing six features every real
EPYC has. That combination does not exist in silicon, and checking it is far
cheaper for a detector than any timing attack. Advertising a CPU model whose
feature set the emulator cannot honour is itself a fingerprint.

Two ways out, and they are not equivalent:

- Implement the missing features, so the claimed model is truthful. `nrip-save`
  matters independently: it is an SVM feature hypervisors lean on, and it is a
  live suspect for the Hyper-V launch failure.
- Advertise a model TCG can deliver honestly. Cheaper, but constrains which real
  machine the guest can impersonate.

## Timing, and why the recordable substrate helps

The canonical probe is Daax/iPower/ajkhoury/drew's `rdtsc; cpuid; rdtsc` — time a
serializing instruction that traps. It is the first routine in `vgk.sys`'s
`.text` (`targets/vanguard/docs/packer-identification.md`), so a real target in the corpus already
does this. Under plain TCG the delta is enormous and damning.

`-icount` changes the shape of the problem. With it, the guest TSC advances from
the emulated instruction count rather than host wall-clock, so the delta stops
reflecting how slow emulation is and becomes a function of instructions
executed — synthetic, and in principle tunable to a plausible ratio. The
record/replay requirement, which everywhere else costs performance, is a
transparency *advantage* here. Whether the achievable ratios survive a
calibrated detector is an open empirical question and the first thing to measure.

## Consequence for T2 and Intel VMX

`pan-48e` (Intel VMX) was filed P3 and conditional, on the reasoning that AMD
SVM already works and `-cpu EPYC` is "a configuration choice, not a capability
loss." Under the bare-metal goal that reasoning weakens considerably: if a target
expects `GenuineIntel` — and the anti-cheat corpus in PLAN.md 6.1 is
Intel-centric — then running as an AMD part is itself a tell, no matter how well
SVM works. VMX may be required for transparency even though SVM suffices for
capability.

That does not make VMX urgent yet. It does mean the decision should be driven by
what the target corpus actually checks, which is a question to answer by
measurement rather than assumption.


## Regression tests

Both CPUID tells and the CPU feature set are checked on every run of
`tools/svmtest` (tests 5 and 6), so a change that quietly reintroduces one is
caught by a test rather than by a driver deciding it is being watched:

```
ok 13 hypervisor-present bit clear
   leaf 0x40000000 = 0x0 0x0 0x0 0x0
ok 14 hypervisor leaf 0x40000000 reads as absent
```

## Platform identity, as verified in the guest

Checked with WMI from inside Windows rather than assumed from the source:

```
sys=System manufacturer / System Product Name
disk=SATA SSD   sn=S3Z9NB0K000013
acpi_oem=ALASKA - 1 ...
bios=American Megatrends Inc. v5.17
```

## Timing, measured and tuned

`tools/svmtest` test 7 brackets CPUID with RDTSC, taking the minimum over 64
repeats (the minimum is what a detector uses; noise only ever adds).

| | `rdtsc`->`rdtsc` | `rdtsc`->`cpuid`->`rdtsc` | ratio |
|---|---:|---:|---:|
| no icount | 64 | 84 | 1.3x |
| `-icount shift=7`, before | 384 | 768 | 2.0x |
| **`-icount shift=7`, now** | **384** | **3072** | **8.0x** |

Bare metal is roughly 5-15x, because CPUID is serialising and costs a couple of
hundred cycles against a ~20-30 cycle RDTSC pair. An intercepting hypervisor is
50x or more, since each CPUID is a world switch. The tell originally pointed the
*opposite* way from the one usually looked for: CPUID was too cheap, not too
expensive.

The cause was that icount charges every instruction exactly one tick, so the
CPUID path was simply one instruction longer than the baseline and nothing else
distinguished them. The fix is a cost weight on CPUID: `helper_cpuid` adds
`PANOPT_CPUID_WEIGHT` (default 18) icount ticks' worth of nanoseconds to
`env->panopt_tsc_extra`, and `cpu_get_tsc` returns the elapsed ticks plus that
lead (patch 0017). The instruction count itself stays honest.

An earlier version (in 0001) charged the weight into the translation block's
icount decrement instead. That broke record mode: the budget refill compares
against `tb->icount`, which excluded the weight, so a block containing CPUID
could never fit the last few instructions of a budget and was retried forever
while holding the replay mutex (pan-rbz.2). Moving the cost onto the TSC gives
the same RDTSC readings without touching block accounting.

The ratio behaves as `2 + W/3`, so 18 lands at 8x. `helper_cpuid` runs
identically in record and replay, so the weight is deterministic;
`PANOPT_CPUID_WEIGHT` exists so it can be recalibrated against a reference
machine rather than argued about. Like the TSC, the lead is migrated
(`cpu/panopt_tsc_extra`).

The cost of that choice: the TSC now gains on the other clocks (HPET, ACPI PM
timer, APIC timer) by `W << shift` ns per CPUID, about 2.3 us at shift=7. A
guest that cross-checks TSC against HPET over a window full of CPUIDs sees
the TSC run slightly fast. Boot-time CPUID counts are in the thousands, so
the drift is milliseconds, well inside calibration tolerance, but it is a
measurable divergence the old form did not have.

**Limitation, stated plainly:** this only applies under `-icount`. Without it
there is no instruction accounting to weight, and the ratio stays at 1.3x. That
is the right place for it to work — record/replay is the mode this project runs
in — but a non-icount run is still distinguishable on timing.

## Still open

- **7** — MAC OUI: moot, the harness attaches no NIC.
- Timing: `rdtsc`/`cpuid` cost under icount (`pan-7r1`).
- `misalignsse` is advertised and TCG never enforces SSE alignment, so the
  MXCSR.MM=0 case — where a fault is architected — still does not fault.
- VME is advertised without semantics; unreachable from a long-mode guest, but
  real for a 16/32-bit guest that enters v8086 mode (`pan-4a4`).
