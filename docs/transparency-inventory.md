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
| 3 | ACPI OEM IDs `BOCHS ` / `BXPC    ` | `include/hw/acpi/aml-build.h:7-8` | hardcoded; needs a patch or table override |
| 4 | ATA/ATAPI model strings `QEMU HARDDISK`, `QEMU DVD-ROM` | `hw/ide/core.c:2649,2655`, `hw/ide/atapi.c:802` | settable per-drive via `model=`, or patch the defaults |
| 5 | Disk/UEFI boot entries showing `QM00013`-style serials | observed in our own firmware serial log | set `serial=` per drive |
| 6 | SMBIOS defaults identifying QEMU/SeaBIOS/EDK II | `hw/smbios/smbios.c` `smbios_set_defaults()` | `-smbios type=0/1/2/3` with harvested real values |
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
`.text` (`docs/packer-identification.md`), so a real target in the corpus already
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

## Still open

- **3, 6** — ACPI OEM IDs (`BOCHS `/`BXPC`) and SMBIOS defaults (`pan-7c7`).
- **4, 5** — ATA/ATAPI model strings and disk serials (`pan-7c7`).
- **7** — MAC OUI: moot, the harness attaches no NIC.
- Timing: `rdtsc`/`cpuid` cost under icount (`pan-7r1`).
- `misalignsse` is advertised and TCG never enforces SSE alignment, so the
  MXCSR.MM=0 case — where a fault is architected — still does not fault.
- VME is advertised without semantics; unreachable from a long-mode guest, but
  real for a 16/32-bit guest that enters v8086 mode (`pan-4a4`).
