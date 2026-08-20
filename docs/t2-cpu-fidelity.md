---
date: 2026-08-20
tier: T2
status: resolved
---

# Which CPU models TCG can present truthfully

`docs/transparency-inventory.md` recorded the impossible-CPU fingerprint: QEMU
silently drops features a requested model claims, so a guest told it is an EPYC
sees a feature combination no EPYC has. Checking that costs a detector one CPUID
and is far cheaper than any timing attack.

Two resolutions were possible: implement the missing features, or advertise a
model TCG can deliver honestly. Both were pursued.

## After implementing pcid, tsc-deadline, spec-ctrl/ssbd and nrip-save

Surveyed with `-accel tcg`, counting features QEMU drops:

| model | dropped | what |
|---|---:|---|
| **IvyBridge** | **0** | — |
| **SandyBridge** | **0** | — |
| **Westmere** | **0** | — |
| **Nehalem**, **Penryn**, **Conroe** | **0** | — |
| Haswell, Broadwell | 3 | `hle`, `invpcid`, `rtm` |
| Skylake-Client | 4 | + `xsavec` |
| Opteron_G4 | 3 | `misalignsse`, `xop`, `fma4` |
| EPYC | 5 | `fxsr-opt`, `misalignsse`, `osvw`, `topoext`, `xsavec` |
| Icelake-Server | 16 | AVX-512 family + above |

**`-cpu IvyBridge` is the most modern model TCG presents faithfully**, and it is
an Intel part, which also satisfies the GenuineIntel expectation discussed in
`docs/transparency-inventory.md`. A 2012-era CPU running Windows 10 is entirely
ordinary hardware, so the choice costs no plausibility.

## Recommendation

- **Analysis runs where transparency matters: `-cpu IvyBridge`.** Zero dropped
  features, Intel vendor, no impossible-CPU fingerprint.
- **Hypervisor work: `-cpu EPYC,phys-bits=48`.** SVM only exists on AMD models,
  so T2's virtualisation work necessarily runs here, and the five remaining gaps
  are an accepted, documented cost while that work is in progress.

The gap between those two is itself the argument for `pan-48e` (Intel VMX):
today, virtualisation and transparency cannot both be had at once, because SVM
requires an AMD model and only AMD models have unfixable gaps.

## Closing Haswell/Broadwell would need

`invpcid` (a decoder entry in the `0F 38` space plus a conservative flush) and
TSX. Note TSX is legitimately implementable as always-abort: `XBEGIN` may always
take the abort path, which is architecturally valid and is what a CPU with TSX
disabled in microcode does — several real parts ship exactly that way after the
TAA mitigations. That would make Haswell and Broadwell faithful too.
