---
date: 2026-08-21
status: plan
---

# Build order

Two decisions dominate everything else and neither is yet tested:

- **Is taint worth the substrate move?** (`pan-ty7`)
- **Can we intercept Vanguard's traffic at all, or does it pin?** (`pan-h8g`)

So the order is arranged to test both early and cheaply, before the work that
depends on them.

One structural fact shapes it: **the modern-QEMU tree is the only thing that can
run a Windows experiment today.** PANDA cannot boot our guest until the TPM
backport lands. So the current tree is the experimental vehicle *while* the port
proceeds, and stays the reference for what correct behaviour looks like.

## Phase 0 — free evidence, no VM, do both first

Independent of each other and of everything downstream. Nothing else should
start before these report.

| | why now |
|---|---|
| **`pan-ty7.1`** run `taint2` on stock PANDA against a Stratum-A target | The only step that *tests* the substrate decision rather than assuming it. Zero platform work — userland Vanguard needs no TPM and no hypervisor. If taint does not answer a devirt question better than W→X and entropy deltas, the whole PANDA move should be reconsidered before any of it is built. |
| **`pan-h8g.1`** harvest network ground truth from the reference machine | Pure measurement against a working Windows install. No VM, no risk, no Vanguard. Everything in the network layer is built against these numbers or against guesses, and we already know how that ends — `BOCHS`/`BXPC` was found from the guest, late. |

## Phase 1 — make the lab able to answer questions

Modern-QEMU tree, because it works today.

1. **`pan-rbz` stable-identity mode.** Small, and a prerequisite for every
   identity experiment: preserve TPM state, disk serials and SMBIOS UUID across
   runs, distinct from clean-slate. Doing an identity experiment on a lab that
   regenerates its TPM every boot produces nonsense.
2. **`pan-h8g.2` satisfy NCSI.** Highest ratio of tells-removed to work
   available anywhere in the project. Until it passes, the OS itself advertises
   "No internet access" to every process on the box.
3. **DNS with real behaviour** — NXDOMAIN, varied TTLs, plausible addresses,
   deliberate latency. Built against Phase 0's measurements.
4. **`pan-u0e.1` install Vanguard; run the differential `machine_id`
   experiment; capture the hardware report.**

Step 4 is the payoff and everything before it is scaffolding. The hardware
report enumerates, in the vendor's own words, which attributes they consider
identifying — a specification for what the platform must get right, which then
*re-prioritises* both the port and the transparency work. It is worth reaching
before committing effort to either.

## Phase 2 — the substrate move, informed by Phase 1

Gated on Phase 0 having shown taint delivers.

`pan-ty7.2` TPM backport → `.3` journalling into `rr_log` → `.4` SVM and nested
paging → `.5` re-derive the CPU/SVM fixes and add an EPYC model.

Strict dependency order: `.2` blocks all of T1 there, `.4` blocks all of T2, and
`.4` is the highest-risk item in the project — writing nested paging into a 2017
softmmu with no modern `mmu_translate` design to graft onto.

## Ongoing, not blocking

- **Upstreaming** the six genuine QEMU bugs (`pan-veo` and the SVM fixes). They
  are substrate-independent and land where others can use them.
- **`pan-sg2.1`** trace producer, if Phase 0 says offline taint is the route
  after all.

## Deprioritised, and worth saying why

**`pan-31w.1` — the Hyper-V `CR0_SEL_WRITE` loop.** We spent a lot of this
session on it, and the substrate move largely obsoletes further work: it is a
bug in *modern* QEMU's SVM, and T2 is being rebuilt on PANDA where that code
does not exist. The knowledge transfers — it is written down in
`docs/t2-hyperv-blocker.md`, and it is precisely the knowledge `pan-ty7.5`
needs. Further debugging of it does not.

Keep it open, do not work it, unless T2-on-modern is wanted as a reference
implementation to port *from*, which is a reasonable thing to want and should be
a deliberate choice rather than momentum.

## The two gates

**After Phase 0.** If `taint2` does not demonstrate value, stop and revisit
`pan-ty7` before spending Phase 2.

Two things that gate must be read carefully about, because the first attempt at
it got both wrong:

- **It is judged against a representative target, not a scaffold.** The
  Tigress and hand-rolled binaries in `tools/vmtest` exist to prototype the
  workflow against known answers — to get the labelling, propagation and
  readout working. They are not adversaries, and taint underperforming a
  heuristic on them decides nothing.
- **A heuristic beating taint on an easy target is not evidence against
  taint.** It is evidence that the target is easy.

**After Phase 1 step 4.** If Vanguard pins certificates and the hardware report
is unreadable, the network layer still has value for other targets, but the
Vanguard-specific plan needs rethinking — and that lands back on the analysis
capability, per `docs/network-posture.md`.
