---
date: 2026-08-21
status: decided — moving to PANDA
supersedes: the substrate choice in docs/substrate-decision.md
---

> **SUPERSEDED (2026-08-21).** This document scopes the port in the wrong
> direction — re-deriving T1/T2 onto PANDA's QEMU 2.9.1. See
> [panda-forward-port.md](panda-forward-port.md): both directions are a port,
> and forward-porting PANDA's instrumentation onto our QEMU 10.2 keeps the
> fifteen existing patches instead of re-creating them on a 2017 codebase. The
> sizing of PANDA's components below is still accurate and still useful.

# Moving to PANDA: what has to be built

Decision: build on PANDA, and treat T1/T2 as work to redo there. Patches we
write for PANDA or for QEMU that go beyond our own use case get offered
upstream.

This is the scope, measured against `vendor/panda` at `origin/dev` `3650211`
(2026-06-05, current with upstream). Every claim below is read from that tree.

## What already exists there

Worth stating first, because it is more than the version number suggests.

- **`q35`, `pflash_cfi01`, and SMM** are all present, so OVMF and Secure Boot
  have their prerequisites. `hw/i386/pc_q35.c` calls
  `pc_machine_is_smm_enabled()`.
- **Record/replay** is PANDA's own (`panda/src/rr/rr_log.c`, `panda_rr2.c`),
  which is what its plugins and `taint2` integrate with. An upstream-style
  `replay/` directory is also present and inherited.
- **`taint2`** works, is maintained, and takes its LLVM-14 toolchain seriously
  enough that it was being fixed for Ubuntu 24 as recently as 2025-11.

## What has to be built

### 1. TPM device support — blocks all of T1

`hw/tpm/` contains `tpm_passthrough.c`, `tpm_tis.c`, `tpm_util.c`. It does not
contain `tpm_emulator.c` (upstream 2.11) or `tpm_crb.c` (2.12). Windows wants
CRB; swtpm needs the emulator backend.

This is not a file copy. The backend API changed underneath:

```
2.9.1     void tpm_backend_deliver_request(TPMBackend *s);
modern    void tpm_backend_deliver_request(TPMBackend *s, TPMBackendCmd *cmd);
```

The whole command-passing model became an explicit `TPMBackendCmd` object, and
`TPMBackend` became a QOM type along the way. So it is a backport across three
releases of API churn, not a port of two files.

### 2. TPM record/replay journalling — the T1 thesis

`0001-tpm-record-replay.patch` hooks upstream's `replay/`. On PANDA the
authoritative rr is PANDA's own, which is what taint and the plugins are built
against, so the journalling has to be rewritten against `rr_log`.

The *reasoning* ports unchanged and is the valuable part: hook at the single
path guest-issued commands take, run the command inline so completion lands at
a deterministic instruction count, and never consult swtpm on replay because
its state is not reproducible. PANDA's rr is designed for exactly this class of
nondeterministic input, so this may well be easier there than it was upstream.

### 3. SVM and nested paging in TCG — blocks all of T2

This is the large one.

```
target/i386/cpu.c:  #define TCG_SVM_FEATURES 0
```

Zero SVM features are advertised under TCG. And there is no nested paging:
`nested_cr3` exists only as a VMCB struct field in `svm.h`; there is no
`MMU_NESTED_IDX`, no `nested_pg_mode`, no two-stage walk.

For scale, the files that hold this in modern QEMU against their 2.9.1
counterparts:

| | 2.9.1 | modern |
|---|---:|---:|
| `svm_helper.c` | 775 | 1060 |
| `excp_helper.c` | 138 | 738 |

The `excp_helper` gap is the point: that is where the two-stage nested walk
lives now, and 2.9.1 does not even do its ordinary page walk there. The modern
`mmu_translate`/`TranslateParams` design does not exist to graft onto.

So T2 there is **writing nested paging into a 2017 softmmu**, not fixing bugs in
an existing one. We have no prior art for that in this codebase, which makes it
the highest-risk item in the plan.

### 4. Everything from this session, re-derived

VME (two independent gates), `nRIP` for every helper-raised intercept, the BQL
assertion on CR8 writes, guest `EFER.SVME` on `#VMEXIT`, SMM outside nested
translation, `tlb_ctl` flush scopes, PCID, tsc-deadline, XSAVEC, OSVW/TOPOEXT/
FXSR_OPT, the CPUID and platform-identity defaults, icount cost weights.

The code does not transfer. **The knowledge does, completely** — we now know
exactly which of these Windows and Hyper-V demand, in what order they are
demanded, and what each failure looks like. That is most of what the work cost
the first time.

### 5. A credible AMD CPU model

2.9.1 tops out at `Opteron_G5` (Bulldozer, 2012). There is no `EPYC`. Since the
platform's whole purpose is to present as plausible modern hardware, a 2012
Opteron is itself a fingerprint, so an EPYC model has to be added.

## Sequencing

The order that pays out earliest, and de-risks the expensive part:

1. **Stand PANDA up as-is and run `taint2` against a Stratum-A target** — the
   userland Vanguard components, which need no TPM and no guest hypervisor.
   Zero platform work. This tests the actual premise of the move: that taint
   answers the devirtualisation questions better than the alternatives.
2. **TPM backport + journalling** (items 1–2). Unlocks T1: measured boot,
   Secure Boot, replayable PCRs.
3. **SVM + nested paging** (items 3–5). Unlocks T2.

Step 1 is worth doing first regardless of confidence, because it is cheap and
because it is the only step that tests the premise rather than assuming it. If
taint does not deliver on devirtualisation, that is far better learned before
step 3 than after.

## What happens to the current tree

Nothing is thrown away. The modern-QEMU work keeps running while the port
proceeds, and it holds the six upstream QEMU bugs that should be offered
upstream regardless of substrate (`pan-veo` and the SVM fixes). It is also the
only place T1 currently works, so it remains the reference for what "correct"
looks like while the same behaviour is rebuilt on PANDA.
