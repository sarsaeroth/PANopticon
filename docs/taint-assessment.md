---
date: 2026-08-21
status: recommendation
question: how much of a lift is PANDA, and what would taint actually buy us
---

# Taint tracking: what it buys, and what it costs

## What taint would actually get us

Ranked by how much it beats the cheaper alternative, because for two of the
three the cheaper alternative is fine.

**Devirtualisation — high value, no good substitute.** In a VMProtect-style
interpreter the questions are "which native register holds the virtual PC" and
"which handler touches which virtual register". Both are dataflow questions.
Label the bytecode stream, run, and see which values derive from it: the vPC
falls out as the value that indexes it, and handlers cluster by which vRegs they
read and write. This is exactly PLAN.md Phase 2's `vmp_dispatcher_detect`,
`vm_pc_recover` and `vmp_handler_cluster`, and it is the part with no cheap
approximation.

**IOCTL attack surface — high value.** Label a usermode `DeviceIoControl`
buffer and see where it reaches inside the driver. This is the classic
vulnerability-hunting use and it maps directly onto Track A in the vault.

**Unpacking — moderate value, cheaper alternatives exist.** Labelling the
encrypted section and watching what becomes tainted does identify the decrypted
regions and the routine that produced them. But W→X transition detection and
windowed entropy deltas answer nearly the same question for far less
machinery — and those are already scoped as `pan-2jl` and `pan-tnm`.

So taint is worth having, and the reason is devirtualisation.

## What porting PANDA's taint would cost

Measured, not guessed:

| component | size | problem |
|---|---:|---|
| `panda/plugins/taint2` | ~13.9k LOC (incl. tests) | written against PANDA's `panda_cb_*` API, which upstream does not have |
| `panda/llvm/tcg-llvm.cpp` + header | ~2.0k LOC | **modern QEMU has no LLVM lifter at all** |
| LLVM itself | pinned to LLVM 14 | a version dependency to carry forever |

PANDA's taint does not instrument TCG directly. It lifts TCG ops to LLVM IR and
instruments *that*. So the port is not "move 14k lines"; it is:

1. Rewrite the TCG→LLVM lifter against modern TCG internals, which have changed
   substantially since 2.9 — the translator loop, `TCGOp` layout, memop
   encoding, `TCGv` typing.
2. Port taint2 onto it.
3. Supply a PANDA-style callback API, because QEMU's plugin API deliberately
   does **not** expose TCG-op-level dataflow — which is precisely what taint
   needs. So an in-tree instrumentation layer has to exist anyway.
4. Then keep the lifter tracking upstream TCG, indefinitely.

And going to PANDA rather than porting from it does not avoid this: `VERSION`
is `2.9.1` and `hw/tpm/` has no `tpm_crb.c` or `tpm_emulator.c`, so both
problems in `docs/what-this-is.md` would have to be solved a second time on a
base from April 2017.

This is larger than everything done in the project so far, and it buys a
maintenance obligation.

## What PANDA's activity actually looks like — a correction

An earlier version of this argument leaned on PANDA being effectively
abandoned. That was wrong, and it was wrong for an embarrassing reason: the
claim came from a `--depth=1` shallow clone, which contains exactly one commit
by construction. Deepened, `origin/dev` has 214 commits in 2023, 150 in 2024,
77 in 2025 and 7 so far in 2026, with a 56-commit burst across 2025-10/11.

Reading those commits, the work is Ubuntu 24 packaging, LLVM-14 pinning, CI,
PyPanda docs, a `syscalls2` null check, `pri_taint` fixes, RR snapshots via
PyPanda. Plugin-and-packaging maintenance on a frozen QEMU base.

This cuts both ways and both should be said:

- **For staying put:** a project maintained this consistently that has still
  not moved off a 2017 base in nine years is signalling that a rebase is not
  coming. Waiting for one is not a plan.
- **For the PANDA route:** `taint2` is *alive* — it took bug fixes as recently
  as November 2025, and the LLVM-14 toolchain is being actively kept working on
  Ubuntu 24. Adopting it means adopting a maintained stack, not resurrecting an
  abandoned one. That is materially better than the earlier framing implied,
  and it is the strongest argument against the recommendation below.

## The alternative: taint offline, over a deterministic replay

Determinism changes the shape of this problem, and it is the one asset we have
that neither Proxmox nor stock QEMU offers.

Because a replay is exactly reproducible, taint does not have to run *inside*
the emulator. It can run offline over a trace:

1. **Find the window cheaply.** W→X detection or entropy deltas identify when
   the interesting code exists — seconds of guest time out of a whole boot.
2. **Re-replay and trace only that window.** QEMU's plugin API (`CONFIG_PLUGIN`
   is enabled in our build) gives per-instruction callbacks, memory callbacks
   with both virtual and physical addresses, register reads and guest memory
   reads. That is enough to emit instructions plus memory and register effects.
   It is a `dlopen`'d `.so` — no QEMU patch, no rebuild per analysis.
3. **Run taint offline on the trace.** This does not mean writing a taint
   engine: Triton already implements x86-64 semantics with taint and symbolic
   execution, and driving it from a concrete trace is a well-trodden path.

The tradeoff is honest: trace volume is large, and offline taint is slower per
instruction than in-emulator taint. Both are bounded by windowing, which is only
sound *because* replay is deterministic — you can spend a cheap pass finding the
window and an expensive pass on it, and know both passes saw the same execution.

## Recommendation

Do not port PANDA. Build the trace producer on the plugin API and take taint
offline.

It keeps both differentiators intact, requires no QEMU changes, carries no LLVM
dependency, and gets devirtualisation-grade dataflow. The cost is a plugin and a
trace schema rather than a lifter and a permanent porting burden.

The case against, stated fairly: in-emulator taint is faster, and PANDA's
`taint2` is a mature implementation with years of use behind it, whereas this
route makes us responsible for a trace schema and for whatever Triton does not
model. If devirtualisation turns out to need taint on the *whole* execution
rather than a window, this recommendation should be revisited.
