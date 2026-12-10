---
date: 2026-08-21
status: plan
supersedes: the "port T1/T2 onto PANDA's QEMU 2.9.1" framing in docs/panda-port-scope.md
---

# Forward-port PANDA's taint onto our QEMU, not our platform onto PANDA's

## The correction

The earlier plan moved our work backwards: re-derive T1/T2 on PANDA's QEMU
2.9.1, because that is where taint2 lives. That framing treated "re-deriving on
a 9-year-old QEMU" as a fixed cost rather than as a choice of direction.

Both directions are a port. Only one leaves us on a maintained base, keeps the
fifteen patches we already have, and produces something upstreamable.

**Direction: bring PANDA's instrumentation forward to `vendor/qemu` (10.2.0).**

## What this deletes

Four of the five open port issues exist only because of the backwards framing:

| issue | fate |
|---|---|
| `pan-ty7.2` backport `tpm_emulator.c`/`tpm_crb.c` to 2.9.1 | **unnecessary** — our tree already has them |
| `pan-ty7.3` journal TPM into PANDA's `rr_log` | **unnecessary** — QEMU 10.2 ships `replay/`, and `0001-tpm-record-replay.patch` already journals into it |
| `pan-ty7.4` implement SVM advertisement and NPT in PANDA's TCG | **unnecessary** — patches 0003/0007/0009/0010/0014 already do this |
| `pan-ty7.5` re-derive the T2 CPU and SVM fixes on PANDA | **unnecessary** — they stay where they are |

That is the argument in one line: forward-porting removes work rather than
adding it. The backwards port would have re-implemented, on a 2017 codebase,
everything T1 and T2 already established.

`pan-ty7.6` (LLVM opaque pointers) stops being deferred and becomes the centre
of the job.

## What we do NOT need from PANDA

**Record/replay.** PANDA's `rr_log.c` predates QEMU's own. Our tree has
`replay/replay-{net,input,char,audio,random,events}.c` and we are already
journalling TPM traffic into it. Upstream's issue #570 flagged "likely need to
disable MTTCG to avoid significantly changing the record/replay model" as a
blocker; for us it is not one, since deterministic replay already requires
single-threaded TCG and that is how the lab runs.

**Most plugins.** We need taint2. `osi` is 661 lines and optional. The rest can
follow if ever wanted.

## What we do need, with sizes

| component | lines | difficulty |
|---|---|---|
| `panda/llvm/tcg-llvm.cpp` — the TCG→LLVM lifter | 1,628 | **hard.** Handles ~140 TCG opcodes/conditions against a TCG IR that changed substantially between 2.9 and 10.2, and an LLVM API that changed more |
| `panda/plugins/taint2` | 13,707 | **moderate.** Operates on the LLVM IR the lifter emits, so it is insulated from the QEMU version — but not from LLVM API churn |
| callback subset in `panda/src` | 7,079 total, we need a fraction | moderate — only the callbacks taint2 actually consumes |
| pypanda | 29,773 | **optional.** Our scripts use it; a thinner binding would do |

## Integration surface into QEMU core

Small, which is the good news. PANDA touches core for LLVM in five places:

```
translate-all.c      lift TCG -> LLVM after generation (3 hooks)
cpu-exec.c           execution-mode switch
vl.c                 option parsing
softmmu_template.h   memory access instrumentation
include/exec/exec-all.h
```

Every one of these has moved or dissolved by 10.2: `translate-all.c` is now
`accel/tcg/translate-all.c` and heavily reorganised, `cpu-exec.c` is
`accel/tcg/cpu-exec.c`, `vl.c` is `system/vl.c`, and **`softmmu_template.h` no
longer exists** — memory access went through several rewrites and now lives in
`accel/tcg/cputlb.c` and the ldst helpers. The memory-instrumentation hook is
therefore a rewrite, not a rebase.

## The execution model, and the real risk

`panda_enable_llvm()` sets both `generate_llvm` and `execute_llvm`. When taint is
on, PANDA **executes the lifted LLVM through the JIT instead of running TCG** —
that is where the ~100x slowdown comes from, and it means this is not something
QEMU's plugin API can host. QEMU's TCG plugins observe; they cannot replace
execution or rewrite ops. So this must be an in-tree patch.

The concentrated risk is the lifter. If `tcg-llvm.cpp` against QEMU 10.2's TCG
plus a modern LLVM turns out to be a rewrite rather than a port, the fallback is
to drop LLVM entirely and propagate taint directly on TCG ops — roughly 50 ops,
helper calls emitted per op, no LLVM dependency and no opaque-pointer problem
ever again. That discards taint2's 13.7k lines of tested propagation rules, so
it is a fallback and not a preference, but it should be named now rather than
discovered at the point of pain.

## Status

**Scaffolding is up, and T1+T2 run on it.** `vendor/qemu` branch
`panopticon/panda`, on top of `panopticon/t1-t2` (the fifteen patches committed
rather than left as a working tree, which is what they were).

| | state |
|---|---|
| plugin registry, callback lists, dispatch | done, 42 `panda_*` symbols linked |
| core hooks (block exec, invalidate_opt, cpu exec enter/exit) | done |
| `-panda` option, deferred load after machine init, unload at cleanup | done |
| **T2 regression** | `tools/svmtest` → `RESULT PASS`, both with and without instrumentation live |
| **T1 TPM journalling** | verified in the recording (see below) |
| TCG→LLVM lifter (`pan-ty7.7`) | not started |

Proven end to end with `panda/plugins/blockcount` over a SeaBIOS boot:

```
blocks=23942384 ctx_blocks=23942384 cpu_exec_enters=6886 context_ok=yes
```

Both dispatch arities fire, counts agree exactly, and the registered context
pointer round-trips. Re-run during the SVM test, `RESULT PASS` still holds with
22,592 blocks instrumented — the scaffolding does not perturb T2 semantics.

T1 was verified by reading the recording rather than by a replay round trip.
`replay_tpm_read_save` writes an event byte, a big-endian dword length, the
response bytes and a trailing `selftest_done` byte; the journal from an OVMF
boot contains exactly that:

```
off=0x1d0f1 event=0x1c len=10 resp=80010000000a00000000 selftest_done=0
```

`80 01 00 00 00 0a 00 00 00 00` is a TPM2_Startup success response, and `0x1c`
is `EVENT_TPM_READ`: `EVENT_ASYNC`=3 with `REPLAY_ASYNC_COUNT`=7 puts
`EVENT_SHUTDOWN` at 10, `EVENT_SHUTDOWN_LAST` at 21 with
`SHUTDOWN_CAUSE__MAX`=11, `EVENT_CHAR_WRITE` at 22, and `EVENT_TPM_READ` at 28.

### What is not verified, and why

A full record→replay round trip. QEMU writes the replay version header *last*,
seeking back to offset 0 in `replay_finish()`, so a journal is only valid after
a clean shutdown. Every workload to hand either never terminates (OVMF with no
boot device) or cannot run under the T1 harness (`svmtest` is multiboot, the
harness is UEFI pflash). Forced termination leaves the header zeroed and replay
rejects the log with "invalid input log file version".

QMP is also unresponsive during record mode, which is the obvious way to end a
recording cleanly. **This is pre-existing, not a scaffolding regression**: it
reproduces identically on `harness/panopticon-vmm` as it was then (kept as `harness/state/panopticon-vmm-2026-08-21`), the pre-scaffolding binary,
and QMP answers normally on the scaffolded binary when record mode is off.
Tracked separately.

## Order

1. **Stand up the lifter alone.** `generate_llvm` only, no taint, no execution
   change. Success is: lift every TB of a Windows boot to LLVM without crashing,
   with TCG still executing. This isolates the hard part and yields a testable
   artifact before anything depends on it.
2. **Execution mode.** `execute_llvm` — run the lifted IR and get identical
   results to TCG. `tools/vmtest` is the oracle here: every target prints
   `result=0x59d4c3ff`, so divergence is visible rather than subtle.
3. **taint2 on top**, validated against the channel inventory in
   `tools/vmtest/launder.c`, whose answers we already know from stock PANDA.
4. **Bindings** last, thin, only what `tools/taintlab/*.py` actually calls.

Step 3 is the reason the vmtest and launder work was worth doing: it is a
regression suite for the port with known-correct answers, not just a set of
findings.
