# vmtest — a virtualised program with known ground truth

**These are workflow-prototyping targets, not benchmarks.**

Their job is to let the tooling be built and debugged against known answers:
can we label the bytecode, does taint propagate where it should, can we read the
output and check it against ground truth we already hold. That is what makes
them useful, and it is independent of how hard they are.

They are explicitly *not* an adversary. Tigress at defaults and a 200-line
hand-written interpreter say nothing about VMProtect on `vgk.sys`, which has
MBA-mangled handlers, encrypted bytecode and a rotating counter. Prototype here,
then apply to the real thing.

All three variants compute the same value, `result=0x59d4c3ff`, so a wrong
devirtualisation produces a wrong number rather than a plausible-looking one.

## Ground truth

| | |
|---|---|
| virtual PC | `vpc` in `run()` — the value indexing `prog[]` |
| bytecode | `prog[]`, the argument to `run()`; this is what gets tainted |
| virtual registers | `vreg[8]` |
| handlers | `OP_HALT/LDI/MOV/ADD/MUL/XOR/JNZ/DEC/OUT/NOP` |
| payload | `r0=7, r1=5, r2=10; do { r0 = r0*r1 ^ r2; out r0; r2-- } while (r2)` |

## Variants

| binary | dispatch | vPC representation |
|---|---|---|
| `vm_switch` | `switch`, compiled to a jump table | plain register (`%rbx`) |
| `vm_indirect` | computed goto | plain register (`%rbx`) |
| `vm_hard` | jump table, inlined and stripped | obfuscated in memory, decoded per fetch |

## Baseline: what structural analysis alone already finds

Measured, before any taint has been run. This matters because it sets the bar
taint has to clear, and it turned out to be higher than expected.

**The dispatcher is found trivially, in every variant.** Counting inbound jump
targets inside `run()`, the dispatch hub dominates:

| binary | hub in-degree | next highest |
|---|---:|---:|
| `vm_switch` | 9 | 2 |
| `vm_indirect` | 9 | 3 |
| `vm_hard` | 10 | 2 |

That is PLAN.md's `vmp_dispatcher_detect` heuristic working with no dataflow at
all, and it is robust to obfuscating the vPC. **Taint should not be credited
for finding the dispatcher.**

**The vPC is also found structurally — in the easy variants.** In `vm_switch`
and `vm_indirect` it is `%rbx`, identifiable by a mechanical rule: the register
that indexes the memory operand feeding the dispatch, is bounds-checked against
the length, and is advanced by different constants in different handlers.

```
movzbl 0x0(%rbp,%rbx,1),%eax     ; op = prog[vpc]
movslq (%r12,%rax,4),%rax
notrack jmp *%rax                 ; dispatch
```

**`vm_hard` is where that rule breaks.** The counter is held obfuscated in a
stack slot and decoded on every fetch, so there is no induction variable to
find:

```
mov    -0x2c(%rsp),%eax
xor    $0x5bf03a91,%eax
lea    -0x1234(%rax),%edx
cmpb   $0x9,(%rdi,%rdx,1)          ; bounds check on the decoded value
```

A weaker structural signal survives — "a value XOR'd with a constant and then
used as an index" is still a pattern — and a real protector would bury even that
under mixed boolean-arithmetic. But the simple rule fails here, which is the
point: the comparison is only meaningful against a target that defeats the
cheap method.

## Second target: Tigress

`payload.c` is the same computation written plainly, virtualised by Tigress 3.0
(`--Transform=Virtualize --Functions=compute`). It produces the same
`0x59d4c3ff`, so the whole set cross-checks: if the hand-written bytecode did
not mean what we thought, the numbers would disagree.

Tigress's VM is structurally **more realistic** than the hand-rolled one, which
is why it is worth having:

| | hand-rolled `vm_*` | Tigress |
|---|---|---|
| vPC | integer index into an array | `unsigned char *` **pointer**, `++`-advanced |
| machine | register (`vreg[8]`) | **stack** (`STA_0`, `STA_1`) — as VMProtect is |
| bounds | `vpc < len` check | `while (1)`, no bound |

Ground truth from the generated source: vPC is `_1_compute_$pc[0]`, stack
pointer `_1_compute_$sp[0]`, locals `_1_compute_$locals[16]`, handlers named by
operation.

Two practical notes. Tigress 3.0's CIL frontend cannot parse modern glibc
headers — it trips over `__attribute__((__malloc__(fclose,1)))` in `stdio.h` —
so `payload.c` declares `printf` by hand and includes nothing. And the binaries
were checked for constant folding: `compute()` takes no input and returns a
constant, so GCC could legitimately have evaluated the whole interpreter at
compile time and produced a right answer that proves nothing. It did not —
there is no `0x59d4c3ff` immediate in the binary and `compute()` retains 115
instructions with a live `notrack jmp *%rsi`.

### The baseline holds against Tigress too

| target | hub in-degree | next | vPC found structurally? |
|---|---:|---:|---|
| `vm_switch` | 9 | 2 | yes — `%rbx` |
| `vm_indirect` | 9 | 3 | yes — `%rbx` |
| `vm_hard` | 10 | 2 | **no** — obfuscated in a stack slot |
| `payload_virt` (Tigress) | 13 | 4 | yes — `%rdx`, advanced by `$0x1` ×8 and `$0x5` ×4 |

So against *undefended* virtualisation — including a real obfuscator's default
output — structural analysis finds the dispatcher and the vPC. The
"incremented by different constants in different handlers" signature survives
the switch from an index to a pointer.

**What this does and does not mean.** An earlier version of this document called
it "the central Phase 0 finding, unfavourable to the premise". That was wrong on
two counts and is retracted.

First, the "baseline" is a human reading disassembly while knowing the answer,
not a tool run blind. It was already caveated below, and then headlined anyway.

Second, and more basically: nobody claimed taint was needed for *undefended*
virtualisation. The premise in `docs/taint-assessment.md` concerns real
protected code. Tigress at defaults cannot adjudicate it in either direction.

What the measurement is actually good for is narrower and still worth having:
**dispatcher detection looks cheap and robust.** Hub in-degree separated the
dispatcher decisively in all four targets, including across index-vs-pointer and
register-vs-stack designs. If that holds up on real targets, `vmp_dispatcher_detect`
may not need dataflow at all — which is a useful thing to know when deciding
what to spend taint on.

## The adversarial test: set up, not yet correctly run

Tigress 3.3.3 is in place and the hardened target builds:

```
tigress --Transform=InitImplicitFlow --Functions=main \
        --Transform=AntiTaintAnalysis --Functions=compute \
          --AntiTaintAnalysisKinds=vars \
          --LocalVariables='compute:r0,r1,r2,acc' \
          --AntiTaintAnalysisImplicitFlow='(single counter_int)' \
        --Transform=Virtualize --Functions=compute
```

1885 lines against 1199 for `Virtualize` alone — 686 lines of real implicit-flow
machinery — and it still computes `0x59d4c3ff`.

**What AntiTaintAnalysis does** is convert data flow into control flow: copy a
variable by counting up to its value, or bit by bit through if-statements, in a
loop, unrolled, or via a signal handler. Semantically `y == x`, with no data
dependency for taint to follow. The available primitives go further than that —
`file_cache_time`, `mem_cache_time`, `jit_time`, `branchPrediction_time` move a
value through microarchitectural side channels.

**The measurement run against it was wrong, and is not reported as a result.**
The transform was applied to the source variables `r0,r1,r2,acc`, and what was
then measured was whether the *vPC* carries taint. The vPC's dependence on the
bytecode is created by `Virtualize`, afterwards, so the hardening has no reason
to touch it. The experiment could not have detected an effect.

The attempt to harden the vPC directly fails: `--LocalVariables='compute:_1_compute_$pc'`
is rejected with `NO-SUCH-LOCAL-VAR`, because Tigress's internal naming during
the pipeline differs from the emitted C. Hardening a Tigress-generated variable
needs a different approach than naming it.

A control run was also attempted and is not comparable: `v333` has 178 bytes of
bytecode and 13 handlers against the hardened target's 2514 and 29, so sampling
the first 24 dispatches covers a very different fraction of each execution.

### The experiment that would actually test it

Given the transform targets `r0,r1,r2,acc`, the question it bears on is whether
taint can still follow the **payload's data** — the values those variables carry
through the virtual registers — not whether the vPC is findable. Two ways to do
it properly:

1. **Measure what the transform actually protects.** Label the bytecode, run
   both `v333` and the hardened build, and compare taint on the *virtual
   register storage* rather than the counter. If implicit flow works, the
   computation's values should lose their labels in the hardened build.
2. **Harden the counter itself**, so the vPC signal is the thing under attack.
   That needs a way to name a Tigress-generated variable, or a hand-written
   target where we control the implicit flow directly — `vm.c` could grow a
   `VM_ANTITAINT` variant applying the counting-copy idiom to `vpc_state`.

Option 2 is the more direct test of the result reported below, and `vm.c` is
already structured for it: `VPC_GET`/`VPC_SET` are the only paths to the
counter, so an implicit-flow variant is a localised change.

## Result: taint finds the vPC where structure cannot

Run with `tools/taintlab/taint_vpc.py`. Method: label all 37 bytes of `program[]`,
run under `taint2`, and sample at the dispatch block.

The signal is not "the vPC is tainted" — it is *when* it becomes tainted. The
counter is an induction variable computed from itself, so mere iteration never
taints it. But a virtual branch takes its target **from the bytecode**, so after
the first `OP_JNZ` the counter is derived from labelled data and stays that way.
Untainted-then-tainted-at-the-first-virtual-branch is a dataflow property with no
structural analogue.

### `vm_switch` — plain register vPC

`%rbx` untainted for dispatches 1–4, tainted from #5 onward, thereafter cycling
`0x12 → 0x16 → 0x1a → 0x1c → 0x1e`. Those are exactly the loop-body offsets of
the bytecode: 18 (`OP_MUL`, the `JNZ` target), 22 (`XOR`), 26 (`OUT`), 28
(`DEC`), 30 (`JNZ`).

### `vm_hard` — obfuscated vPC, the case structure fails on

The counter lives at `-0x2c(%rsp)`, decoded per fetch by
`xor $0x5bf03a91` then `lea -0x1234`.

```
dispatch # 7  RCX,R9 tainted   slot[-0x2c]=0x5bf028c3 decodes->0x1e  tainted=no
dispatch # 8  RAX,RCX,RDX,R9   slot[-0x2c]=0x5bf028d7 decodes->0x12  tainted=YES
```

`%rdx` (the decoded counter) and the **stack slot itself** both become tainted at
dispatch #8 — the first execution of the virtual branch, #7 sitting at offset
`0x1e`, the `JNZ`, and #8 at its target `0x12`. Decoding the slot by hand
reproduces the loop trajectory exactly, confirming the interpretation.

**This is the thing the structural rule could not do.** There is no induction
variable here, only a memory slot being mangled; hub in-degree still finds the
dispatcher, and nothing structural finds the counter.

### What this does and does not establish

It establishes that **the workflow functions and the signal is real**: labelling
works, propagation behaves as theory predicts, and the readout is checkable
against ground truth.

It does **not** establish that taint scales to VMProtect. Two honest gaps:

- **The bytecode was labelled because we knew where it was.** On a real target,
  locating it is its own problem — though for a packer the encrypted section is a
  natural label source.
- **The stack slot was probed, not discovered.** `-0x2c(%rsp)` came from reading
  disassembly. A blind tool would enumerate tainted memory rather than check a
  known address. So this confirms the signal exists; it is not yet a demonstration
  of finding it unaided.

Closing that second gap — scan tainted memory instead of probing — is the natural
next step, and is what turns this from a confirmation into a tool.

## What taint has to demonstrate

Given the baseline above, finding the dispatcher proves nothing. To justify the
substrate move, taint should:

1. **Identify the vPC in `vm_hard`**, where the structural rule fails.
2. **Cluster handlers by the virtual registers they read and write** — a
   dataflow question with no structural analogue, and the one that scales to
   real targets.
3. Do both without being told the answer.

## Caveat on the baseline

The structural results above were obtained by reading disassembly *knowing the
answer*. The rules used are mechanical and would automate, but an unaided
heuristic run blind is not the same thing. Treat the baseline as "what a
competent structural tool would plausibly achieve", not as a measured tool
result — and if taint is close to it, build the automated version before
concluding either way.

## Build

```
make            # vm_switch, vm_indirect, vm_hard
./vm_hard       # result=0x59d4c3ff
```

Easy variants are `-O1 -fno-inline -g` deliberately, to stay legible. `vm_hard`
is `-O2`, inlined and stripped, so the vPC codec does not appear as a
conveniently-named call.
