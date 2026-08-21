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

## The adversarial test: an opponent who knows about taint

Tigress 3.3.3 is in place and the hardened target builds:

```
tigress --Transform=InitImplicitFlow --Functions=main \
        --Transform=AntiTaintAnalysis --Functions=compute \
          --AntiTaintAnalysisKinds=vars \
          --LocalVariables='compute:r0,r1,r2,acc' \
          --AntiTaintAnalysisImplicitFlow='(single counter_int)' \
        --Transform=Virtualize --Functions=compute
```

1885 lines against 1199 for `Virtualize` alone, and it still computes
`0x59d4c3ff`.

**Those extra lines are not what they look like.** 682 of the 686 are the
bytecode array (298 lines to 980; 178 bytes to 2514). Both files contain exactly
one loop — the VM dispatch loop — and `AntiTaintAnalysis`/`InitImplicitFlow`
appear in the emitted C only inside a JSON metadata header. `Virtualize` ran
after `AntiTaintAnalysis` and swallowed the implicit-flow machinery into
bytecode, so it is present as *data interpreted by the VM*, not as C.

It is still locatable, because the payload's constants survive as 4-byte
immediates that occur exactly once each:

| | `v333` (Virtualize only) | `at_pc` (hardened) |
|---|---|---|
| `r0=7` at offset | 1 | 6 |
| `r1=5` at offset | 13 | 310 |
| `r2=10` at offset | 25 | 614 |

Twelve bytes between protected assignments in the control against ~304 in the
hardened build. That gap is the machinery, and it confirms the transform landed
on the variables it was pointed at.

**What AntiTaintAnalysis does** is convert data flow into control flow: copy a
variable by counting up to its value, or bit by bit through if-statements, in a
loop, unrolled, or via a signal handler. Semantically `y == x`, with no data
dependency for taint to follow. The available primitives go further than that —
`file_cache_time`, `mem_cache_time`, `jit_time`, `branchPrediction_time` move a
value through microarchitectural side channels.

**An earlier measurement against it was wrong, and is not reported as a result.**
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

### The two experiments that do test it

Given the transform targets `r0,r1,r2,acc`, the question it bears on is whether
taint can still follow the **payload's data** — the values those variables carry
through the virtual registers — not whether the vPC is findable. Both were run.

**E1 — measure what the transform actually protects.** Label the payload's
constants (7, 5, 10) where they sit in the bytecode, and ask a binary question:
does `compute`'s **return value** still carry the label? In a plain virtualised
build it must — the result is computed from those constants by ordinary
arithmetic. If the counting-copy implicit flow works, the hardened build computes
the same number with no data dependency on them, and the label is gone.

Label *only those twelve bytes*, not the whole array. The first pass labelled
everything and had to be discarded; the reasoning is under the E1 result below,
and it is the more useful half of the experiment. `taint_result.py` keeps both
modes so the difference stays visible.

Asking it as a yes/no about the returned value is deliberate. It sidesteps the
confound that voided the earlier comparison: `v333` and `at_pc` have different
bytecode sizes and handler counts, which changes *how many* dispatches a fixed
sample covers, but cannot change *whether* a data dependency exists.

**The internal control matters more than the result.** An untainted result has
two explanations — the transform worked, or the label never took. So each run
also samples taint at its own dispatch block. The fetched opcode is loaded
straight out of labelled memory, so it is tainted by construction anywhere
labelling succeeded. Untainted result *plus* tainted dispatch site is a real
finding; untainted everywhere is a broken run reported as inconclusive.

Script: `tools/taintlab/taint_result.py`.

**E2 — harden the counter itself**, so the vPC result below is the thing under
attack. Naming a Tigress-generated variable is what failed, so this is done in
`vm.c`, where `VPC_GET`/`VPC_SET` are the only paths to the counter. The
`VM_ANTITAINT` variant routes every store through `implicit_copy()`:

```c
static inline uint32_t implicit_copy(uint32_t v)
{
    volatile uint32_t out = 0, i = 0;
    while (i < v) { out = out + 1; i = i + 1; }
    return out;
}
```

`out == v`, reached by counting. `volatile` on both locals because `while (i<v)
{out++;i++;}` is exactly what a compiler folds back to `out = v`, which would
quietly restore the data dependency and make the experiment a no-op. The
generated code was checked rather than assumed, and the JNZ-taken handler — the
one that gives the vPC its bytecode dependence in the first place — comes out as:

```
401be9:  movl $0x0,-0x40(%rsp)        ; out = 0
401bf1:  mov  0x2(%rdi,%rdx,1),%edx   ; target = *(u32*)&prog[pc+2]   <- labelled load
401c20:  add  $0x1,%eax               ; out++                         <- no data from target
401c3a:  cmp  %edx,%eax               ; loop bound only
401c3c:  jb   401c20
```

The one load from labelled memory reaches the counter only as a loop bound. That
is the whole attack, and it is the same idiom Tigress calls `counter_int`.

Run as `taint_vpc.py vm_antitaint`, against `vm_hard_sym` as the paired control —
identical source, identical flags, the counting copy the only difference. (Both
are now Makefile targets, so the addresses the script hardcodes come from a
reproducible build rather than an ad-hoc one.)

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

## Result: Tigress's AntiTaintAnalysis works, and the first measurement of it was wrong

**E1, with only the payload's constants labelled:**

| | `v333` (Virtualize only) | `at_pc` (AntiTaintAnalysis + Virtualize) |
|---|---|---|
| bytes labelled | 12 | 12 |
| returned value | `0x59d4c3ff` | `0x59d4c3ff` |
| **result tainted** | **YES** | **NO** |
| dispatches tainted (of 40) | 19 | 4 |

Both compute the right answer. The control carries the label from the constants
all the way to the return value; the hardened build does not. The transform does
what it claims.

**The run before it said the opposite, and reporting it would have been wrong.**
Labelling all 2514 bytes gave `at_pc` a tainted result and a 40/40 tainted
dispatch count — which reads as "the transform failed." It isn't a finding.
Labelling the whole array labels every opcode, immediate and jump target, so
essentially any value the VM produces inherits a label, and a tainted result
cannot distinguish "the payload's data flowed here" from "the interpreter's own
machinery did." That measurement can confirm a transform worked; it can never
show one failed.

Labelling only the 12 constant bytes fixes it, and the dispatch counts show the
fix working: 39/40 down to 19/40 in the control, so the label now tracks the
payload's data rather than the VM. In that mode the dispatch site is no longer a
validity check — the opcodes are unlabelled, so an untainted dispatch is expected
— and `v333` becomes the control instead. `taint_result.py` takes the mode as an
argument and its verdict logic is mode-aware, so the weaker measurement cannot
silently be reported as the stronger one.

This is the second time on this target that a measurement which happened to
confirm the expected story turned out to be an artifact. The pattern worth
keeping: an experiment that can only produce evidence in one direction is not an
experiment.

## Result: implicit flow defeats the vPC signal

**E2 is a clean negative for the result above.** `vm_antitaint` is `vm_hard` with
`implicit_copy()` on the counter store — about six lines — and the signal is gone.

| dispatch | `vm_hard` slot | `vm_antitaint` slot |
|---|---|---|
| #1–#7 | untainted | untainted |
| #8 — first virtual branch target | **tainted** | untainted |
| #9–#24 | tainted | untainted |

Same program, same slot trajectory (`0x6, 0xc, 0x12, 0x16, 0x1a, 0x1c, 0x1e,
0x12…`), so the two runs execute identically; `%rdx` simply never becomes
tainted. The internal control holds — `RCX` and `R9` stay tainted across all 24
dispatches, so all 37 labels took and propagation was live.

This is not a missing flag. `taint2` exposes `no_tp`, `detaint_cb0`, `max_tcn`
and nothing for implicit flow; its "control bits" warnings concern bitwise
controllability, not control flow. It is a data-flow tracker by construction, and
counting-copy is built to be invisible to exactly that.

So the earlier result should be read narrowly. Taint finds an obfuscated vPC that
structural analysis misses — that holds, and it is the useful workflow result.
It is **not** evidence that taint is robust against an opponent who has read the
taint literature. Tigress ships this idiom as `counter_int` because it is cheap.

### But the information does not leave — it changes form

The counting loop's trip count is still decided by labelled data. Watching the
loop body of the JNZ-taken handler (`0x401c20`), where `%rdx` holds the branch
target loaded from bytecode at `0x401bf1`:

```
branch-watch @0x401c20 hit #1: RDX=0x12 tainted=YES
branch-watch @0x401c20 hit #2: RDX=0x12 tainted=YES
```

`%rdx` is tainted, and its value is `0x12` — the JNZ target, which is exactly the
vPC value the transform was hiding. The label never reaches the destination, but
the source stays labelled and still controls the branch, and the tainted value
*is* the answer.

That is the counter-move, and PANDA already ships it: `tainted_branch` records
branches decided by tainted data. Implicit flow moves the signal from dataflow
into control flow; it does not destroy it. Whether that holds when the copy is
done through a cache-timing or JIT primitive rather than a counter is a separate
question and is not tested here.

## What taint has to demonstrate

Given the baseline above, finding the dispatcher proves nothing. To justify the
substrate move, taint should:

1. ~~**Identify the vPC in `vm_hard`**, where the structural rule fails.~~ Done,
   and then defeated by six lines of counting-copy. Data-flow taint alone is not
   enough for this.
2. **Recover the vPC through `tainted_branch`**, not through propagation. The
   branch-watch above shows the tainted value controlling the loop *is* the
   answer, so the signal is there; turning that into a rule that finds it unaided
   is the open work.
3. **Cluster handlers by the virtual registers they read and write** — a
   dataflow question with no structural analogue, and the one that scales to
   real targets. Untouched by implicit flow on the counter, so this is now the
   more promising line.
4. Do all of it without being told the answer.

The adversarial results move the target. An opponent who hardens the counter
costs us the vPC signal cheaply, but they have to harden *every* value we might
label; the branch-side signal survives a counter copy, and handler clustering
never depended on the counter at all.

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
