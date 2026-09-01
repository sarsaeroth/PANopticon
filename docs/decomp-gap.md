# From verified expressions to decompiled source: what is actually missing

The pipeline recovers MBA-obfuscated arithmetic to source-equivalent
expressions, verified against ground truth, at 99.1% on the Tigress corpus and
out to 2048 operations. That is not the same as decompiling `vgk`. This is an
honest inventory of the distance, grounded in what the trace now tells us about
the target.

## What we have

| capability | evidence |
|---|---|
| Ground-truth instruction boundaries for executed code | 12,394 block starts from `vgkwatch`; overlaps like the `0x42618d` carrier confirmed by the trace itself |
| Correct disassembly of that code | linear sweep agrees on 100.0% of 400k descent-reachable instructions; `recdesc` resolves the overlaps it does not |
| MBA simplification, verified | GAMBA + SiMBA behind a concrete/Z3 check; 0% silently wrong across 117 corpus cases |
| Straight-line region → source expression | `mix` recovered exactly; scales to 2048 ops with flat memory |
| Predicate → constant, with witness | `status` proved `(x & 0xf) == 5`; the vgk-shaped question |
| A bounded target | the refusal path is ~77 KB in 2,359 fragments, not 62 MB |

## What the target actually looks like

> **Corrected 2026-08-31.** Everything in this section was measured from the
> coverage *bitmap*, which gives block starts and no extents, so the decoder
> guessed where each block ended and gave up after 96 instructions. Re-measured
> against the execution-order trace, which carries the extents the CPU actually
> used, **the bitmap was seeing 28.6% of the instructions that ran**: 822,664 of
> them sat past the cap in 2,763 blocks whose true mean length is 393.7. The
> block-count picture below survives; the conclusion drawn from it does not.
> Both readings, and the reconciliation, are in `findings/2026-08-31.md`.

Measured over the 12,257 executed blocks, with traced extents:

- **94.0 instructions per block on average**, median **2**. The distribution is
  bimodal, not skewed: 35.9% of blocks are a single instruction, and 9.7% are
  exactly 512 — QEMU's translation-block cap, which they hit without meeting a
  single branch.
- **Dispatch is numerous and nearly empty.** Blocks of ≥100 instructions are
  22.3% of the count and hold **94.2% of the executed instructions**;
  one-instruction blocks are 35.9% of the count and hold **0.4%**.
- 25.8% end in `jmp`, 10.4% in `ret`, 11.4% in `call`, and 31.6% end on ordinary
  computation with no branch at all.
- The return path is still a chain: `... ; jmp 0x277243` → `add rsp,0x20 ; jmp`
  → `pop rbp ; jmp` → `ret`.

So counting blocks, most of what executes is dispatch. Counting *code*, almost
none of it is: the executed program is long straight-line runs of MBA-expanded
arithmetic, threaded together by trampolines that contribute an instruction
each. That is consistent with the measured branch density of 0.3–0.9% in
`.grfn1`, and it inverts the priority below — what needs slicing is mostly
straight-line already, which is the form the verified simplifier handles best.

## The gap, in order of how much it blocks us

### 1. Control-flow reconstruction (the blocking one)

There is no CFG. `CFGFast` is not viable on a 68 MB obfuscated image, and even
if it were, a graph of single- and two-instruction blocks chained by `jmp` is
technically correct and unreadable. Before anything else, trampoline chains have
to collapse into real basic blocks, and dispersed blocks have to be re-linked
into functions.

Our slicing works *within* straight-line code. It has nothing to slice until
this exists.

> **Done 2026-08-31, and smaller than it looked.** `cfg.py --blocks` builds the
> graph over traced extents and collapses it: **12,257 → 5,919 blocks, 51.7%
> fewer**, entirely by two semantics-preserving merges (3,031 direct `jmp`,
> 3,307 fallthrough). Adding the trace-justified merge of single-target indirect
> transfers buys only 282 more, because indirect targets are *shared* — the
> in-degree is above one, which is what a dispatcher looks like.
>
> The blocking part of this item is closed. The residual is item 2.

### 2. Indirect control flow

`jmp rax`, `call [rax]`, and the ROP-style `push <target> ; ret` dispatch seen at
`0x42617b` are unresolvable statically. The trace says which targets were taken
on *this* run; it does not give the relation. Recursive descent stops dead at
the first one — measured: 128 indirect jumps hit in a 400k-instruction descent.

### 3. Memory and the stack

The recovered expressions are over registers. Real code spills constantly —
`[rsp+0x160]`, `[rsp+0x228]` — and the epilogue alone restores nine registers
from the frame. Without stack modelling, a straight-line region cannot be turned
into a self-contained expression once it touches memory, which nearly all real
code does.

### 4. Loops

Path enumeration unrolls fixed-trip-count loops, which is why `t_loop` recovers.
A data-dependent loop explodes it. Real loops have to be recovered *as* loops,
which means identifying induction variables and back-edges — after (1).

### 5. Calls

6.8% of executed blocks end in `call`. Decompiled source needs callee identity
and signature. We have neither, and `MmGetSystemRoutineAddress` means some
callees are resolved at runtime and invisible statically.

### 6. Types, structures, names

Source has structs, enums, and meaningful names. We produce bitvector
expressions over `a0`, `v1`, `v2`. This is the largest gap in *appearance* and
the smallest in *consequence* — see below.

### 7. Coverage: we see one path, not the program

This is the one most easily forgotten. `.grfn1` is **0.0098% executed**. Every
result above describes the path taken on a run where `DriverEntry` refused.
Error handlers, alternate branches, and everything gated behind checks that
failed are simply absent. Decompiling "the driver" and decompiling "the refusal
path" are different problems, and we have only ever had data for the second.

## What this means for the stated goal

The goal is complete decompilation because it is the closest thing to source,
and source is what makes vulnerability research tractable. Worth separating what
VR actually needs:

**Needed:** correct control flow, resolved indirect targets, memory/data-flow
reasoning, and the ability to trace attacker-influenced input to a dangerous
operation. Items 1–3 and 7.

**Helpful but not required:** loop structure recovered as loops, callee
signatures, types, names. Items 4–6. A VR analyst can work with
`v17 = (v12 + 0x1234) * 7` and no name for `v12`, provided the control flow and
data flow around it are right.

That ordering says the next work is **control-flow reconstruction over
trace-anchored blocks**, not better simplification. The simplifier is ahead of
what can be fed to it.

## Concretely next

1. **Collapse trampolines.** Merge chains of `jmp`-terminated one- and
   two-instruction blocks into real basic blocks. Mechanical, measurable against
   the 12,394 executed starts, and it should collapse a large fraction of them.
2. **Build a CFG over executed blocks only**, using the trace for indirect edges
   rather than trying to resolve them statically.
3. **Group into functions** by `call`/`ret` pairing from the trace, giving
   `slice.py` something with boundaries to work on.
4. **Add stack-slot modelling** to the bridge so spilled values do not terminate
   a slice.

Only after those does the existing simplification and verification machinery
become the bottleneck again.

---

## Negative result: function recovery does not apply here

Grouping the 7,536 collapsed blocks into functions, using direct `call` targets
as entries and walking to `ret`:

| | |
|---|---:|
| function entries (direct call targets) | 948 |
| blocks assigned to a function | **1,525 (20.2%)** |
| blocks unassigned | 6,011 (79.8%) |
| median function size | **1 block** (p99 = 1) |
| functions with 2 or more blocks | 118 |

This is not a tuning problem. **The obfuscator has dismantled the call/ret
abstraction**, so the entities the method looks for are not present. Observed
directly at `0x42617b`:

```
lea rax, [rip + 8]
push qword ptr [rsp + 0x228]
ret
```

That `ret` is a computed jump — it returns to an address the code just pushed.
Any traversal that treats `ret` as a function boundary stops there, which is why
the median recovered "function" is a single block. Add 409 indirect jumps and 83
indirect calls with no static target and four fifths of the graph is
unreachable by this route.

### What this changes

Not much, once stated plainly: **slicing never needed functions.** `slice.py`
enumerates paths from an address to a terminal and reads off `(guard, value)`
pairs. It needs a *region*, and the region we care about is "the code that
computes this value", not "the function this belongs to".

The trace supplies exactly that. Execution order bounds a region far better than
a call graph does on code where `call` and `ret` are not calls and returns.

So the next step is **execution-order slicing**: take the sequence of executed
blocks, window backwards from the point of interest, and slice that window. It
needs block execution order, which the coverage bitmap deliberately discards.
The patched plugin now writes `vgkwatch-blocks.txt` — start and size, appended
in execution order — which supplies both the ordering this needs and the block
extents that resolve the 2,806 ambiguous `no_terminator` blocks.

One run produces both. Function recovery is abandoned, not deferred.
