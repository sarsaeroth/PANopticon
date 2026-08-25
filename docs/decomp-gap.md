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

Measured over the 12,394 executed blocks:

- **8.27 instructions per block on average**, but **26.9% are a single
  instruction** and 41% are one or two.
- **29.8% end in `jmp`**, 10.5% in `ret`, 6.8% in `call`.
- The return path is a chain: `... ; jmp 0x277243` → `add rsp,0x20 ; jmp` →
  `pop rbp ; jmp` → `ret`.

So a large share of what executes is *dispatch*, not computation. The real
control flow is buried under trampolines, and the blocks are scattered across
59.7 MB rather than laid out contiguously.

## The gap, in order of how much it blocks us

### 1. Control-flow reconstruction (the blocking one)

There is no CFG. `CFGFast` is not viable on a 68 MB obfuscated image, and even
if it were, 41% single- and two-instruction blocks chained by `jmp` would
produce a graph that is technically correct and unreadable. Before anything
else, trampoline chains have to collapse into real basic blocks, and dispersed
blocks have to be re-linked into functions.

Our slicing works *within* straight-line code. It has nothing to slice until
this exists.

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
