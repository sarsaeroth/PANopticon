# `.grfn1` uses overlapping instructions, systematically

The first application of the pipeline to real Vanguard code rather than a
Tigress surrogate.

## One verified instance

The epilogue traced dynamically at RVA `0x42618d` reads, under a linear sweep:

```
49 c7 c0 eb 1a 76 5c    mov  r8, 0x5c761aeb
4c 85 c5                test rbp, r8
71 f7                   jno  0x140426190
```

`test` always clears OF, so the `jno` is **unconditional**. It targets
`0x426190`, which is three bytes inside the `mov` — landing on the immediate's
own bytes:

```
0x426190:  eb 1a    jmp 0x1404261ac
```

The constant `0x5c761aeb` is a **carrier**. Its little-endian encoding is
`eb 1a 76 5c`, and `eb 1a` is a real `jmp +0x1a`. The destination `0x4261ac` is
exactly the function epilogue we had already reached by tracing — static and
dynamic agree once the overlap is resolved.

This is `eb ff` hidden inside an immediate: the value was chosen so its bytes
decode to the jump the code actually takes.

## How common, and how confident

Resumable linear sweep over a 2 MB sample of `.grfn1`: 517,148 instructions
decoded, 17,339 undecodable bytes skipped, and **18,586 conditional jumps whose
target is not an instruction boundary** — about 9,293 per MB, which over 60 MB
extrapolates to roughly 557,000 sites.

**That is a candidate count, not a verified one.** In obfuscated code a linear
sweep is itself misaligned, so "the target is not a boundary" partly measures
the sweep being wrong rather than a genuine overlap. Exactly one site — the
anchor above — has been verified end to end by decoding both streams and
checking the flag semantics.

An earlier reading of this data claimed a single uniform template applied half a
million times. That was wrong, generalised from four examples that happened to
share a -7 displacement. The family is diverse:

| axis | distribution (2 MB sample) |
|---|---|
| conditional | `jno` 1,968 · `jo` 1,548 · `jb` 1,514 · `je` 1,413 · `jg` 1,165 |
| displacement | `+1` 1,427 · `-7` 662 · `+38` 375 · `-22` 367 · `-113` 257 |
| preceding | `push` 2,173 · `pop` 1,707 · `call` 1,431 · `pcmpestri` 1,091 · `mov` 1,032 |
| hidden payload | `add` 3,401 · `push` 2,101 · `mov` 1,657 · `call` 996 · `jmp` 995 |

`+1` is the classic jump-into-own-second-byte. `pcmpestri` as a flag-setter
appears 1,091 times, matching the "dead `pcmpestri`" already noted in the
epilogue — it is a deliberate opaque-predicate primitive, not stray SSE.

## Why this argues for the trace, not a rewriter

Diversity defeats pattern matching. There is no small set of templates to
rewrite: five displacement classes, six payload types, at least five
conditionals, and several flag-setting primitives.

The invariant is indifferent to all of it. **At runtime the CPU decodes exactly
one stream**, whichever template produced it, so a trace resolves every variant
without enumerating any of them. That is what `tools/decomp/trace_disasm.py`
does, and what `vgkwatch` already observes in-guest — it counted 95,172 blocks
executed inside the vgk image.

The practical consequence: **static disassembly of `.grfn1` cannot be trusted**,
and any decompilation that starts from a linear or naive recursive sweep starts
from fiction. Whatever else the pipeline does there has to be trace-anchored.

---

## Correction: the technique is real but localised, not pervasive

An earlier version of this document concluded that "static disassembly of
`.grfn1` cannot be trusted" and that a linear sweep misses about one
instruction in five. **That was measured on a 34-instruction sample chosen at a
known-obfuscated epilogue, and it does not generalise.**

With a real execution trace in hand, the measurement is very different.
`vgkwatch` recorded 6,138 executed block starts in `.grfn1`. Seeding recursive
descent from all of them and following control flow to a 400,000-instruction
budget:

| | |
|---|---:|
| instructions reachable from executed seeds | 400,000 (budget-capped) |
| also found by a linear sweep | 399,952 |
| missed by the sweep | **48** |
| sweep recall | **100.0%** |

So the carrier-in-an-immediate construct is genuine — it is verified byte for
byte at `0x42618d`, and the hidden `jmp` reaches the epilogue reached by tracing
— but it is **rare**. It appears at specific sites rather than throughout the
section, and the bulk of executed `.grfn1` code disassembles linearly without
incident.

Two caveats on the new number as well. Descent follows both arms of every
conditional, so "reachable from executed seeds" is a superset of "executed" —
it includes paths never taken. And the run hit its budget rather than
terminating, so this is not complete coverage of even the reachable set.

### What actually matters instead

The trace produced a far more consequential number than the disassembly-accuracy
one:

| section | executed blocks | size | covered |
|---|---:|---:|---:|
| `.grfn1` | 6,138 | 62,577,152 | **0.0098%** |
| `.riot1` | 5,427 | 6,688,768 | 0.0811% |
| `.text` | 631 | 995,840 | 0.0634% |
| `.stub0` | 198 | 259,072 | 0.0764% |

Clustered tightly (gaps under 256 bytes), the executed code in `.grfn1` occupies
**78,847 bytes across 2,359 fragments** — 0.126% of the section, averaging ~33
bytes per fragment, dispersed across the full 59.7 MB span.

That is the finding. The decompilation target for the refusal path is not 62 MB;
it is roughly **77 KB of scattered code**, an 800x reduction. Block dispersion
across the whole section is itself an obfuscation choice, and the trace defeats
it directly: the code that runs is the code that matters, and now we know where
it is.
