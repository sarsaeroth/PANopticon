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
