# Decompiled vgk regions

Source-approximating C recovered from `vgk.sys` by the trace-anchored pipeline.
These are the actual target, not Tigress surrogates.

## How each file was produced

```
vgkwatch coverage bitmap        executed block starts (ground truth)
  -> follow control flow        recovers execution order through a cluster
  -> trace2func.py              linearise: drop branches, materialise rip-relative
  -> angr decompiler            C with typed locals
  -> GAMBA + SiMBA              simplify MBA where the region is pure arithmetic
```

The key step is linearisation. An execution trace is already a straight-line
program: the blocks ran in a definite order, so the branch ending each block
adds nothing the trace does not have. Dropping those terminators produces
ordinary straight-line code — the one shape the pipeline is verified on (99.1%
of the Tigress corpus, 0% silently wrong, flat memory to 2048 operations).

That is what makes this tractable at all. Rebuilding structure from the binary
failed every way it was tried: the CFG is dispersed across 59.7 MB, `ret` is a
computed jump so function recovery assigned 20% of blocks with a one-block
median, and 409 indirect jumps have no static target. The trace resolves all of
it by construction.

## What came out

`vgk_3297e1e.c` — 300 instructions followed from a 21-block executed cluster.
The body carries the obfuscation openly:

```c
v72 = (v71 >> 14 & 513) * (v71 >> 7 & 19);
v73 = (v71 >> 10 & 3) * (v71 >> 16 & 129);
v60 = ~(v45 * v66 + v44 * v70) & ~(v48 * v63);
```

Bit-extract, mask, multiply, then combine under `~(a) & ~(b)` — mixed
boolean-arithmetic, exactly as `docs/packer-identification.md` predicted from
entropy alone, now visible as code.

`vgk_0x395750` (the prologue at the densest cluster) reduces completely:

```c
long long vgk_0x395750(unsigned long a0, ..., unsigned long a4)
{
    char v0;                        // [bp-0x238]
    return 47936899621426 ^ &v0;    // __security_cookie ^ rsp
}
```

A standard MSVC x64 prologue with stack-cookie protection, taking its arguments
in `rcx`/`rdx`/`r8` per the Microsoft calling convention.

## Honest limits

- **This is one path.** `.grfn1` is 0.0098% executed, on a run where
  `DriverEntry` refused. Untaken branches and error handlers are absent.
- **Not every region simplifies.** 2 of 6 clusters collapsed to a single
  expression; the rest contain memory operations and calls that GAMBA cannot
  reduce. The C is still recovered — simplification is a bonus for
  pure-arithmetic regions, not a precondition.
- **Values frozen at rest.** `materialise_rip` reads data as it sits in the
  file, so runtime-initialised values (the security cookie above) are
  structurally right but not value-accurate.
- **Artifacts remain.** Renderings like `<0x400000[is_14]|Stack bp, 1 B>` are
  angr's, and calls appear as `sub_400001()` because callee identity is not
  recovered.
- **No types or names.** Locals are `v62`, arguments `a0`. For vulnerability
  research this matters least: correct control and data flow is what is needed,
  and identifiers are not.
