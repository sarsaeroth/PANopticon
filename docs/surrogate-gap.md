# Is Tigress a sufficient surrogate for Vanguard?

Tigress is our only source of obfuscated code with known ground truth, so every
claim about the pipeline rests on it being representative. This is an audit of
that assumption: what Tigress can express, what Vanguard demonstrably does, and
what sits in the gap.

Vanguard claims below are **measured** in this project unless marked inferred.

## What Tigress has

40 transforms, of which ~24 are obfuscations (the rest are infrastructure:
`Ident`, `Initialize`, `CleanUp`, `Optimize`, `Info`, `Measure`,
`SoftwareMetrics`, `UnitTest`, `Copy`, `None`, and the `Init*` companions).

| Category | Transforms |
|---|---|
| Data / arithmetic | `EncodeArithmetic` (MBA), `EncodeLiterals`, `EncodeData`, `EncodeExternal` |
| Control flow | `Flatten`, `Virtualize`, `AddOpaque`/`InitOpaque`/`UpdateOpaque`, `Split`, `Merge`, `Inline`, `RandomFuns` |
| Runtime code | `Jit`, `JitDynamic`, `SelfModify` |
| Anti-analysis | `AntiTaintAnalysis`/`InitImplicitFlow`, `AntiAliasAnalysis`, `AntiBranchAnalysis`/`InitBranchFuns`, `CheckEnvironment`, `Checksum`, `InitTiming`, `Leak` |
| Support | `InitEntropy`/`UpdateEntropy`, `InitPlugins`, `RndArgs` |

The defining constraint: **Tigress is a source-to-source transformer.** It
consumes C via CIL and emits C. Everything it can express must be expressible in
C, and everything below the compiler is out of reach.

## What Vanguard does

| # | Behaviour | Evidence | Tigress equivalent |
|---|---|---|---|
| 1 | MBA-mutated native code | `.grfn1` 62.6 MB = 91% of image; MBA 46–52%, branch density 0.3–0.9% | `EncodeArithmetic` ✅ |
| 2 | Constants synthesized at runtime | `0xC0000365` occurs **0 times** in the 68 MB file | `EncodeLiterals` ✅ |
| 3 | Opaque predicates | `test rbp,r8` / `jno` into itself, dead `pcmpestri` at `0x42618d` | `AddOpaque` ✅ |
| 4 | Anti-taint / implicit flow | inferred (not directly observed in vgk) | `AntiTaintAnalysis` ✅ |
| 5 | Timing / emulation checks | `.text` opens with `cpuid` + `rdtsc` | `CheckEnvironment`, `InitTiming` ⚠️ partial |
| 6 | **Whole-section encryption at rest** | `.text`/`.rdata`/`.data`/`.pdata` of `vgc.exe`,`vgm.exe` at **H = 8.00** | ❌ **none** |
| 7 | **Runtime self-decryption** | sequential page-sweep across ~6 regions, 95,172 blocks inside the image | `SelfModify`/`Jit` ⚠️ weak |
| 8 | **Mixed plaintext/ciphertext in one section** | `vgk.sys` `.text` windowed-entropy spread **6.192** (1.765–7.957) | ❌ none |
| 9 | **Overlapping instructions** | `eb ff` — a jump into its own second byte | ❌ **structurally impossible** |
| 10 | **Custom PE section layout** | 16 sections: `.riot0/1/2`, `.grfn1`, `.NT`, `.stub0`, `_ENTROPY` | ❌ none |
| 11 | **Packer-supplied import table** | imports resolve into `.riot0`, not `.rdata`; app's real table never seen | ❌ none |
| 12 | **Unobfuscated bootstrap stub** | entry in `.riot1`, RIP-relative descriptor, sentinel `0xd4494e49` | ❌ none |
| 13 | **Dynamic kernel import resolution** | `MmGetSystemRoutineAddress` | `EncodeExternal` ⚠️ usermode only |
| 14 | **Kernel-mode driver** | `vgk.sys`, `TYPE: 1 KERNEL_DRIVER` | ❌ Tigress emits usermode C |
| 15 | **Scale** | 62 MB in one section | ❌ our corpus is ~50 KB |
| 16 | *Not* virtualized | **zero** table-dispatch jumps corpus-wide; unique-target ratio exactly 1.00 | `Virtualize` would be **anti-fidelity** |

Rows 1–4 are covered. Row 16 is a warning: using `Virtualize` for realism would
make the surrogate *less* like Vanguard, not more — and it is currently the
worst performer in our corpus (0/9), so it inflates the difficulty of a
construct the real target does not use.

## The gap, in priority order

**G1 — Packing and self-decryption (rows 6, 7, 8).** The single most important
gap. Vanguard's dominant static characteristic is that most of its code is not
present in the file. Our whole capture-the-unpacked-image problem (`pan-e2s`)
has **no surrogate at all**, which means the dump → carve → decompile loop is
untestable against known ground truth. `SelfModify` and `JitDynamic` are the
nearest Tigress constructs and are worth measuring before building anything —
but neither models encrypted-at-rest sections with a decrypting stub.

**G2 — Binary-level anti-disassembly (row 9).** `eb ff` defeats linear
disassembly and misleads CFG recovery — directly upstream of every angr step we
depend on. Tigress cannot emit it *in principle*: overlapping instructions have
no C representation. Any surrogate for this has to operate on compiled output.

**G3 — Kernel-mode targets (rows 13, 14).** Mostly a build-harness problem:
compile Tigress output as a WDM driver, no CRT, kernel idioms. Tractable, and it
makes the surrogate loadable in the same guest we already run.

**G4 — Scale (row 15).** Everything we have measured is on ≤1 KB expressions.
Whether GAMBA, slicing, or the verifier survive three orders of magnitude is
simply unknown.

**G5 — PE structure (rows 10, 11, 12).** Custom sections, a packer-owned import
table, a bootstrap stub. Matters for triage tooling more than for decompilation.

## What is worth building

Framed as a contribution: existing obfuscation benchmarks — Tigress, and the
public MBA datasets — are **source-level**, so they systematically omit the
binary-level and packing behaviours that real protectors rely on. Tools get
evaluated against the easy half of the problem. A ground-truth-preserving layer
that composes *after* compilation would close that, and it is squarely in scope
for a recordable-analysis harness.

Three components, in dependency order:

1. **A ground-truth packer.** Take a compiled Tigress binary, encrypt chosen
   sections, emit a decrypting stub, preserve a side-channel record of the
   plaintext and the decryption schedule. Because we generated it, we know
   exactly what should appear in memory and when — which turns `pan-e2s` from
   guesswork into a measurement, and gives the PANDA/snapshot loop a target with
   a known answer.
2. **A post-compilation anti-disassembly rewriter.** Insert overlapping-
   instruction sequences and junk-byte padding into compiled output, recording
   every site. Directly measures how much CFG recovery degrades — the thing
   `eb ff` is there to cause.
3. **A kernel-mode build harness.** Tigress → WDM driver, loadable in the
   existing guest, so surrogate and real target run through the same pipeline.

Scale (G4) falls out of (1): a generator that emits large MBA bodies is a
parameter, not a separate project.

**What not to build:** an MBA simplifier, and anything modelling virtualization.
The first is a research project on its own and GAMBA + SiMBA already cover more
than our slicing can feed them. The second models a construct we have positively
shown Vanguard does not use.

## Honest limits of this analysis

Rows 6–8 and 10–12 describe `vgc.exe`/`vgm.exe` and `vgk.sys` **as shipped**. We
have never observed Vanguard's unpacked code, so the *inner* layer's obfuscation
is unknown — it may differ from `.grfn1`'s MBA entirely. Everything here
characterises the outer protective layer, which is the only one measurable so
far. That is itself an argument for G1: until we can unpack, the surrogate can
only ever model what we can already see.
