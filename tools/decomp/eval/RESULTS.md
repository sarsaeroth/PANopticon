# Pipeline evaluation against Tigress ground truth

Vanguard cannot tell us whether our deobfuscation is *correct* — there is no
source to check against, so a plausible answer and a wrong one look identical.
Tigress can: compile a function twice, once clean and once MBA-obfuscated, and
equivalence is guaranteed by construction. Anything the pipeline reports that
contradicts it is a pipeline bug.

Corpus: `mba_target.c`, `mba_probe.c`, `mba_shape.c`, transformed with
Tigress 3.3.3 `--Transform=EncodeArithmetic`, gcc -O1. Checker: `equiv.py`
(angr symbolic execution of both builds over shared free variables, then Z3).

## Results

| Function | Shape | AST clean → obf | After `simplify` | Z3 verdict |
|---|---|---|---|---|
| `narrow` | deep arith, `& 1` output | 9 → 14 | no change | **UNSAT 0.0 s** |
| `status` | `(x&0xf)==5` → constant | 14 → 41 | no change | **UNSAT 0.0 s** |
| `mix_onlymul` | `(x*y) ^ k` | 62 → 67 | no change | timeout 120 s |
| `mix_nomul` | mix, no MUL | 93 → 117 | no change | timeout 120 s |
| `mix` | full arithmetic | 93 → 167 | no change | timeout 420 s |
| `wide_pred` | deep predicate → constant | 120 → 110 | no change | timeout 120 s |

Every function passed a concrete differential (300–500 random 64-bit inputs,
clean vs obfuscated) before any proof was attempted, so the obfuscation is
semantics-preserving and the symbolic execution is faithful. The failures are
solver failures, not miscompares.

## What this establishes

**1. `claripy.simplify()` does not touch MBA. At all.** Six functions, AST node
counts identical before and after in every single case (93→93, 167→167, 41→41,
…). This is the finding with teeth, because `tools/decomp/mba.py` is built on
`state.solver.simplify()` and prints the result. On MBA that prints the
obfuscated expression back, unchanged. The tool is not wrong so much as it is
answering a question MBA is specifically designed to defeat.

**2. The limit is expression complexity, not any structural feature.** Two
hypotheses died here, and both are worth recording because each looked right:

- *Multiplication is the boundary.* False. `mix_nomul` contains no multiply and
  still times out.
- *Constant-valued output is the boundary.* False. `wide_pred` returns one of
  two constants and still times out.

What actually separates the two groups is size: everything at ≤41 AST nodes
proved instantly, everything at ≥62 timed out. `narrow` looked like a deep-
arithmetic success but is not evidence of anything — its `& 1` lets the compiler
drop all but the low bit, collapsing it to 14 nodes. It belongs with the easy
cases.

The threshold sits somewhere between 41 and 62 nodes on this corpus. That is a
narrow window and the sample is six functions, so treat it as an order of
magnitude, not a constant.

**3. Consequence for `.grfn1`.** It is 62 MB of MBA. If direct SMT equivalence
falls over at a few dozen AST nodes, whole-function proof is not a strategy that
scales there by any margin — not by tuning timeouts, not by a faster machine.

## Where this points

Raw Z3 is the wrong instrument for bulk MBA. The literature's answer is
MBA-specific simplification — pattern-based rewriting (MBA-Blast, SiMBA) or
program synthesis over input/output behaviour (QSynth, Syntia) — which sidesteps
the solver rather than feeding it a harder query.

The two things that *did* work are worth keeping, because both scale:

- **Concrete differential testing** refuted nothing here but costs milliseconds
  and would have caught a wrong answer immediately. It is the cheap guard.
- **Small, targeted queries prove instantly.** `status` — a constant behind a
  predicate, the exact vgk shape — went UNSAT in 0.0 s. The tractable question is
  not "what does this function compute" but "can this register ever hold
  0xC0000365, and under what constraint". That is a reachability query on a
  narrow slice, and it stays cheap even when the surrounding code does not.

So the pipeline is not broken; it is aimed wrong. Targeted queries over slices,
not whole-expression simplification.

---

# GAMBA scored against the same corpus

`vendor/gamba` (Denuvo, Python 3 + NumPy), scored with `gamba_score.py` on
fragments and on whole substituted function bodies. Verdicts are Z3-proved where
the solver terminates, and otherwise concrete over 5,000 random 64-bit inputs.

## Fragments

| Case | GAMBA output | Time | Verdict |
|---|---|---:|---|
| `((x\|y)<<1)-(x^y)` | `x+y` | 0.4 s | **PASS** |
| `(x\|(y<<3))-(x&(y<<3))` | `x^8*y` | 0.4 s | **PASS** |
| `((~b\|65535)+b)+1` | `65535&b` | 0.3 s | **PASS** |
| `(c\|3735928559)-(c&3735928559)` | `3735928559^c` | 1.1 s | **PASS** |
| `((X&~Y)+(X&~Y))-(X^Y)` | `X-Y` | 0.3 s | **PASS** |
| `(a&7)*(a\|7)+(a&~7)*(~a&7)` | *unchanged* | 0.3 s | **FAIL** (truth `a*7`) |

5/6. The failure is real, not a bad ground truth: the identity was verified
exhaustively over 0–4095 and on 20,000 random 64-bit inputs, 0 mismatches.

## Whole functions

Both bodies substituted end to end and fed to GAMBA as a single expression.

| Function | In | Out | Time | Verdict |
|---|---:|---:|---:|---|
| `mix_nomul` | 269 ch | 90 ch | 22.4 s | **matches ground truth** |
| `mix` | 1003 ch | 63 ch | 3.6 s | **matches ground truth** |

`mix` is the function Z3 could not prove equivalent in **420 s**. GAMBA reduced
it 16× in **3.6 s** and recovered the structure:

```
3735928559 ^ -(65535&(x^8*y)) + (7&x+y)*(7|x+y) + (-8&x+y)*(7&~(x+y))
```

The XOR constant, the `0xffff` mask, and the `x+y` / `x^8*y` subexpressions all
came back. The only residue is the MBA-encoded multiply.

Counterintuitively `mix` (with the multiply) is *faster* than `mix_nomul`
(3.6 s vs 22.4 s) and its output is shorter — GAMBA gives up on the nonlinear
term quickly rather than grinding on it.

## Two hard limits, both relevant to vgk

**1. It does not simplify MBA-encoded multiplication.** GAMBA works by
iteratively simplifying *linear* subexpressions; a sum of products of bitwise
terms is not reachable that way. Note Z3 also failed here (`mix_onlymul`), so
this is a genuinely hard case, not a GAMBA weakness alone.

**2. Its grammar has no right shift.** Confirmed at the parser
(`src/utils/parse.py` implements `__has_lshift` only): `x>>1` →
`Could not parse expression!`, while `(x|y)<<1` → `2*(x|y)`.

Limit 2 is the sharper problem for us. Arithmetic right shift is the standard
sign-extraction idiom, and it is exactly what Tigress emitted for `status` — the
constant-behind-a-predicate shape that vgk uses. GAMBA cannot read that
expression at all.

## Where this leaves the pipeline

GAMBA is a large, cheap win on linear MBA and should go in — it does in seconds
what Z3 cannot do in minutes. It does not close the problem:

- predicates built on `>>` need either a preprocessing rewrite into GAMBA's
  grammar, or a different tool
- MBA-encoded multiplication needs something else entirely

Both are worth testing against **Simplifier** (mazeworks, C#/.NET 8, Windows
only), which claims general nonlinear MBA and 1–2 orders more speed. The host
runs Windows and WSL interop is already proven, so that is cheap to try.

Still missing upstream of all of this: nothing here gets from a binary to an
expression string. That remains angr's job, and it is the next integration step.

## The bridge: binary → simplified expression

`tools/decomp/gamba_bridge.py`.

The obvious route fails. Handing claripy's AST to GAMBA does not work: claripy
decomposes every shift and mask into bit-slice algebra — **37 `Extract` and 22
`Concat` nodes** for one small function — and reassembling GAMBA-grammar shifts
out of that is its own problem.

**angr's decompiler is the bridge.** It emits `+ - * & | ^ ~` with no
`Extract`/`Concat` and, on this corpus, no shifts at all — already inside
GAMBA's grammar:

```c
v1 = (a0 | a1) * 2 - (a0 ^ a1);
v2 = (~(a1 * 8 ^ a0) | 0xffff) + (a1 * 8 ^ a0);
return (0xfffffffffffffffe - v2 & ...) * 2 - (v2 + 1 ^ ...) ^ 0xdeadbeef;
```

End to end on the Tigress-obfuscated object:

```
obf.o:mix
  decompiled+inlined : 467 chars
  GAMBA (1.7s)       : 140 chars
  vs actual binary   : MATCHES
```

### Two bugs worth recording, one dangerous

**Comments broke the inliner.** Splitting the body on `;` leaves `// rax`
attached to the next statement, so the assignment regex missed `v1` and the
substitution silently left an unresolved temporary.

**`status` reported AGREES on a wrong answer.** The decompiled body has a
branch; the extractor grabbed only `return 0;`, and the check then compared
GAMBA's output against *that broken extraction* — which of course agreed. The
verification was measuring the wrong thing, the same failure mode as
`tb->pc`/`CF_PCREL` and the shadowed counters.

Fixed two ways: the bridge now refuses any body containing control flow rather
than mangling it, and **verification runs against the actual binary** — 40
concrete input sets executed through angr and compared to `rax` — instead of
against our own extraction. Checking the simplified form against the inlined C
only proves GAMBA did not change what we handed it; it says nothing about
whether the inlining and cast-stripping were faithful.

### Current scope

Straight-line single-assignment leaf bodies, which is what an MBA arithmetic
region is. Branching functions need slicing to a branch-free region first —
which is the same work `pan-bmq` needs anyway, and the same place the `>>`
problem (`pan-ily`) has to be solved, since predicates are where right shift
appears.

---

# SiMBA, and the composition that closes it

Answering "are the others linear-only?" by running them rather than reading the
papers. The result inverted the recommendation twice.

## SiMBA solves the multiply GAMBA cannot

```
(a&7)*(a|7)+(a&~7)*(~a&7)   ->  7*a     CORRECT (0/5000 mismatch)
```

The tool documented as *linear-only* solved the expression that GAMBA left
untouched and that Z3 could not prove in 420 s. **GAMBA is not strictly stronger
than SiMBA**, even though it calls SiMBA internally — its decomposition treats
this as nonlinear and gives up, while SiMBA applied to the whole expression
handles it.

## SiMBA is silently, confidently wrong outside its class

This is the safety finding, and it matters more than the win above.

| Input | SiMBA output | Truth |
|---|---|---|
| whole `mix` (1003 ch) | `3735928559+18446744073709551610*x+…` | **wrong 5000/5000** |
| `x>>1` | `0` | **wrong 1000/1000** |

It forced a *linear* fit onto a non-linear function and reported it as a
simplification. It has no right shift and, rather than refusing, returned `0`.

Contrast GAMBA, which on the same two inputs **refused to parse** `x>>1` and
left the multiply *unchanged* — conservative failures that are visible. GAMBA's
whole-`mix` answer was correct.

> **Never take a SiMBA result unverified.** `src/check_linear_mba.py` is not a
> usable guard either: as invoked it reported "not valid" for expressions SiMBA
> then simplified correctly.

## Composing them recovers the original source

GAMBA leaves a multiply residue; SiMBA solves exactly that; substituting back
and re-running GAMBA closes the function.

```
1003 ch MBA
  --GAMBA (3.6s)-->   140 ch, multiply residue remaining
  --SiMBA on residue-->  7*x+7*y
  --substitute, normalize, GAMBA-->

      3735928559 ^ 7*x+7*y - (65535&(x^8*y))
```

Against what we wrote in `mba_target.c`:

```c
(x+y)*7 - ((x^(y<<3)) & 0xffff) ^ 0xdeadbeef
```

**0/20000 mismatch.** That is complete recovery of the original function from
1003 characters of MBA — not a reduction, the source expression itself.

### One pipeline detail that blocked it at first

**GAMBA's output is not in GAMBA's best input form.** Round 2 initially stalled
because I fed back its own rendering, `-65536|~(x^8*y)`, instead of
`~(65535&(x^8*y))`. Normalized, it closes immediately. Any iterate-to-fixpoint
loop has to renormalize between rounds.

## Revised recommendation

Run **both**, in this order, and verify every output against the binary:

1. **GAMBA** on the whole expression — safe, fails loudly, handles the bulk.
2. **SiMBA** on whatever residue remains — solves nonlinear terms GAMBA won't,
   but only trust it on a subexpression small enough to check.
3. **Renormalize and repeat** until fixpoint.
4. **Verify concretely against the binary** at every step. This is not optional:
   SiMBA's failure mode is a confident wrong answer, and only the ground-truth
   check distinguishes it from a win.

Still untested: **MSiMBA** and **Simplifier** (both C#/.NET; no .NET SDK on the
host yet). Simplifier claims general nonlinear MBA and is the natural candidate
for the `>>` gap that neither GAMBA nor SiMBA covers.

---

# Two routes, and both recover the source

The two eval functions turned out to need *different* pipelines, and neither
needed a nonlinear MBA simplifier.

## Route 1 — arithmetic bodies: decompiler → GAMBA → SiMBA → GAMBA

Covered above. `mix`: 1003 chars of MBA back to
`3735928559 ^ 7*x+7*y - (65535&(x^8*y))`, 0/20000 mismatch against the source.

## Route 2 — predicates: decompiler → targeted Z3 query

`status` is the shape vgk uses — a status constant behind an obfuscated
predicate — and GAMBA cannot even parse it, because it needs `>>`.

angr's decompiler renders it as:

```c
v1 = (~a0 | 15) + a0 + 0x7ffffffffffffffc;
if (v1 - (v1 * 2 & v1 >> 63) >> 63 & 1)  return 0xc0000365;
return 0;
```

The shift survives here (unlike in `mix`, where every shift folded into a
multiply) because it is semantically load-bearing: this is the **abs-overflow
idiom**. `v - (2v & (v>>63))` is `|v|`, whose sign bit is 0 for every input
*except* `INT64_MIN`. So the predicate is really "does `|v1|` overflow", and
with `v1 = (a0 & 15) - 5 + 2^63` that happens exactly when `a0 & 15 == 5`.

Confirmed rather than hand-waved — Z3 on the decompiled predicate:

```
predicate == ((x & 15) == 5)?   PROVED equivalent
reachable: returns 0xC0000365 at x = 0x805   (x & 15 = 5)
```

Which is the original source:

```c
if ((x & 0xf) == 5) return 0xC0000365;
```

**No MBA simplifier was involved.** This is the point made earlier by the
AST-size result and now demonstrated end to end: for "which constant, under what
condition", the tractable instrument is a narrow solver query on a decompiled
predicate, not whole-expression simplification.

## Consequence for vgk

`DriverEntry` returning `0xC0000365` is a Route 2 problem, not a Route 1
problem. The question is not "what does 62 MB of `.grfn1` compute" but "under
what constraint does this path produce `0xC0000365`" — and Route 2 answers that
shape in milliseconds once the region is decompiled and sliced.

Route 1 is what "complete decomp" needs, and it is the harder, slower half.

---

# Simplifier / MSiMBA: built but not runnable (stopped)

Attempted after SiMBA and GAMBA, to test the two remaining gaps: MBA-encoded
multiplication and the `>>` predicate shape. **Not completed.** Recording the
state precisely so it can be resumed or abandoned deliberately.

## What works

`vendor/simplifier` (contains both `Simplifier` and `MSiMBA` as submodules).
Toolchain now on the host: .NET 8.0.424, VS Build Tools 2022 at
`D:\VSBuildTools` (6.7 GB) with MSVC 14.44.35207, ClangCL, Windows SDK
10.0.26100.0.

- Native projects **build**: `x64/Release/Mba.FFI.dll`, `Espresso.dll`
  (this compiles LLVM from source)
- C# projects **build**: `Simplifier/bin/Release/net8.0/Simplifier.dll` + `.exe`

## What blocks it

`Mba.Simplifier/Bindings/AstCtx.cs` declares `[DllImport("eq_sat")]` — the AST
context itself is provided by the **Rust** EqSat library. The README's note that
equality saturation "is currently disabled" refers to a *mode*, not the native
dependency. Without a real `eq_sat.dll`:

```
System.BadImageFormatException (0x8007000B)
   at Mba.Simplifier.Bindings.AstCtx.Api.CreateContext()
```

Remaining work: install Rust, `cd EqSat && cargo build --release`.

## Local modifications (must be reverted or re-done on resume)

To get the C# building without VS (whose MSBuild has no .NET SDK), the
`ProjectReference` to `Mba.FFI.vcxproj` was removed from two files — `dotnet`
cannot process `.vcxproj`, and the native DLL was already built:

- `Mba.Simplifier/Mba.Simplifier.csproj`
- `MSiMBA/Mba.Common/Mba.Common.csproj`

Backups in the session scratchpad. Native DLLs must be copied next to the exe.
`EqSat/target/release/eq_sat.{dll,pdb}` currently contain 0-byte placeholders —
**delete these before a real cargo build.**

## Why this was stopped

Both gaps Simplifier was meant to test are already closed by other means:

| Gap | Closed by |
|---|---|
| MBA-encoded multiplication | **SiMBA** — `7*a`, 0/5000 mismatch |
| `>>` / vgk predicate shape | **decompiler + Z3** — proved `(x&15)==5`, witness `0x805` |

Simplifier would at best corroborate results already established. It is a
nice-to-have, and it was pursued past the point where that was true.

### Process note

Seven consecutive installer failures cost far more time than the build itself:
disk-full on C:; dropping `--includeRecommended` while redirecting to D: (which
removed the very compiler being installed); PowerShell quoting mangling args;
`cmd` rejecting a WSL UNC cwd and LF line endings breaking `^` continuations;
`vs_installer.exe` being the UI launcher rather than the CLI; `--wait` being an
unknown option; and finally needing elevation.

**Three of those returned exit code 0.** The installer's own log named the cause
in plain text (`Option 'wait' is unknown`, `should be run elevated from the
beginning`) from the first failure onward. Reading that log once would have
collapsed five of the seven. The lesson is the same one this file already
records for Tigress and for `tb->pc`: **check the artifact, not the exit code,
and read the tool's own diagnostics before varying the command.**
