# MBA simplifiers: what fits, and where angr sits

## Where angr actually sits

angr is a **binary analysis framework** — a lifter (to VEX), a symbolic
execution engine, and a solver interface. Its simplification is whatever
`claripy` forwards to Z3: constant folding and algebraic rewriting over
bitvectors. It has **no MBA-specific reasoning**, and none of these tools is
"angr-based".

That distinction was blurred in our own tooling and it cost us. Measured against
Tigress ground truth (`tools/decomp/eval/RESULTS.md`), `claripy.simplify()`
reduced MBA expression size by **zero AST nodes** across six functions. MBA is
constructed precisely to defeat term rewriting: every subexpression is a valid
identity, so there is no local rewrite that makes progress.

Where angr *did* deliver — the entry stub, `rbx = 0x143dea0c0` matching a
hand-derived value — the inputs were **concrete**, so the solver was constant
folding, not defeating obfuscation. Both things are true and they are not the
same capability.

**The correct division of labour:**

```
binary → angr (lift, slice, symbolically execute) → expression → MBA simplifier → clean expression
```

angr remains the front end. It is the only component here that can get from 62 MB
of driver to an expression at all — every tool below takes an *expression
string*, not a binary. What it cannot do is the simplification step.

## The four tools

| Tool | MBA class | Language | Approach |
|---|---|---|---|
| **MBA-Blast** | linear | — | Maps between Boolean and arithmetic domains via a truth-table normal form over a bitwise basis. USENIX Security 2021; the baseline the others measure against. |
| **SiMBA** | linear | Python | Evaluates the expression on chosen input vectors and reconstructs a simpler equivalent from a known basis. Denuvo. Faster and more robust than MBA-Blast. |
| **MSiMBA** | semi-linear | C# | Extends SiMBA. Key insight: a semi-linear MBA is fully determined by evaluating all combinations of zeros and ones applied individually to each bit position. **Superseded by Simplifier** (same authors, 1–2 orders of magnitude faster). |
| **GAMBA** | **general / nonlinear** | Python 3 + NumPy (Z3 optional) | Algebraic rewriting that iteratively identifies linear subexpressions and hands each to SiMBA. Handles constants and arithmetic *inside* bitwise operations, which pure algebraic simplifiers cannot. Denuvo. |

Also relevant, though not asked about:

| **Simplifier** | general / nonlinear | C# (.NET 8) + Rust | Hash-consed immutable DAG, ISLE term rewriting, minimized SiMBA invocations. Explicitly built for scale on real-world MBAs. **Windows only**; equality-saturation component currently disabled. |

The lineage is one line of work: MBA-Blast established linear simplification,
SiMBA made it fast, GAMBA and Simplifier extended it to general MBA from the
Denuvo and mazeworks sides respectively.

## What we measured

Everything below was run against `tools/decomp/eval/`, whose ground truth we
generated with Tigress and therefore know independently. Two assumptions I
started with turned out to be wrong.

### GAMBA is not strictly stronger than SiMBA

GAMBA calls SiMBA internally on linear subexpressions, so I expected it to
dominate. It does not:

| Expression | GAMBA | SiMBA |
|---|---|---|
| `(a&7)*(a\|7)+(a&~7)*(~a&7)` | **unchanged** | **`7*a`** — correct |
| whole `mix` (1003 ch) | **correct**, 140 ch in 3.6 s | **wrong on 5000/5000** |
| `x>>1` | refuses: "Could not parse" | **`0`** — wrong on 1000/1000 |

GAMBA's decomposition treats the multiply as nonlinear and gives up; SiMBA
applied to the whole expression solves it. Neither subsumes the other.

### SiMBA is silently wrong outside its class

This is the important one. SiMBA fits a *linear* form to whatever it is handed.
Given a non-linear function it returns a confident, wrong linear answer, and
given `>>` — which it does not support — it returns `0` rather than refusing.
`src/check_linear_mba.py` is not a usable guard: as invoked it reported "not
valid" for expressions SiMBA then simplified correctly.

GAMBA's failures are conservative and visible: it refuses to parse, or leaves a
subexpression untouched. **Never take a SiMBA result unverified** (`pan-8z0`).

## What fits our use case

Run **both**, and gate everything on verification against the binary:

1. **GAMBA** on the whole expression — safe, fails loudly, handles the bulk.
2. **SiMBA** on whatever residue remains — solves terms GAMBA will not, but only
   on a subexpression small enough to check.
3. **Renormalize and repeat.** GAMBA's output is not in GAMBA's best input form:
   feeding back its own `-65536|~(x^8*y)` stalls, while `~(65535&(x^8*y))`
   closes immediately.
4. **Verify concretely against the binary at every step.**

Composed that way, `mix` came back as
`3735928559 ^ 7*x+7*y - (65535&(x^8*y))` — the original source expression,
0/20000 mismatch.

**But note where the simplifiers were not needed at all.** The vgk shape — a
status constant behind an obfuscated predicate — is answered by a targeted Z3
query on the *decompiled* predicate, in milliseconds, with no MBA tool in the
loop. See `tools/decomp/eval/RESULTS.md`, "Two routes".

## Sources

- GAMBA — <https://github.com/DenuvoSoftwareSolutions/GAMBA>, <https://arxiv.org/abs/2305.06763>
- MSiMBA — <https://github.com/mazeworks-security/MSiMBA>, <https://arxiv.org/abs/2406.10016>
- Simplifier — <https://github.com/mazeworks-security/Simplifier>
