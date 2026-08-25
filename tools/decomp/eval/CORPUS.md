# Corpus evaluation: what the pipeline recovers

Measured, not asserted. 13 Tigress obfuscation recipes x 9 target function
shapes = 117 cases. The oracle is the clean build executed concretely through
angr, so nothing is trusted on a tool's say-so.

Outcomes are split because the useful question is not pass/fail but **how much
output a human must correct** -- and because a tool that declines is cheap while
one that silently lies is expensive.

## Headline

    recovered  116/117    99.1%
    wrong        0/117     0.0%
    refused      1/117     0.9%
    partial      0/117     0.0%
    error        0/117     0.0%

`wrong` is **zero**. That invariant has been broken twice during development and
restored both times; it is the property the harness exists to protect.

### How it got here

| stage | recovered | wrong |
|---|---:|---:|
| initial | 26.5% | 6.0% |
| + casts-are-masks, helper-call detection | 31.6% | 0.0% |
| + **path-enumeration slicing** | 83.8% | 0.0% |
| + **atom abstraction** for unsupported operators | 98.3% | 0.9% |
| + refuse narrow return types | **99.1%** | **0.0%** |

## By transform

| transform | recovered |
|---|---:|
| `antialias` | 9/9 |
| `antibranch` | 9/9 |
| `arith_lit` | 9/9 |
| `encodearith` | 9/9 |
| `encodedata` | 9/9 |
| `encodeliterals` | 9/9 |
| `flatten` | 9/9 |
| `flatten_arith` | 9/9 |
| `opaque` | 9/9 |
| `split` | 9/9 |
| `virt_arith` | 9/9 |
| `virtualize` | 9/9 |
| `opaque_arith` | 8/9 |

`virtualize`, `virt_arith` and `opaque_arith` were **0/9** before slicing.

## The two techniques that closed the gap

### Path-enumeration slicing (+52 points)

The bridge refused any function with control flow -- 51% of all refusals. But a
whole function with branches has no single expression while individual *paths*
do. So execute symbolically to every return: each path is branch-free by
construction, and the function is the disjunction of `(guard, value)` pairs.

This never inspects the CFG, only execution semantics. So **control-flow
flattening and virtualization -- which exist precisely to make the CFG
unreadable -- provide no protection against it.** `Virtualize` went 0/9 to 9/9,
and on `t_pred` it produced a *cleaner* result than plain MBA did:

```
guard = a0[3:0] == 5     ->  0xC0000365
guard = !(a0[3:0] == 5)  ->  0
```

which is the original `if ((x & 0xf) == 5) return 0xC0000365;`, recovered from a
function whose control flow had been replaced by a VM dispatch loop. The VM
interpreter normalises the comparison into a single opcode, so virtualisation
made the target *easier*.

Compilers emit branchless selects, so a function with no CFG branch can still be
a decision tree with the condition inside the value. `split_ite` decomposes
those. vgk's branch density is 0.3-0.9%, so that is the common case there.

### Atom abstraction (+15 points)

GAMBA's grammar is `+ - * & | ^ ~ <<`; a single `>>` made it refuse the whole
expression. But `a0 >> 7` is just a *value* to the surrounding algebra.
Replacing each unsupported subexpression with a fresh variable leaves pure linear
MBA, which GAMBA simplifies, and the atom is substituted back afterwards.

Sound in one direction: the simplifier cannot exploit the atom's internals, so
results are correct but possibly not maximally simplified. **It also means GAMBA
never needed patching** -- and it generalises to any future unsupported operator.

## Three bugs the corpus caught that a 6-function eval never did

**Casts are masks, not noise.** `(unsigned short)X` is `X & 0xffff`. Deleting
casts dropped the mask and produced expressions that looked plausible,
simplified cleanly, and were wrong -- 6 of 117 cases across six transforms.

**A call means the body is not self-contained.** `Split` moves the work into a
helper and leaves `return v2;`, which inlined to its initializer and produced a
confident `0` from a 3-character expression.

**A declared type is a truncation, and a narrow return type is a
sign-extension.** `int t_width(...)` means `v2 - 24435` is 32-bit signed; Python's
unbounded integers make it negative and smear ones through the high bits
(`0xffffffffffffe234` for `0x1027c4d1e234`). Now refused -- which routes the case
to slicing, where angr models machine widths correctly, and it recovers there.

All three were caught by verifying against the binary, and every one was in our
own glue rather than in a third-party tool.

## Reproducing

```sh
corpus/generate.sh                          # 13 recipes
../.venv/bin/python -u score_corpus.py      # full 117-case matrix
../.venv/bin/python -u ../slice.py corpus/obf_virtualize.o t_pred \
      --args 1 --verify-against corpus/clean.o
```

