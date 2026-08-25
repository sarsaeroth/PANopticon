# Does the pipeline scale?

The 99.1% corpus result is measured on functions of a few dozen instructions.
`.grfn1` is 62 MB. This measures the gap directly: the same kind of function at
8, 32, 128, 512 and 2048 source operations, each with a Python oracle generated
from the same data as the C, so ground truth cannot drift.

## Result

| size | statements | max input | max output | peak RSS | simplify | verdict |
|---|---:|---:|---:|---:|---:|---|
| `g_8` | 4 | 331 | 65 | 118 MB | 4.4 s | recovered |
| `g_32` | 18 | 361 | 129 | 124 MB | 6.4 s | recovered |
| `g_128` | 59 | 360 | 241 | 145 MB | 25.4 s | recovered |
| `g_512` | 154 | 432 | 275 | 170 MB | 65.6 s | recovered |
| `g_2048` | 895 | 503 | 284 | 340 MB | 386.3 s | recovered |

**Every size recovers, verified against the oracle on 200 random 64-bit input
pairs each.** Memory is flat in the size of the function: 256x the operations
costs 2.9x the memory, and the largest expression handed to the simplifier grows
only from 331 to 503 characters — tracking the largest single *statement*, not
the function. Time is roughly linear in statement count.

## The bug this exposed, and it was ours

The first attempt did not survive 32 operations. It reached **8.4 GB** and was
OOM-killed; uncapped, earlier runs climbed to the WSL `memory=24GB` ceiling,
Windows killed `vmmemWSL`, and the controlling session died with it. Twice.

The diagnosis went through two wrong stops:

1. *GAMBA's algorithm is exponential.* Plausible — 8 operations peaked at 143 MB
   and 32 blew past 6 GB. Wrong: capping the GAMBA subprocess at 2 GB did not
   help, because the process that reached 8.4 GB was **ours**.
2. *Simplify each temporary before substituting it.* This bounds growth only if
   the simplified pieces get smaller. They do not — GAMBA took `g_8` from 731
   characters to 618. Substituting ~600-character temporaries into later
   statements that reference them repeatedly is still exponential.

**The fix was to stop inlining at all.** Keep `v1, v2, ...` as free variables,
simplify each statement in place, and emit a straight-line *program* rather than
one expression. Each call then sees one statement, and evaluation is linear in
program length.

It is also better output. A sequence of simplified assignments is closer to
readable source than a single enormous expression, which is what a decompiler
should produce anyway. And it made the small cases better too: `g_8` went from
731 chars in / 618 out / 63.9 s to **331 in / 65 out / 4.4 s** — 14x faster with
a 10x smaller result, because GAMBA does far better on small inputs than on one
monster.

## A second bug, and why it took four runs

`g_2048` failed on one statement out of 895 with a bare `SyntaxError`. The text
was `... | &g_56921f`, and the fix took three wrong attempts:

1. *Resolve `&symbol` from the symbol table.* The regex used a lookbehind that
   required the operator immediately before `&`, but the real text has a space.
   Never fired.
2. *Fix the regex.* It fired, and still failed — because `find_symbol` returned
   `None` and the fallback re-emitted the unparseable text unchanged.
3. **`g_56921f` is not a symbol at all.** It appears in neither `nm` nor the
   Tigress source: angr's decompiler names an unattributed global by encoding
   its *address* in the name, so `&g_56921f` simply means `0x56921f`.

Each attempt cost a 385-second run, and each would have been caught in seconds
by testing the fix against the known-bad string first. The diagnosis was checked
every time; the *fix* was not. Two changes make that structural:

- `evaluate()` now names the failing statement and prints its text. A bare
  `SyntaxError` from 895 statements carries no information.
- Recovered programs persist to `prog_<name>.txt`, so inspecting a failure costs
  nothing instead of a re-run.

## What this does and does not establish

Recovery is verified against the oracle through **2048 operations**, with memory
flat and per-statement input bounded. That is the property that matters for
`.grfn1`: cost tracks the largest statement, not the size of the function.

It does **not** establish that 62 MB works. The corpus functions are
straight-line with two variables; `.grfn1` has control flow, many more live
values, and unknown statement sizes. What it does rule out is the specific
failure that killed two sessions.

## Running it safely

Heavy analysis is now capped, because an unbounded run can take the host down:

```sh
systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -- \
    python -u sweep.py
```

Three protections stack: the cgroup (an OOM kills the run, not the VM), an
`RLIMIT_AS` on the simplifier subprocess, and per-size checkpointing to
`scale_results.json` so an interruption costs one data point rather than the
run. On the two runs that did OOM, the cgroup is what kept WSL alive.
