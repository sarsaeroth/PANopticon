# Ground-truth evaluation for the decomp pipeline

Tigress is the calibration rig. It gives us obfuscated code whose original
semantics we know exactly, so we can measure whether the pipeline recovers
meaning or merely produces something that looks like an answer. Vanguard cannot
tell us that; this can.

## Layout

| File | What it is |
|---|---|
| `mba_target.c` | `mix` (full-width arithmetic), `status` (constant behind a predicate — the vgk shape) |
| `mba_probe.c` | `mix_nomul`, `mix_onlymul` — isolates whether multiplication is the limit (it is not) |
| `mba_shape.c` | `narrow`, `wide_pred` — isolates whether output shape is the limit (it is not) |
| `equiv.py` | angr-executes clean and obfuscated builds over shared symbols, then proves or refutes equivalence |
| `RESULTS.md` | Findings, including two hypotheses that turned out false |

## Rebuilding

```sh
export TIGRESS_HOME=$PWD/tools/tigress/tigress/3.3.3
export PATH=$TIGRESS_HOME:$PATH
tigress --Environment=x86_64:Linux:Gcc:4.6 \
        --Transform=EncodeArithmetic --Functions=mix,status \
        --out=obf.c mba_target.c
gcc -O1 -fno-stack-protector -c mba_target.c -o clean.o
gcc -O1 -fno-stack-protector -c obf.c       -o obf.o
../.venv/bin/python -u equiv.py clean.o obf.o status --args 1
```

## Three things that will waste your time

- **Tigress exits 0 on failure.** A missing `main()` prints
  `<<Tigress,ERR-BAD-REQUEST,MISSING-MAIN>>` and still returns 0. Grep the
  output; do not trust `$?`.
- **Do not `#include <stdio.h>`.** CIL re-emits modern glibc headers in a form
  gcc rejects (`__malloc__(fclose,1)` references `fclose` before it is
  declared), and the obfuscated output will not compile. The targets use a
  `volatile` sink instead, which needs no header.
- **Run Python with `-u`.** `equiv.py` can sit in Z3 for minutes; block-buffered
  stdout makes a working run look like a hung one.

## Reading a result

`equiv.py` reports three things in order: AST size before and after
`claripy.simplify`, a concrete differential over random inputs, then the proof.
Exit codes are 0 equivalent, 1 counterexample found, 2 solver gave up.

A `2` is not a pass. It means neither proved nor refuted, and the run should be
reported as unverified — which, on this corpus, is what happens to everything
above roughly 60 AST nodes. See `RESULTS.md`.
