#!/usr/bin/env python3
"""
Make angr's decompilation gaps explicit instead of fatal.

Where angr recovers a statement's shape but not its value it emits a literal
ellipsis:

    v216 = ...;

That is not C, and it is the single largest remaining blocker: 141 occurrences
across 30 of 64 functions, more than every residual type error combined.

Replacing it with a call to a declared, undefined `__undecompiled()` lets the
rest of the translation unit be checked, the same bargain as the jumpkind stubs
and `__computed_goto`.

READ THE OUTPUT OF THIS TOOL CAREFULLY. A function that compiles *because* its
gaps were stubbed is NOT recovered code -- a value the decompiler never
determined has been replaced by an opaque call, and any behavioural claim about
it is void. That is why the counts are reported separately: `clean` and
`clean with no stub in it`. The second is the recovery rate; the first is only
how much of the corpus is type-correct.
"""
import argparse
import os
import re
import sys

GAP = re.compile(r'(?<![.\w])\.\.\.(?![.\w])')


def apply(txt):
    return GAP.subn('__undecompiled()', txt)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src', nargs='+')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    f = n = touched = 0
    for p in a.src:
        try:
            txt = open(p).read()
        except OSError:
            continue
        t, k = apply(txt)
        open(os.path.join(a.out, os.path.basename(p)), 'w').write(t)
        f += 1
        n += k
        touched += (k > 0)
    print(f'{f} files: {n:,} decompilation gaps stubbed in {touched} files')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
