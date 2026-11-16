#!/usr/bin/env python3
"""Make an angr-decompiled function compile.

Measured baseline: 4.5% of emitted functions compile as-is (9 of 200). The
failures are not decompilation failures -- they are undeclared VEX helpers and
MSVC intrinsics, angr type names, missing forward declarations for sibling
functions, and one systematic emission bug (a bare `return;` inside a function
declared non-void). This pass fixes exactly those and leaves everything else
alone, so the residual failure count is a measurement of what is actually
wrong with the decompilation rather than of missing boilerplate.

    ccprep.py <file.c> [...]        write .prep.c beside each input
    ccprep.py --measure <glob> [n]  compile a sample and report
"""
import re
import sys
import os
import glob
import random
import subprocess
import collections

HERE = os.path.dirname(os.path.abspath(__file__))
PRELUDE = os.path.join(HERE, 'vgprelude.h')
SUB = re.compile(r'\bsub_[0-9a-fA-F]+\b')
# `return;` inside a function whose declared return type is not void
RET = re.compile(r'^(\s*)return\s*;', re.M)


SEXT_LOAD = re.compile(r'\*\(\(int \*\)&(\w+)\)')


def retype(src, func, argc):
    """Force the recovered signature to the prototype the call site implies.

    angr infers parameter and return widths from the body alone, and narrows
    them when the body happens not to use the full register -- t_width comes
    back as `int t_width(unsigned long long, unsigned short)` even though it
    returns a value with meaningful bits above 32, so the high half is
    truncated on return and every result is wrong.

    A caller's prototype outranks that inference. In a stripped binary the
    argument and return widths are recoverable from the call sites (what the
    caller loads into the argument registers, what it does with rax), and here
    they are known outright. Rewriting the signature applies information the
    decompiler had no access to; it does not paper over a body-level error.
    """
    params = ', '.join(f'unsigned long long a{i}' for i in range(argc))
    sig = re.compile(r'^[A-Za-z_][\w \*]*?\b' + re.escape(func) + r'\s*\([^)]*\)', re.M)
    return sig.sub(f'unsigned long long {func}({params})', src, count=1)


def prep(src, func=None, argc=None):
    """Return source with a prelude, sibling declarations, and returns fixed."""
    if func and argc is not None:
        src = retype(src, func, argc)
    head = f'#include "{PRELUDE}"\n'
    # every sub_XXXX referenced but not defined here needs a prototype
    defined = set(re.findall(r'^\w[\w \*]*?\b(sub_[0-9a-fA-F]+)\s*\(', src, re.M))
    used = set(SUB.findall(src)) - defined
    if used:
        head += ''.join(f'extern long long {s}();\n' for s in sorted(used))
    # A 32-bit load rendered as `*((int *)&sym)`.
    #
    # angr types these signed, but on x86-64 the instruction it recovers them
    # from is `mov r32, [rip+disp]`, and a 32-bit register write zero-extends
    # into the full 64-bit register. Whenever such a load feeds a wider
    # expression the hardware value is unsigned, so `int` is wrong for every
    # constant with bit 31 set -- it sign-extends 0xDEAD4BDE into
    # 0xFFFFFFFFDEAD4BDE and silently corrupts the result.
    #
    # That matters here beyond tidiness: Vanguard's status codes are exactly
    # this shape (0xC0000365 and friends), so the defect corrupts precisely the
    # constants worth recovering. A genuine sign-extending load decompiles with
    # an explicit cast rather than this pattern, so the rewrite is narrow.
    src = SEXT_LOAD.sub(r'*((unsigned int *)&\1)', src)
    # a bare `return;` in a non-void function is an emission bug, not a
    # decompilation one: give it a value rather than rewriting the signature.
    first = src.split('\n', 1)[0]
    if first.strip() and not first.lstrip().startswith('void'):
        src = RET.sub(r'\1return 0;', src)
    return head + src


def measure(pattern, n=200, seed=7):
    files = glob.glob(pattern)
    if not files:
        print(f'no files match {pattern}')
        return 1
    random.seed(seed)
    sample = random.sample(files, min(n, len(files)))
    raw_ok = prep_ok = 0
    errs = collections.Counter()
    tmp = '/tmp/_ccprep.c'
    for f in sample:
        src = open(f, errors='replace').read()
        for label, text in (('raw', src), ('prep', prep(src))):
            open(tmp, 'w').write(text)
            r = subprocess.run(
                ['gcc', '-fsyntax-only', '-w', '-std=gnu11', '-fpermissive', tmp],
                capture_output=True, text=True, timeout=60)
            if r.returncode == 0:
                if label == 'raw': raw_ok += 1
                else: prep_ok += 1
            elif label == 'prep':
                el = []
                for l in r.stderr.splitlines():
                    if ' error: ' in l:
                        el.append(l)
                m = el[0].split(' error: ')[-1] if el else '?'
                errs[re.sub(r'‘[^’]*’', '‘X’', m)[:62]] += 1
    t = len(sample)
    print(f'sample {t} functions from {pattern}')
    print(f'  compile as emitted : {raw_ok:4d} / {t}  ({100*raw_ok/t:.1f}%)')
    print(f'  compile after prep : {prep_ok:4d} / {t}  ({100*prep_ok/t:.1f}%)')
    print(f'\nremaining failure modes (real decompilation defects):')
    for m, c in errs.most_common(12):
        print(f'  {c:5d}  {m}')
    return 0


if __name__ == '__main__':
    a = sys.argv[1:]
    if a and a[0] == '--measure':
        sys.exit(measure(a[1], int(a[2]) if len(a) > 2 else 200))
    for f in a:
        open(f.replace('.c', '.prep.c'), 'w').write(prep(open(f, errors='replace').read()))
        print('wrote', f.replace('.c', '.prep.c'))
