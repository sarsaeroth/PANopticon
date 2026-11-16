#!/usr/bin/env python3
"""Decompile an obfuscated function, RECOMPILE it, and test the result.

The existing equivalence harness (eval/equiv.py) compares an obfuscated binary
against a clean one symbolically, and reports 116/117 recovered. That proves the
pipeline recovers *semantics*. It does not prove the stated goal, which is
source you can put through a compiler and get something that behaves the same.

Nothing in the tree closed that loop, so this does:

    obfuscated .o  ->  angr decompiler  ->  C  ->  gcc  ->  .o  ->  run
                                                                     |
    clean .o  ------------------------------------------ run --------+--> compare

Equivalence is decided by execution over random inputs, not by inspection: the
rebuilt function and the clean one are called with identical arguments and their
return values compared. A mismatch prints the separating input.

    roundtrip.py <obf.o> <clean.o> <func> [--args N] [--trials N]
"""
import argparse
import logging
import os
import random
import subprocess
import sys
import tempfile

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from ccprep import prep


def decompile(path, func):
    """Return the decompiler's C for `func` in `path`, or None."""
    proj = angr.Project(path, auto_load_libs=False)
    sym = proj.loader.find_symbol(func)
    if sym is None:
        return None, f'symbol {func} not found'
    cfg = proj.analyses.CFGFast(normalize=True, force_complete_scan=False)
    f = cfg.functions.get(sym.rebased_addr)
    if f is None:
        return None, f'no CFG function at {sym.rebased_addr:#x}'
    try:
        d = proj.analyses.Decompiler(f, cfg=cfg.model)
    except Exception as e:
        return None, f'decompiler raised: {type(e).__name__}: {e}'
    if not d.codegen or not d.codegen.text:
        return None, 'decompiler produced no text'
    return d.codegen.text, None


HARNESS = r'''
#include <stdio.h>
#include <stdlib.h>
unsigned long %(func)s(%(proto)s);
unsigned long rebuilt_%(func)s(%(proto)s);
int main(int argc, char **argv)
{
    unsigned long seed = strtoul(argv[1], 0, 10), n = strtoul(argv[2], 0, 10);
    unsigned long bad = 0;
    srand(seed);
    for (unsigned long i = 0; i < n; i++) {
        unsigned long a = ((unsigned long)rand() << 32) ^ rand();
        unsigned long b = ((unsigned long)rand() << 32) ^ rand();
        unsigned long x = %(func)s(%(call)s), y = rebuilt_%(func)s(%(call)s);
        if (x != y) {
            if (!bad) printf("MISMATCH a=%%lu b=%%lu clean=%%lu rebuilt=%%lu\n", a, b, x, y);
            bad++;
        }
    }
    printf("%%lu/%%lu mismatches\n", bad, n);
    return bad != 0;
}
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('obf')
    ap.add_argument('clean')
    ap.add_argument('func')
    ap.add_argument('--trials', type=int, default=2000)
    ap.add_argument('--argc', type=int, default=2, help='arity of the target')
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--no-retype', action='store_true',
                    help='skip the call-site prototype rewrite (for A/B measurement)')
    a = ap.parse_args()

    print(f'[1/5] decompiling {a.func} from {a.obf}')
    c, err = decompile(a.obf, a.func)
    if err:
        print(f'      FAILED: {err}')
        return 2
    print(f'      {len(c.splitlines())} lines of C')

    print('[2/5] preparing (prelude, forward decls, return fixes)')
    src = prep(c, None if a.no_retype else a.func, a.argc)
    # the rebuilt function must not collide with the clean one at link time
    src = src.replace(f'{a.func}(', f'rebuilt_{a.func}(')

    d = tempfile.mkdtemp(prefix='roundtrip_')
    cpath = os.path.join(d, 'rebuilt.c')
    open(cpath, 'w').write(src)

    print('[3/5] compiling the decompiled source')
    r = subprocess.run(['gcc', '-c', '-w', '-fpermissive', '-std=gnu11',
                        '-o', os.path.join(d, 'rebuilt.o'), cpath],
                       capture_output=True, text=True)
    if r.returncode != 0:
        first = [l for l in r.stderr.splitlines() if ' error: ' in l][:3]
        print('      FAILED to compile:')
        for l in first: print('       ', l.split('error: ')[-1][:90])
        print(f'      source kept at {cpath}')
        return 3
    print('      compiled')

    print('[4/5] linking against the clean build')
    # The corpus objects carry their own main (targets.c has one), which
    # collides with the harness. Rename it rather than stripping, so the clean
    # build is otherwise untouched.
    # If the decompiled source references data the obfuscator put in .data
    # (v2 constant synthesis loads its addend from there), the rebuilt object
    # needs that data to link. Supplying it is fair: a data section is part of
    # the artifact you would recompile, and withholding it would score a
    # harness limitation as a decompiler failure.
    data_o = os.path.join(d, 'obfdata.o')
    subprocess.run(['objcopy', '--only-section=.data', '--strip-symbol=main',
                    a.obf, data_o], capture_output=True, text=True)
    extra = [data_o] if os.path.exists(data_o) else []

    clean_o = os.path.join(d, 'clean_ren.o')
    subprocess.run(['objcopy', '--redefine-sym', 'main=clean_main', a.clean, clean_o],
                   capture_output=True, text=True)
    if not os.path.exists(clean_o):
        clean_o = a.clean
    hpath = os.path.join(d, 'h.c')
    proto = ', '.join(['unsigned long'] * a.argc)
    call = 'a, b' if a.argc == 2 else 'a'
    open(hpath, 'w').write(HARNESS % {'func': a.func, 'proto': proto, 'call': call})
    r = subprocess.run(['gcc', '-w', '-o', os.path.join(d, 'test'), hpath,
                        clean_o, os.path.join(d, 'rebuilt.o')] + extra,
                       capture_output=True, text=True)
    if r.returncode != 0:
        print('      FAILED to link:')
        print('       ', r.stderr.strip()[:300])
        return 4
    print('      linked')

    print(f'[5/5] running {a.trials} random inputs through both')
    r = subprocess.run([os.path.join(d, 'test'), '1', str(a.trials)],
                       capture_output=True, text=True)
    print('      ' + r.stdout.strip().replace('\n', '\n      '))
    if not a.keep:
        subprocess.run(['rm', '-rf', d])
    else:
        print(f'      artifacts in {d}')
    if r.returncode == 0:
        return 0
    return 5


if __name__ == '__main__':
    sys.exit(main())
