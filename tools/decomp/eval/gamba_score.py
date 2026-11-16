#!/usr/bin/env python3
"""
Score GAMBA against the Tigress ground truth in this directory.

Every expression below was emitted by Tigress `EncodeArithmetic` into obf.c,
and the ground truth beside it is the original C we wrote. So this is not a
benchmark of GAMBA against its own paper's dataset -- it is a check against
obfuscation we generated, whose answer we know independently.

A case passes only if GAMBA's output is *provably* equivalent to the ground
truth over all 64-bit inputs, not merely string-equal: GAMBA is free to emit any
equivalent form.
"""
import re
import subprocess
import sys
import time
import os

GAMBA = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))), 'vendor/gamba/src/simplify_general.py')
PY_EXE = sys.executable

# (label, MBA as Tigress emitted it, ground truth as we wrote it)
CASES = [
    ('a = x + y',
     '((x|y)<<1)-(x^y)',
     'x+y'),
    ('b = x ^ (y<<3)',
     '(x|(y<<3))-(x&(y<<3))',
     'x^(y<<3)'),
    ('mask: b & 0xffff',
     '((~b|65535)+b)+1',
     'b&65535'),
    ('multiply: a * 7',
     '(a&7)*(a|7)+(a&~7)*(~a&7)',
     'a*7'),
    ('xor const: c ^ 0xdeadbeef',
     '(c|3735928559)-(c&3735928559)',
     'c^3735928559'),
    ('subtract: X - Y',
     '((X&~Y)+(X&~Y))-(X^Y)',
     'X-Y'),
]


def main():
    print(f"{'case':28s} {'GAMBA output':26s} {'time':>7s}  verdict")
    print('-' * 78)
    npass = 0
    for label, mba, truth in CASES:
        # run GAMBA on the obfuscated expression
        bits = 64
        timeout = 300
        out = None
        t0 = time.time()
        try:
            r = subprocess.run([PY_EXE, GAMBA, '-b', str(bits), mba],
                               capture_output=True, text=True, timeout=timeout,
                               cwd=os.path.dirname(os.path.dirname(GAMBA)))
            dt = time.time() - t0
            for line in r.stdout.splitlines():
                if 'simplified to' in line:
                    out = line.split('simplified to', 1)[1].strip()
                    break
        except subprocess.TimeoutExpired:
            dt = timeout
        if out is None:
            print(f"{label:28s} {'(no result)':26s} {dt:6.1f}s  FAIL")
            continue

        # prove GAMBA's output equal to the truth for all inputs, via z3:
        # True / False / None (unknown)
        import z3
        name_set = set()
        for e in (out, truth):
            for t in re.findall(r'[A-Za-z_]\w*', e):
                name_set.add(t)
        env = {}
        for name in sorted(name_set):
            env[name] = z3.BitVec(name, bits)
        env['__builtins__'] = {}
        eq = None
        try:
            v1 = eval(out, env)
            v2 = eval(truth, env)
            evaluated = True
        except Exception:
            evaluated = False
        if evaluated:
            solver = z3.Solver()
            solver.set('timeout', 60000)
            solver.add(v1 != v2)
            check = solver.check()
            if check == z3.unsat:
                eq = True
            elif check == z3.sat:
                eq = False

        if eq is True:
            verdict = 'PASS'
            npass += 1
            note = ''
        elif eq is False:
            verdict = 'WRONG'
            note = f"   (truth: {truth})"
        else:
            verdict = 'unproven'
            note = f"   (truth: {truth})"
        print(f"{label:28s} {out[:26]:26s} {dt:6.1f}s  {verdict}" + note)
    print('-' * 78)
    print(f"{npass}/{len(CASES)} provably correct")
    if npass == len(CASES):
        return 0
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
