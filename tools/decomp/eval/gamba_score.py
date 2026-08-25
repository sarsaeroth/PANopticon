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
import subprocess, sys, time, os

GAMBA = '/home/pgclark/PANopticon/vendor/gamba/src/simplify_general.py'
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


def gamba(expr, bits=64, timeout=300):
    t0 = time.time()
    try:
        r = subprocess.run([PY_EXE, GAMBA, '-b', str(bits), expr],
                           capture_output=True, text=True, timeout=timeout,
                           cwd=os.path.dirname(os.path.dirname(GAMBA)))
    except subprocess.TimeoutExpired:
        return None, timeout
    dt = time.time() - t0
    for line in r.stdout.splitlines():
        if 'simplified to' in line:
            return line.split('simplified to', 1)[1].strip(), dt
    return None, dt


def equivalent(e1, e2, bits=64):
    """Prove e1 == e2 for all inputs, via z3. Returns True/False/None(unknown)."""
    import z3
    names = sorted({t for e in (e1, e2)
                    for t in __import__('re').findall(r'[A-Za-z_]\w*', e)})
    env = {n: z3.BitVec(n, bits) for n in names}
    env['__builtins__'] = {}
    try:
        v1, v2 = eval(e1, env), eval(e2, env)
    except Exception as ex:
        return None
    s = z3.Solver(); s.set('timeout', 60000)
    s.add(v1 != v2)
    r = s.check()
    if r == z3.unsat:
        return True
    if r == z3.sat:
        return False
    return None


def main():
    print(f"{'case':28s} {'GAMBA output':26s} {'time':>7s}  verdict")
    print('-' * 78)
    npass = 0
    for label, mba, truth in CASES:
        out, dt = gamba(mba)
        if out is None:
            print(f"{label:28s} {'(no result)':26s} {dt:6.1f}s  FAIL")
            continue
        eq = equivalent(out, truth)
        verdict = {True: 'PASS', False: 'WRONG', None: 'unproven'}[eq]
        npass += (eq is True)
        print(f"{label:28s} {out[:26]:26s} {dt:6.1f}s  {verdict}"
              + ('' if eq is True else f"   (truth: {truth})"))
    print('-' * 78)
    print(f"{npass}/{len(CASES)} provably correct")
    return 0 if npass == len(CASES) else 1


if __name__ == '__main__':
    raise SystemExit(main())
