#!/usr/bin/env python3
"""
Score Simplifier (mazeworks, C#/.NET) on the same Tigress ground truth used for
GAMBA and SiMBA, so the three are directly comparable.

The cases are chosen to be discriminating: each one is already known to separate
the other two tools, so a result here is informative rather than confirmatory.

  Simplifier.exe lives on the Windows side; pass its path or set SIMPLIFIER_EXE.
"""
import argparse
import os
import random
import re
import subprocess
import sys
import time

M = (1 << 64) - 1

A = '((x|y)<<1)-(x^y)'
B = '(x|(y<<3))-(x&(y<<3))'
MUL = '(a&7)*(a|7)+(a&~7)*(~a&7)'
_X = f'((({A})&7)*(({A})|7)+(({A})&~7)*(~({A})&7))'
_Y = f'(((~({B})|65535)+({B}))+1)'
MIX = f'(((({_X})&~{_Y})+(({_X})&~{_Y}))-(({_X})^{_Y})|3735928559)-(((({_X})&~{_Y})+(({_X})&~{_Y}))-(({_X})^{_Y})&3735928559)'
_P = '((((~x|15)+x)+1)-5)+(1<<63)'
STATUS = f'((({_P})-((({_P})+({_P}))&(({_P})>>63)))>>63)&1'


def truth_mul(a):  return (a * 7) & M
def truth_mix(x, y):
    a = (x + y) & M
    b = (x ^ ((y << 3) & M)) & M
    return ((((a * 7) & M) - (b & 0xffff)) ^ 0xdeadbeef) & M
def truth_status(x): return 1 if (x & 0xf) == 5 else 0
def truth_shr(x):    return x >> 1

CASES = [
    # label,              expression, vars,        oracle,        who-fails-today
    ('multiply',          MUL,        ['a'],       truth_mul,     'GAMBA fails; SiMBA correct'),
    ('whole mix',         MIX,        ['x', 'y'],  truth_mix,     'GAMBA correct; SiMBA WRONG'),
    ('right shift x>>1',  'x>>1',     ['x'],       truth_shr,     'GAMBA refuses; SiMBA WRONG (returns 0)'),
    ('status (vgk shape)',STATUS,     ['x'],       truth_status,  'GAMBA cannot parse; SiMBA untrusted'),
]


def run(exe, expr, bits=64, timeout=900):
    t0 = time.time()
    try:
        r = subprocess.run([exe, expr, '-b', str(bits)],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, timeout, 'timeout'
    dt = time.time() - t0
    out = None
    for line in (r.stdout or '').splitlines():
        m = re.search(r'Simplified to:\s*(.*)', line)
        if m:
            out = m.group(1).strip()
    err = (r.stderr or '').strip().splitlines()
    return out, dt, (err[-1] if err and out is None else '')


def to_py(e):
    return e.replace('~', '~')  # already Python-compatible for our operator set


def check(expr, varnames, oracle, samples=4000):
    rng = random.Random(23)
    for _ in range(samples):
        env = {v: rng.getrandbits(64) for v in varnames}
        env['__builtins__'] = {}
        try:
            got = eval(to_py(expr), dict(env)) & M
        except Exception as ex:
            return f'eval error: {ex}'
        want = oracle(*[env[v] for v in varnames]) & M
        if got != want:
            return f'WRONG (e.g. {[hex(env[v]) for v in varnames]})'
    return 'CORRECT'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', default=os.environ.get('SIMPLIFIER_EXE'))
    a = ap.parse_args()
    if not a.exe or not os.path.exists(a.exe):
        raise SystemExit('need --exe /path/to/Simplifier.exe (or SIMPLIFIER_EXE)')

    print(f"{'case':22s} {'time':>7s}  result")
    print('-' * 96)
    for label, expr, vs, oracle, note in CASES:
        out, dt, err = run(a.exe, expr)
        if out is None:
            print(f'{label:22s} {dt:6.1f}s  NO RESULT  {err[:50]}')
        else:
            verdict = check(out, vs, oracle)
            short = out if len(out) <= 46 else out[:43] + '...'
            print(f'{label:22s} {dt:6.1f}s  {verdict:8s}  {short}')
        print(f'{"":22s} {"":7s}  (today: {note})')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
