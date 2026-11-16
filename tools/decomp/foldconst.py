#!/usr/bin/env python3
"""
Find opaque constants in decompiled bodies and fold them.

Verified at vgk .grfn1 0x143551b48: a four-term MBA whose two multiplied
constants sum to exactly 2^64 collapses to a constant regardless of its inputs.
Scanning for that pair says 77.5% of .grfn1 functions contain one -- but the
pair is a NECESSARY condition, not a sufficient one, and a signature that fires
on three quarters of the corpus is exactly the kind of thing that looks like a
result and is not.

So this does not trust the signature. It evaluates.

For each `lhs = expr;` it extracts the free variables, evaluates the expression
over random 64-bit assignments, and calls it opaque only if every assignment
yields the same value. That is a test the construct can fail, which the pattern
match is not.

Scope is stated rather than assumed: only expressions built from
`~ & | ^ + - * >> <<`, integer literals and plain identifiers are evaluated.
Anything with a cast, a dereference, a call or an array index is REPORTED AS
SKIPPED, not silently treated as non-opaque -- otherwise the denominator lies.

    foldconst.py <corpus-dir> [--limit N] [--trials N]
"""
import argparse
import ast
import os
import random
import re
import sys

M = (1 << 64) - 1
TWO64 = 1 << 64

ASSIGN = re.compile(r'^\s*([A-Za-z_]\w*)\s*=\s*(.+)$', re.S)
COMMENT = re.compile(r'/\*.*?\*/|//[^\n]*', re.S)


def strip_comments(text):
    """Remove C comments before splitting on `;`.

    angr annotates every declaration with the register it came from
    (`unsigned long v5;  // rdx`), so the text between two semicolons starts
    with that comment and ASSIGN -- anchored at the start -- never matches the
    statement after it. That silently hid the very expression this tool exists
    to find, including in the file it was validated against.
    """
    return COMMENT.sub(' ', text)
IDENT = re.compile(r'\b([A-Za-z_]\w*)\b')
# Things this evaluator cannot model, and must not pretend to. Precise, because
# the first version excluded ANY parenthesis in order to exclude casts -- which
# threw out every MBA expression in the corpus, including the one this tool was
# built from, and reported "0 opaque" with total confidence. A filter that
# removes the positive cases cannot fail.
# Casts to a plain integer type are MODELLED, not rejected: `(unsigned int)v5`
# is a mask and `(char)v5` a sign-extension, and both are load-bearing -- the
# offsets in .grfn1 are computed as `(unsigned int)v5 * N`. Only pointer casts
# and casts to types this tool does not know are unsupported.
INT_CASTS = {
    'unsigned char': (8, False),  'char': (8, True),   'signed char': (8, True),
    'unsigned short': (16, False), 'short': (16, True),
    'unsigned int': (32, False),  'int': (32, True),   'unsigned': (32, False),
    'unsigned long': (64, False), 'long': (64, True),
    'unsigned long long': (64, False), 'long long': (64, True),
}
INT_CAST_RE = re.compile(r'\(\s*(' + '|'.join(
    sorted(INT_CASTS, key=len, reverse=True)) + r')\s*\)')
# Only casts this tool cannot model: pointer casts, and casts to a type it does
# not know. It must NOT match a parenthesised variable -- the catch-all
# `[A-Za-z_]\w*` alternative an earlier version had made `~(v3)` look like a cast
# to type `v3`, so every MBA expression was rejected and the tool reported zero
# opaque constants in a file where one had already been proved by hand.
CAST = re.compile(
    r'\(\s*(?:unsigned|signed|const)\s+[\w ]*\**\s*\)'      # (unsigned foo *)
    r'|\(\s*(?:long long|long|short|char|int|void|__int\d+|_Bool|'
    r'struct_\d+)\s*\**\s*\)'                                # (int), (void *)
    r'|\(\s*[A-Za-z_]\w*\s*\*+\s*\)')                       # (foo *)
CALL = re.compile(r'\b[A-Za-z_]\w*\s*\(')
OTHER = re.compile(r'[\[\]]|->|\.\w')


def lower_casts(expr):
    """`(unsigned int)x` -> `_c32u(x)`, so the evaluator sees a normal call."""
    return INT_CAST_RE.sub(
        lambda m: '_c%d%s' % (INT_CASTS[m.group(1)][0],
                              's' if INT_CASTS[m.group(1)][1] else 'u'), expr)


def unsupported(expr):
    """True if the expression uses something outside the evaluated subset.

    Order matters: a cast `(unsigned int)x` and a call `f(x)` both look like an
    identifier next to a paren, so casts are matched first and removed before
    the call test runs.
    """
    if OTHER.search(expr):
        return True
    expr = lower_casts(expr)
    if CAST.search(expr):
        return True
    stripped = re.sub(r'\b_c\d+[su]\s*\(', ' (', CAST.sub(' ', expr))
    return bool(CALL.search(stripped))


def free_vars(expr):
    return sorted(set(IDENT.findall(expr)))


class Eval(ast.NodeVisitor):
    """Evaluate the C expression as Python with 64-bit wraparound.

    C's `~`, `+`, `*` on unsigned long long are Python's with a mask applied at
    every step; `>>` and `<<` need the shift count masked to 63 because x86
    shifts do that and C leaves it undefined.
    """
    def __init__(self, env): self.env = env
    def visit_BinOp(self, n):
        a = self.visit(n.left)
        b = self.visit(n.right)
        o = n.op
        if isinstance(o, ast.Add):     return (a + b) & M
        if isinstance(o, ast.Sub):     return (a - b) & M
        if isinstance(o, ast.Mult):    return (a * b) & M
        if isinstance(o, ast.BitAnd):  return a & b
        if isinstance(o, ast.BitOr):   return a | b
        if isinstance(o, ast.BitXor):  return a ^ b
        if isinstance(o, ast.RShift):  return (a >> (b & 63)) & M
        if isinstance(o, ast.LShift):  return (a << (b & 63)) & M
        raise ValueError('op')
    def visit_UnaryOp(self, n):
        v = self.visit(n.operand)
        if isinstance(n.op, ast.Invert): return (~v) & M
        if isinstance(n.op, ast.USub):   return (-v) & M
        if isinstance(n.op, ast.UAdd):   return v
        raise ValueError('unop')
    def visit_Constant(self, n):
        if not isinstance(n.value, int): raise ValueError('const')
        return n.value & M
    def visit_Name(self, n):
        if n.id not in self.env: raise ValueError('name')
        return self.env[n.id]
    def visit_Call(self, n):
        # only the cast pseudo-functions lower_casts() introduced
        if not isinstance(n.func, ast.Name) or len(n.args) != 1:
            raise ValueError('call')
        nm = n.func.id
        if len(nm) < 4 or not nm.startswith('_c'):
            raise ValueError('call')
        bits = int(nm[2:-1])
        sign = nm[-1] == 's'
        v = self.visit(n.args[0]) & ((1 << bits) - 1)
        if sign and v >> (bits - 1):
            v -= 1 << bits
        return v & M
    def visit_Expression(self, n): return self.visit(n.body)
    def generic_visit(self, n): raise ValueError(type(n).__name__)


def strip_suffixes(expr):
    return re.sub(r'\b(\d+)(?:[uUlL]+)\b', r'\1', expr)


def is_opaque(expr, trials, rnd):
    """Constant for every assignment, or None. Also returns the free vars."""
    fv = [v for v in free_vars(expr) if not v.startswith('_c')]
    if not fv:
        return None, fv, 'no-vars'
    try:
        tree = ast.parse(lower_casts(strip_suffixes(expr)), mode='eval')
    except SyntaxError:
        return None, fv, 'parse'
    vals = set()
    for _ in range(trials):
        env = {v: rnd.getrandbits(64) for v in fv}
        try:
            vals.add(Eval(env).visit(tree))
        except (ValueError, RecursionError, ZeroDivisionError):
            return None, fv, 'eval'
        if len(vals) > 1:
            return None, fv, 'varies'
    return vals.pop(), fv, 'opaque'


def has_pair(expr):
    cs = set()
    for m in re.finditer(r'\b(\d{6,20})\b|\b0x([0-9a-fA-F]{8,16})\b', expr):
        cs.add(int(m.group(1) or 0) or int(m.group(2), 16))
    return any(TWO64 - k in cs for k in cs if k < TWO64 - k)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('corpus')
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--trials', type=int, default=64)
    ap.add_argument('--report', help='write opaque constants found, one per line')
    a = ap.parse_args()

    files = sorted(os.path.join(r, f)
                   for r, _, fs in os.walk(a.corpus) for f in fs if f.endswith('.c'))
    if a.limit:
        files = files[:a.limit]
    rnd = random.Random(0)

    stats = dict(stmts=0, evaluable=0, opaque=0, varies=0, skipped=0,
                 pair_and_opaque=0, pair_not_opaque=0, opaque_no_pair=0)
    files_with_opaque = set()
    out = []
    for p in files:
        try:
            txt = open(p).read()
        except Exception:
            continue
        for stmt in strip_comments(txt).split(';'):
            m = ASSIGN.match(stmt)
            if not m:
                continue
            rhs = m.group(2).strip()
            if not rhs or len(rhs) > 200000:
                continue
            stats['stmts'] += 1
            if unsupported(rhs):
                stats['skipped'] += 1
                continue
            stats['evaluable'] += 1
            val, fv, why = is_opaque(rhs, a.trials, rnd)
            pair = has_pair(rhs)
            if val is not None:
                stats['opaque'] += 1
                files_with_opaque.add(p)
                stats['pair_and_opaque' if pair else 'opaque_no_pair'] += 1
                out.append(f'{p}\t{m.group(1)}\t{val:#x}\t{len(fv)}')
            else:
                if why == 'varies':
                    stats['varies'] += 1
                    if pair:
                        stats['pair_not_opaque'] += 1
                else:
                    stats['skipped'] += 1
                    stats['evaluable'] -= 1

    n = len(files)
    print(f'{a.corpus}: {n:,} files, {a.trials} random trials per expression')
    print(f'  assignment statements        : {stats["stmts"]:,}')
    print(f'  evaluable by this subset     : {stats["evaluable"]:,}'
          f'   (skipped {stats["skipped"]:,} with casts/derefs/calls)')
    print(f'  OPAQUE (constant for all)    : {stats["opaque"]:,}')
    print(f'  genuinely variable           : {stats["varies"]:,}')
    print(f'  files with >=1 opaque const  : {len(files_with_opaque):,} '
          f'({100.0*len(files_with_opaque)/max(n,1):.1f}%)')
    print()
    print('  the additive-inverse pair as a predictor of opacity:')
    print(f'    pair present AND opaque    : {stats["pair_and_opaque"]:,}')
    print(f'    pair present, NOT opaque   : {stats["pair_not_opaque"]:,}')
    print(f'    opaque with NO pair        : {stats["opaque_no_pair"]:,}')
    if a.report:
        open(a.report, 'w').write('\n'.join(out) + '\n')
        print(f'\n  wrote {a.report}')


if __name__ == '__main__':
    sys.setrecursionlimit(100000)
    raise SystemExit(main())
