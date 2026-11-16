#!/usr/bin/env python3
"""
binary -> angr decompiler -> GAMBA -> simplified expression.

The obvious route -- symbolically execute and hand claripy's AST to GAMBA --
does not work. claripy decomposes every shift and mask into bit-slice algebra
(37 Extract and 22 Concat nodes for one small function), and reassembling
GAMBA-grammar shifts out of that is its own problem.

angr's decompiler emits `+ - * & | ^ ~` directly, with no Extract/Concat and
often no shifts at all, which is inside GAMBA's grammar. So the useful bridge is
through the decompiler, not the solver.

Scope: straight-line single-assignment leaf functions -- which is what an MBA
arithmetic body is. Anything with control flow is reported, not mangled.

    gamba_bridge.py obf.o mix
"""
import argparse
import logging
import os
import re
import subprocess
import sys
import time

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'eval'))
from casts import rewrite as rewrite_casts, UnsupportedCast
from atoms import abstract as abstract_atoms, concretize as concretize_atoms

GAMBA = os.environ.get(
    'GAMBA_SRC', os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'vendor/gamba/src/simplify_general.py'))

# Casts the decompiler emits. Each is a width truncation; stripping is only safe
# when the value is subsequently masked inside that width, which is the case for
# the sub-register reads MBA code produces. The concrete check at the end is
# what actually validates it -- if a strip changes semantics, it is caught.
CAST = re.compile(r'\((?:unsigned\s+)?(?:char|short|int|long|long\s+long)\s*\)')


def decompile(path, func):
    proj = angr.Project(path, auto_load_libs=False)
    cfg = proj.analyses.CFGFast(normalize=True)
    f = proj.kb.functions.function(name=func)
    if f is None:
        raise SystemExit(f'{path}: no function {func!r}')
    d = proj.analyses.Decompiler(f, cfg=cfg.model)
    if not d.codegen:
        raise SystemExit(f'{func}: decompiler produced no output')
    return d.codegen.text


CONTROL = re.compile(r'\b(if|else|while|for|goto|switch|do)\b')


def inline(c_text):
    """Fold `vN = expr;` assignments into the return expression."""
    body = c_text[c_text.index('{') + 1:c_text.rindex('}')]
    body = re.sub(r'//[^\n]*', '', body)          # strip trailing comments
    if CONTROL.search(body):
        raise SystemExit(
            'function has control flow -- this bridge handles straight-line '
            'bodies only. Slice to a branch-free region first.')
    assigns = []
    ret = None
    for stmt in body.split(';'):
        s = ' '.join(stmt.split())
        if not s or s.startswith(('unsigned', 'long', 'int', 'char', 'short')) and '=' not in s:
            continue
        m = re.match(r'^return\s+(.*)$', s)
        if m:
            ret = m.group(1)
            continue
        m = re.match(r'^(?:[\w\s]*?\b)?(v\d+)\s*=\s*(.*)$', s)
        if m:
            assigns.append((m.group(1), m.group(2)))
    if ret is None:
        raise SystemExit('no return statement found -- not a straight-line body')
    for name, val in reversed(assigns):
        ret = re.sub(rf'\b{name}\b', f'({val})', ret)
    # `&v0` is a stack address, not an unresolved temporary -- exclude it
    # before deciding the inlining failed.
    probe = re.sub(r'&\s*[A-Za-z_]\w*', '', ret)
    if re.search(r'\bv\d+\b', probe):
        raise SystemExit(f'unresolved temporaries remain: {ret[:120]}')
    return ret


def to_gamba(expr):
    try:
        expr = rewrite_casts(expr)
    except UnsupportedCast as e:
        raise Unconvertible(str(e))
    expr = re.sub(r'0x([0-9a-fA-F]+)', lambda m: str(int(m.group(1), 16)), expr)
    expr = expr.replace('ULL', '').replace('LL', '').replace('UL', '').replace('U', '')
    return ' '.join(expr.split())


def gamba(expr, bits=64, timeout=900):
    t0 = time.time()
    try:
        r = subprocess.run([sys.executable, GAMBA, '-b', str(bits), expr],
                           capture_output=True, text=True, timeout=timeout,
                           cwd=os.path.dirname(os.path.dirname(GAMBA)))
    except subprocess.TimeoutExpired:
        return None, timeout
    for line in r.stdout.splitlines():
        if 'simplified to' in line:
            return line.split('simplified to', 1)[1].strip(), time.time() - t0
    return None, time.time() - t0


def against_binary(path, func, expr, nargs, samples=40):
    """Check the expression against the ACTUAL binary, not against our own
    extraction of it.

    Verifying the simplified form against the inlined C only proves GAMBA did
    not change what we handed it -- it says nothing about whether the inlining
    and cast-stripping were faithful. Running the real function closes that.
    """
    import random
    import claripy
    M = (1 << 64) - 1
    proj = angr.Project(path, auto_load_libs=False)
    sym = proj.loader.find_symbol(func)
    rng = random.Random(11)
    for _ in range(samples):
        vals = [rng.getrandbits(64) for _ in range(nargs)]
        st = proj.factory.call_state(
            sym.rebased_addr, *[claripy.BVV(v, 64) for v in vals])
        smgr = proj.factory.simulation_manager(st)
        smgr.run()
        if not smgr.deadended:
            return 'binary did not return'
        actual = smgr.deadended[0].solver.eval(smgr.deadended[0].regs.rax) & M
        env = {f'a{i}': v for i, v in enumerate(vals)}
        env['__builtins__'] = {}
        try:
            got = eval(expr, env) & M
        except Exception as e:
            return f'eval error: {e}'
        if got != actual:
            return f'MISMATCH on {vals}: expr={got:#x} binary={actual:#x}'
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary')
    ap.add_argument('func')
    ap.add_argument('--bits', type=int, default=64)
    ap.add_argument('--show-c', action='store_true')
    a = ap.parse_args()

    c = decompile(a.binary, a.func)
    if a.show_c:
        print(c)
    expr = to_gamba(inline(c))
    print(f'{a.binary}:{a.func}')
    print(f'  decompiled+inlined : {len(expr)} chars')

    # Abstract what GAMBA's grammar cannot express (>>, &stack_local) into
    # fresh variables, simplify around them, then substitute back.
    absexpr, amap = abstract_atoms(expr)
    out, dt = gamba(absexpr, a.bits)
    if out is not None:
        out = concretize_atoms(out, amap)
    if out is None:
        print(f'  GAMBA: no result in {dt:.0f}s')
        return 1
    print(f'  GAMBA ({dt:.1f}s)      : {len(out)} chars')
    print(f'  => {out}')
    nargs = len(set(re.findall(r'\ba(\d+)\b', expr))) or 2
    ok = against_binary(a.binary, a.func, out, nargs)
    print(f'  vs actual binary   : '
          f'{"MATCHES" if ok is True else ok}')
    if ok is True:
        return 0
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
