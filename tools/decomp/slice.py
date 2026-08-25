#!/usr/bin/env python3
"""
Path-enumeration slicing: recover a function as (guard -> value) pairs.

The bridge refuses control flow, which is 51% of our corpus refusals. But the
obstacle is only that a *whole function* with branches has no single expression.
Individual paths do. So enumerate paths to every return: each one is branch-free
by construction, and the function is the disjunction of (path condition, return
value) pairs.

This is technique-level rather than tool-level. It never inspects the CFG shape,
only execution semantics, so control-flow flattening and virtualization -- which
exist precisely to make the CFG unreadable -- do not interfere: a dispatch loop
still terminates at a return with the right value.

    slice.py obf.o t_pred --args 1
"""
import argparse, logging, os, re, subprocess, sys, time

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr, claripy

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'eval'))
from casts import rewrite as rewrite_casts, UnsupportedCast   # noqa: E402

M = (1 << 64) - 1
GAMBA = '/home/pgclark/PANopticon/vendor/gamba/src/simplify_general.py'


def enumerate_paths(path, func, nargs, max_states=64, max_steps=4000,
                    timeout=600):
    """Run to every return. Returns (paths, argv, note)."""
    proj = angr.Project(path, auto_load_libs=False)
    sym = proj.loader.find_symbol(func)
    if sym is None:
        raise SystemExit(f'{path}: no symbol {func!r}')
    argv = [claripy.BVS(f'a{i}', 64, explicit_name=True) for i in range(nargs)]
    st = proj.factory.call_state(sym.rebased_addr, *argv)
    # Unconstrained reads should become fresh symbols, not errors: obfuscated
    # code reads scratch it never wrote.
    st.options.add(angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY)
    st.options.add(angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS)
    smgr = proj.factory.simulation_manager(st)

    t0, steps, note = time.time(), 0, ''
    while smgr.active and steps < max_steps:
        if time.time() - t0 > timeout:
            note = f'timeout after {steps} steps'
            break
        if len(smgr.active) + len(smgr.deadended) > max_states:
            note = f'state cap ({max_states}) hit'
            break
        smgr.step()
        steps += 1
    if smgr.active and not note:
        note = f'step cap ({max_steps}) hit'

    out = []
    for s in smgr.deadended:
        out.append((list(s.solver.constraints), s.regs.rax, s))
    return out, argv, note


def to_gamba(expr_text):
    e = rewrite_casts(expr_text)
    e = re.sub(r'0x([0-9a-fA-F]+)', lambda m: str(int(m.group(1), 16)), e)
    return ' '.join(e.split())


def gamba(expr, timeout=180):
    try:
        r = subprocess.run([sys.executable, GAMBA, '-b', '64', expr],
                           capture_output=True, text=True, timeout=timeout,
                           cwd=os.path.dirname(os.path.dirname(GAMBA)))
    except subprocess.TimeoutExpired:
        return None
    for line in r.stdout.splitlines():
        if 'simplified to' in line:
            return line.split('simplified to', 1)[1].strip()
    return None


def witness(guard_terms, argv, nargs):
    """A concrete input satisfying the guard, or None if unsatisfiable."""
    s = claripy.Solver()
    for g in guard_terms:
        s.add(g)
    try:
        if not s.satisfiable():
            return None
        return [s.eval(v, 1)[0] for v in argv]
    except Exception:
        return None


def witnesses(guard_terms, argv, nargs, n=6):
    """Up to n DISTINCT inputs satisfying the guard.

    One witness can agree with the oracle by coincidence; several cannot, and
    'recovered' has to mean recovered.
    """
    s = claripy.Solver()
    for g in guard_terms:
        s.add(g)
    out = []
    try:
        for _ in range(n):
            if not s.satisfiable():
                break
            vals = [s.eval(v, 1)[0] for v in argv]
            out.append(vals)
            # block this exact assignment so the next model differs
            s.add(claripy.Or(*[argv[i] != vals[i] for i in range(nargs)]))
    except Exception:
        pass
    return out


def oracle(clean_path, func, vals):
    """What the CLEAN binary returns on these inputs -- the ground truth."""
    proj = angr.Project(clean_path, auto_load_libs=False)
    sym = proj.loader.find_symbol(func)
    st = proj.factory.call_state(sym.rebased_addr,
                                 *[claripy.BVV(v, 64) for v in vals])
    smgr = proj.factory.simulation_manager(st)
    smgr.run()
    if not smgr.deadended:
        return None
    d = smgr.deadended[0]
    return d.solver.eval(d.regs.rax) & M


def split_ite(cond_stack, val, depth=0, limit=8):
    """Decompose If(c,t,e) into (guard, value) pairs.

    Compilers and obfuscators both emit branchless selects, so a function with
    no CFG branch can still be a decision tree -- the condition just lives in
    the value instead. vgk's branch density is 0.3-0.9%, so this is the common
    case there, not the exception.
    """
    val = claripy.simplify(val)
    if depth < limit and val.op == 'If':
        c, t, e = val.args
        return (split_ite(cond_stack + [c], t, depth + 1, limit)
                + split_ite(cond_stack + [claripy.Not(c)], e, depth + 1, limit))
    return [(list(cond_stack), val)]


def describe_guard(state, argv):
    """A readable-ish rendering of the path condition."""
    cons = [c for c in state.solver.constraints]
    if not cons:
        return 'true'
    conj = claripy.And(*cons) if len(cons) > 1 else cons[0]
    return str(claripy.simplify(conj))[:200]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary')
    ap.add_argument('func')
    ap.add_argument('--args', type=int, default=2)
    ap.add_argument('--max-states', type=int, default=64)
    ap.add_argument('--timeout', type=int, default=600)
    ap.add_argument('--verify-against', help='clean .o to check each path against')
    a = ap.parse_args()

    t0 = time.time()
    paths, argv, note = enumerate_paths(a.binary, a.func, a.args,
                                        max_states=a.max_states,
                                        timeout=a.timeout)
    print(f'{a.binary}:{a.func}  {len(paths)} path(s) in {time.time()-t0:.1f}s'
          + (f'  [{note}]' if note else ''))
    if not paths:
        print('  no returning path found')
        return 1

    n = 0
    nverified, ntested = [0], [0]
    for cons, rax, state in paths:
        for guard_extra, val in split_ite(list(cons), rax):
            n += 1
            if val.concrete:
                kind, rendered = 'const', f'{val.concrete_value:#x}'
            else:
                kind = 'expr'
                t = str(val)
                rendered = t if len(t) < 80 else t[:77] + '...'
            if guard_extra:
                g = claripy.And(*guard_extra) if len(guard_extra) > 1 else guard_extra[0]
                gs = str(claripy.simplify(g))
                gs = gs if len(gs) < 150 else gs[:147] + '...'
            else:
                gs = 'true'
            print(f'  [{n}] guard = {gs}')
            print(f'      value ({kind}) = {rendered}')
            if a.verify_against:
                w = witness(guard_extra, argv, a.args)
                if w is None:
                    print('      verify: guard UNSAT -- dead path')
                    continue
                want = oracle(a.verify_against, a.func, w)
                if val.concrete:
                    got = val.concrete_value & M
                    ok = (got == want)
                    print(f'      verify: witness {[hex(x) for x in w]} -> '
                          f'clean={want:#x} sliced={got:#x} '
                          f'{"MATCH" if ok else "MISMATCH"}')
                    nverified[0] += ok
                    ntested[0] += 1
                else:
                    print(f'      verify: symbolic value; witness '
                          f'{[hex(x) for x in w]} -> clean={want:#x}')
    print(f'  -> {n} (guard, value) pair(s)'
          + (f'; {nverified[0]}/{ntested[0]} constant paths verified'
             if a.verify_against and ntested[0] else ''))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
