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
import argparse
import logging
import time

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
import claripy


M = (1 << 64) - 1


def enumerate_paths(path, func, nargs, max_states=64, max_steps=4000,
                    timeout=600):
    """Run to every return. Returns (paths, argv, note)."""
    proj = angr.Project(path, auto_load_libs=False)
    sym = proj.loader.find_symbol(func)
    if sym is None:
        raise SystemExit(f'{path}: no symbol {func!r}')
    argv = []
    for i in range(nargs):
        argv.append(claripy.BVS(f'a{i}', 64, explicit_name=True))
    st = proj.factory.call_state(sym.rebased_addr, *argv)
    # Unconstrained reads should become fresh symbols, not errors: obfuscated
    # code reads scratch it never wrote.
    st.options.add(angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY)
    st.options.add(angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS)
    smgr = proj.factory.simulation_manager(st)

    t0 = time.time()
    steps = 0
    note = ''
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
            vals = []
            for v in argv:
                vals.append(s.eval(v, 1)[0])
            out.append(vals)
            # block this exact assignment so the next model differs
            differs = []
            for i in range(nargs):
                differs.append(argv[i] != vals[i])
            s.add(claripy.Or(*differs))
    except Exception:
        pass
    return out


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
    if note:
        note_text = f'  [{note}]'
    else:
        note_text = ''
    print(f'{a.binary}:{a.func}  {len(paths)} path(s) in {time.time()-t0:.1f}s'
          + note_text)
    if not paths:
        print('  no returning path found')
        return 1

    n = 0
    nverified = [0]
    ntested = [0]
    for cons, rax, state in paths:
        for guard_extra, val in split_ite(list(cons), rax):
            n += 1
            if val.concrete:
                kind = 'const'
                rendered = f'{val.concrete_value:#x}'
            else:
                kind = 'expr'
                t = str(val)
                if len(t) < 80:
                    rendered = t
                else:
                    rendered = t[:77] + '...'
            if guard_extra:
                if len(guard_extra) > 1:
                    g = claripy.And(*guard_extra)
                else:
                    g = guard_extra[0]
                gs = str(claripy.simplify(g))
                if len(gs) >= 150:
                    gs = gs[:147] + '...'
            else:
                gs = 'true'
            print(f'  [{n}] guard = {gs}')
            print(f'      value ({kind}) = {rendered}')
            if a.verify_against:
                # a concrete input satisfying the guard, or None if unsatisfiable
                w = None
                solver = claripy.Solver()
                for g in guard_extra:
                    solver.add(g)
                try:
                    if solver.satisfiable():
                        w = []
                        for v in argv:
                            w.append(solver.eval(v, 1)[0])
                except Exception:
                    w = None
                # release the solver here, where the original helper's frame
                # ended: claripy recycles solver state, and keeping it alive
                # changes which model z3 hands back on the next path
                del solver
                if w is None:
                    print('      verify: guard UNSAT -- dead path')
                    continue

                # what the CLEAN binary returns on that input -- ground truth
                clean_proj = angr.Project(a.verify_against, auto_load_libs=False)
                sym = clean_proj.loader.find_symbol(a.func)
                call_args = []
                for v in w:
                    call_args.append(claripy.BVV(v, 64))
                st = clean_proj.factory.call_state(sym.rebased_addr, *call_args)
                smgr = clean_proj.factory.simulation_manager(st)
                smgr.run()
                if not smgr.deadended:
                    want = None
                else:
                    d = smgr.deadended[0]
                    want = d.solver.eval(d.regs.rax) & M
                # drop the oracle's angr objects where the original helper
                # frame ended (claripy solver state is recycled)
                clean_proj = None
                st = None
                smgr = None
                d = None

                w_hex = []
                for x in w:
                    w_hex.append(hex(x))
                if val.concrete:
                    got = val.concrete_value & M
                    ok = (got == want)
                    if ok:
                        match_word = "MATCH"
                    else:
                        match_word = "MISMATCH"
                    print(f'      verify: witness {w_hex} -> '
                          f'clean={want:#x} sliced={got:#x} '
                          f'{match_word}')
                    nverified[0] += ok
                    ntested[0] += 1
                else:
                    print(f'      verify: symbolic value; witness '
                          f'{w_hex} -> clean={want:#x}')
    if a.verify_against and ntested[0]:
        verified_text = f'; {nverified[0]}/{ntested[0]} constant paths verified'
    else:
        verified_text = ''
    print(f'  -> {n} (guard, value) pair(s)' + verified_text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
