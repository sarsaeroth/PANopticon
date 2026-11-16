#!/usr/bin/env python3
"""
Does the deobfuscation pipeline actually recover semantics?

Against vgk that question is unanswerable -- there is no source to check
against, so a plausible-looking result and a wrong one are indistinguishable.
Tigress fixes that: we compile the same function twice, once clean and once
MBA-obfuscated, and we know by construction that they must be equivalent.

So this executes both symbolically over the *same* free variables and asks Z3
whether they can ever differ. UNSAT means the pipeline collapsed the
obfuscation exactly. SAT means it did not, and prints an input that separates
them -- which is the honest failure mode we want before trusting any of this on
62 MB of .grfn1.

    equiv.py clean.o obf.o mix --args 2
"""
import argparse
import logging
import time

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)

import angr
import claripy


def size(ast):
    """Crude AST node count -- a proxy for how much obfuscation survives."""
    seen = set()
    stack = [ast]
    n = 0
    while stack:
        a = stack.pop()
        if id(a) in seen:
            continue
        seen.add(id(a))
        n += 1
        if hasattr(a, 'args') and a.args:
            stack.extend(a.args)
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('clean')
    ap.add_argument('obf')
    ap.add_argument('func')
    ap.add_argument('--args', type=int, default=2, help='number of 64-bit args')
    ap.add_argument('--timeout', type=int, default=900,
                    help='Z3 timeout in seconds for the equivalence proof')
    ap.add_argument('--samples', type=int, default=2000,
                    help='random concrete inputs to test before attempting a proof')
    a = ap.parse_args()

    # Same symbols on both sides, or the comparison is meaningless.
    argv = []
    for i in range(a.args):
        argv.append(claripy.BVS(f'a{i}', 64, explicit_name=True))

    results = {}
    for label, path in (('clean', a.clean), ('obf', a.obf)):
        # symbolically execute func over argv; its return values are rax
        t0 = time.time()
        proj = angr.Project(path, auto_load_libs=False)
        sym = proj.loader.find_symbol(a.func)
        if sym is None:
            raise SystemExit(f"{path}: no symbol {a.func!r}")
        state = proj.factory.call_state(sym.rebased_addr, *argv)
        simgr = proj.factory.simulation_manager(state)
        simgr.run()
        if not simgr.deadended:
            raise SystemExit(f"{path}:{a.func}: no state returned "
                             f"(active={len(simgr.active)} errored={len(simgr.errored)})")
        rets = []
        for st in simgr.deadended:
            rets.append(st.regs.rax)
        dt = time.time() - t0
        if len(rets) != 1:
            print(f"{label}: {len(rets)} return states -- comparing state 0 only")
        raw = rets[0]
        simp = claripy.simplify(raw)
        results[label] = simp
        print(f"{label:6s} {a.func}: {len(rets)} ret state(s), "
              f"AST {size(raw)} -> {size(simp)} after simplify, {dt:.1f}s", flush=True)

    # A proof over MBA with multiplication is nonlinear bitvector arithmetic and
    # can outrun any timeout. Concrete sampling cannot prove equivalence, but it
    # refutes it cheaply -- and a disagreement here is worth far more than a
    # solver that merely gave up.
    import random
    rng = random.Random(0x5eed)
    print(f"\nconcrete differential, {a.samples} random inputs ...", flush=True)
    bad = None
    for _ in range(a.samples):
        vals = {}
        for v in argv:
            vals[v] = rng.getrandbits(64)
        rc = claripy.Solver()
        ro = claripy.Solver()
        for v, k in vals.items():
            rc.add(v == k)
            ro.add(v == k)
        cv = rc.eval(results['clean'], 1)[0]
        ov = ro.eval(results['obf'], 1)[0]
        if cv != ov:
            bad = (vals, cv, ov)
            break
    if bad:
        vals, cv, ov = bad
        print("  MISMATCH -- the obfuscated build is not the same function:")
        for v, k in vals.items():
            print(f"    {v} = {k:#x}")
        print(f"    clean={cv:#x} obf={ov:#x}")
        return 1
    print(f"  all {a.samples} agree (necessary, not sufficient)")

    print(f"\nproving equivalence of {a.func} (Z3, {a.timeout}s budget) ...", flush=True)
    t0 = time.time()
    s = claripy.Solver(timeout=a.timeout * 1000)
    s.add(results['clean'] != results['obf'])
    try:
        differ = s.satisfiable()
    except claripy.errors.ClaripySolverInterruptError:
        dt = time.time() - t0
        print(f"  Z3 gave up after {dt:.0f}s -- neither proved nor refuted.")
        print("  The concrete differential above still stands; treat as UNVERIFIED.")
        return 2
    dt = time.time() - t0

    if not differ:
        print(f"  UNSAT in {dt:.1f}s -- provably equivalent for all inputs.")
        return 0
    print(f"  SAT in {dt:.1f}s -- NOT equivalent. Counterexample:")
    for v in argv:
        print(f"    {v} = {s.eval(v, 1)[0]:#x}")
    for label in ('clean', 'obf'):
        print(f"    {label} returns {s.eval(results[label], 1)[0]:#x}")
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
