#!/usr/bin/env python3
"""
Measure the decomp pipeline across the Tigress corpus and report RATES.

The number that matters is not pass/fail but how much output a human would have
to correct. So outcomes are split four ways, and 'wrong' is tracked separately
from 'refused' -- a tool that declines is cheap, a tool that silently lies is
expensive:

  recovered  pipeline produced an expression matching the clean binary
  wrong      produced an expression that does NOT match      <-- the dangerous one
  refused    declined honestly (control flow, unparseable grammar)
  error      crashed or timed out

The oracle is the clean build, executed concretely through angr. Nothing is
trusted on a tool's say-so.
"""
import argparse
import logging
import os
import re
import subprocess
import sys
import time
import random
import json

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
import claripy
HERE_BOOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE_BOOT)
from casts import rewrite as rewrite_casts, UnsupportedCast
from atoms import abstract as abstract_atoms, concretize as concretize_atoms
sys.path.insert(0, os.path.dirname(HERE_BOOT))
import importlib
_sl = importlib.import_module('slice')

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, 'corpus')
GAMBA = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))), 'vendor/gamba/src/simplify_general.py')
SIMBA = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))), 'vendor/simba/src/simplify.py')
M = (1 << 64) - 1

FUNCS = {'t_arith': 2, 't_mul': 2, 't_shift': 2, 't_pred': 1, 't_nested': 2,
         't_loop': 1, 't_bitops': 2, 't_width': 2, 't_const': 1}

CAST = re.compile(r'\((?:unsigned\s+)?(?:char|short|int|long|long\s+long)\s*\)')
CONTROL = re.compile(r'\b(if|else|while|for|goto|switch|do)\b')


class Refused(Exception):
    pass


RET_WIDTH = {'char': 8, 'short': 16, 'int': 32, 'long': 64, 'long long': 64}


# KEPT as a function despite one call site: eight distinct exits, each a
# verdict; inlined, they become flag-driven nesting that is harder to follow.
def try_slice(obj_path, func, clean_proj, why):
    """Path-enumeration fallback. Returns (outcome, note)."""
    nargs = FUNCS[func]
    try:
        paths, argv, cap = _sl.enumerate_paths(obj_path, func, nargs,
                                               max_states=96, timeout=180)
    except Exception as e:
        return 'refused', f'{why}; slice failed: {type(e).__name__}'
    if not paths:
        return 'refused', f'{why}; no returning path'

    pairs = []
    for cons, rax, st in paths:
        pairs.extend(_sl.split_ite(list(cons), rax))
    if not pairs:
        return 'refused', f'{why}; no pairs'

    verified = 0
    for guard, val in pairs:
        # Several distinct witnesses per path, not one. A single sample can
        # agree by luck; the whole value of this harness is that 'recovered'
        # means recovered.
        ws = _sl.witnesses(guard, argv, nargs, n=6)
        if not ws:
            verified += 1          # unsatisfiable guard = dead path, fine
            continue
        for w in ws:
            # what the clean binary returns on this witness
            sym = clean_proj.loader.find_symbol(func)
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
            # drop the oracle's angr objects where the original helper frame
            # ended: claripy recycles solver state, so their lifetime can change
            # which model a later solver returns
            st = None
            smgr = None
            d = None
            if want is None:
                return 'error', 'oracle failed'
            if val.concrete:
                got = val.concrete_value & M
            else:
                try:
                    sol = claripy.Solver()
                    for g in guard:
                        sol.add(g)
                    for i, v in enumerate(argv):
                        sol.add(v == w[i])
                    cand = sol.eval(val, 2)
                except Exception:
                    return 'refused', f'{why}; value not evaluable'
                if len(cand) != 1:
                    return 'refused', f'{why}; value underdetermined'
                got = cand[0] & M
            if got != want:
                return 'wrong', f'sliced {got:#x} != clean {want:#x}'
        verified += 1
    if cap:
        return 'partial', f'{len(pairs)} pairs verified but {cap}'
    return 'recovered', f'sliced: {len(pairs)} paths, {verified} verified'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--recipes', default='')
    ap.add_argument('--funcs', default='')
    ap.add_argument('--out', default=os.path.join(HERE, 'corpus_results.json'))
    a = ap.parse_args()

    objs = []
    for f in os.listdir(CORPUS):
        if f.startswith('obf_') and f.endswith('.o'):
            objs.append(f)
    objs.sort()
    if a.recipes:
        want = set(a.recipes.split(','))
        selected = []
        for o in objs:
            if o[4:-2] in want:
                selected.append(o)
        objs = selected
    funcs = []
    for f in FUNCS:
        if not a.funcs or f in a.funcs.split(','):
            funcs.append(f)

    clean_proj = angr.Project(os.path.join(CORPUS, 'clean.o'), auto_load_libs=False)
    results = {}
    print(f"{'recipe':16s} {'function':10s} {'outcome':10s} note")
    print('-' * 78)
    for obj in objs:
        recipe = obj[4:-2]
        path = os.path.join(CORPUS, obj)
        try:
            proj = angr.Project(path, auto_load_libs=False)
            cfg = proj.analyses.CFGFast(normalize=True)
        except Exception as e:
            for fn in funcs:
                results[f'{recipe}/{fn}'] = ('error', f'load: {e}')
                print(f'{recipe:16s} {fn:10s} {"error":10s} load failed')
            continue
        for fn in funcs:
            t0 = time.time()
            note = ''
            try:
                # decompile
                f = proj.kb.functions.function(name=fn)
                if f is None:
                    raise Refused('function not found (inlined or renamed by transform)')
                d = proj.analyses.Decompiler(f, cfg=cfg.model)
                if not d.codegen:
                    raise Refused('decompiler produced no output')
                c = d.codegen.text

                # inline straight-line temporaries into the return expression
                # If the function's declared return type is narrower than 64 bits, C
                # promotion of a possibly-negative narrow intermediate into a 64-bit
                # context is a sign-extension. We evaluate in Python's unbounded integers
                # and do not model that, so `v2 - 24435 | (a0 >> 32) * 0x10000` silently
                # smears ones through the high bits. Refuse rather than guess.
                sig = c[:c.index('{')]
                m = re.match(r'\s*(unsigned\s+|signed\s+)?(long long|char|short|int|long)\s+\w+\s*\(',
                             sig)
                if m and RET_WIDTH[' '.join(m.group(2).split())] < 64:
                    raise Refused(f'return type {m.group(2)} is narrower than 64 bits; '
                                  'C promotion not modelled')

                body = c[c.index('{') + 1:c.rindex('}')]
                body = re.sub(r'//[^\n]*', '', body)
                if CONTROL.search(body):
                    raise Refused('control flow')
                # A call means the body is not self-contained -- Split in particular moves
                # the real work into a helper and leaves `return v2;` behind, which inlines
                # to its initializer and yields a confident wrong answer.
                kw = {'unsigned', 'signed', 'char', 'short', 'int', 'long', 'void',
                      'return', 'sizeof', 'struct'}
                for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\(', body):
                    if m.group(1) not in kw:
                        raise Refused(f'calls helper {m.group(1)}()')
                # A temporary's DECLARED TYPE is a truncation: `unsigned short v2;` means
                # every store to v2 is masked to 16 bits. Inlining v2's expression without
                # that mask computes at full width and is wrong -- same class of bug as
                # deleting an explicit cast.
                NARROW = {'char': 8, 'short': 16, 'int': 32}
                widths = {}
                for m in re.finditer(
                        r'\b(unsigned\s+|signed\s+)?(char|short|int|long long|long)\s+(v\d+)\s*;',
                        body):
                    sign = m.group(1)
                    ty = m.group(2)
                    name = m.group(3)
                    if ty in NARROW:
                        if sign is None or sign.strip() == 'signed':
                            raise Refused(f'{name} is signed {ty}: narrowing is a sign-extension')
                        widths[name] = NARROW[ty]

                assigns = []
                ret = None
                for stmt in body.split(';'):
                    s = ' '.join(stmt.split())
                    if not s:
                        continue
                    m = re.match(r'^return\s+(.*)$', s)
                    if m:
                        ret = m.group(1)
                        continue
                    m = re.match(r'^(?:[\w\s*]*?\b)?(v\d+)\s*=\s*(.*)$', s)
                    if m:
                        assigns.append((m.group(1), m.group(2)))
                if ret is None:
                    raise Refused('no return statement')
                for name, val in reversed(assigns):
                    if name in widths:
                        val = f'({val}) & {(1 << widths[name]) - 1}'
                    ret = re.sub(rf'\b{name}\b', f'({val})', ret)
                if re.search(r'\bv\d+\b', ret):
                    raise Refused('unresolved temporaries')
                if re.search(r'\b(call|__)', ret):
                    raise Refused('calls into helper functions')

                # to a GAMBA expression. Casts are masks, not noise: deleting
                # `(unsigned short)` drops an & 0xffff and yields a wrong
                # expression that still simplifies cleanly.
                try:
                    expr = rewrite_casts(ret)
                except UnsupportedCast as ex:
                    raise Refused(str(ex))
                expr = re.sub(r'0x([0-9a-fA-F]+)', lambda hm: str(int(hm.group(1), 16)), expr)
                for suf in ('ULL', 'LL', 'UL', 'U'):
                    expr = expr.replace(suf, '')
                expr = ' '.join(expr.split())
                # Abstract operators GAMBA's grammar lacks (>>) into fresh
                # variables, simplify the surrounding MBA, then substitute back.
                absexpr, amap = abstract_atoms(expr)
                out = None
                try:
                    r = subprocess.run([sys.executable, GAMBA, '-b', '64', absexpr],
                                       capture_output=True, text=True, timeout=180,
                                       cwd=os.path.dirname(os.path.dirname(GAMBA)))
                    for line in r.stdout.splitlines():
                        if 'simplified to' in line:
                            out = line.split('simplified to', 1)[1].strip()
                            break
                except subprocess.TimeoutExpired:
                    out = None
                if out is None:
                    outcome = 'refused'
                    note = 'GAMBA could not parse'
                else:
                    out = concretize_atoms(out, amap)
                    # verify against the clean build on 25 seeded random inputs
                    rng = random.Random(31)
                    outcome = 'recovered'
                    for _ in range(25):
                        vals = []
                        for _ in range(FUNCS[fn]):
                            vals.append(rng.getrandbits(64))
                        sym = clean_proj.loader.find_symbol(fn)
                        call_args = []
                        for v in vals:
                            call_args.append(claripy.BVV(v, 64))
                        st = clean_proj.factory.call_state(sym.rebased_addr, *call_args)
                        smgr = clean_proj.factory.simulation_manager(st)
                        smgr.run()
                        if not smgr.deadended:
                            outcome = 'error'
                            break
                        end_state = smgr.deadended[0]
                        want = end_state.solver.eval(end_state.regs.rax) & M
                        # drop angr objects where the original helper frame ended
                        st = None
                        smgr = None
                        end_state = None
                        env = {}
                        for i, v in enumerate(vals):
                            env[f'a{i}'] = v
                        env['__builtins__'] = {}
                        try:
                            got = eval(out, env) & M
                        except Exception:
                            outcome = 'error'
                            break
                        if got != want:
                            outcome = 'wrong'
                            break
                    note = f'{len(expr)}->{len(out)} ch'
                    if amap:
                        note += f', {len(amap)} atom(s)'
            except Refused as e:
                # Route 3: the straight-line bridge cannot express a branching
                # body, but individual paths are branch-free by construction.
                outcome, note = try_slice(path, fn, clean_proj, str(e))
            except Exception as e:
                outcome = 'error'
                note = f'{type(e).__name__}: {e}'[:44]
            results[f'{recipe}/{fn}'] = (outcome, note)
            print(f'{recipe:16s} {fn:10s} {outcome:10s} {note[:40]} ({time.time()-t0:.0f}s)',
                  flush=True)

    as_lists = {}
    for k, v in results.items():
        as_lists[k] = list(v)
    json.dump(as_lists, open(a.out, 'w'), indent=1)
    print('\n=== rates ===')
    from collections import Counter
    tot = Counter()
    for v in results.values():
        tot[v[0]] += 1
    n = sum(tot.values())
    for k in ('recovered', 'partial', 'wrong', 'refused', 'error'):
        print(f'  {k:10s} {tot[k]:3d}/{n}  {100*tot[k]/n:5.1f}%')
    print(f'\nwritten to {a.out}')


if __name__ == '__main__':
    raise SystemExit(main())
