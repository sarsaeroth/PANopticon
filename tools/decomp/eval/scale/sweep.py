#!/usr/bin/env python3
"""Measure the pipeline against target size, with per-stage timings."""
import json
import logging
import os
import re
import resource
import subprocess
import sys
import time
import random

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
import claripy

HERE = os.path.dirname(os.path.abspath(__file__))
EVAL = os.path.dirname(HERE)
sys.path.insert(0, EVAL)
sys.path.insert(0, HERE)
from casts import rewrite as rewrite_casts, UnsupportedCast
from atoms import abstract as abstract_atoms, concretize as concretize_atoms
from oracle_scale import ORACLES
from compose import simplify_program, evaluate, save_program

GAMBA = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))), 'vendor/gamba/src/simplify_general.py')
M = (1 << 64) - 1
CONTROL = re.compile(r'\b(if|else|while|for|goto|switch|do)\b')


def inline(c):
    body = c[c.index('{') + 1:c.rindex('}')]
    body = re.sub(r'//[^\n]*', '', body)
    if CONTROL.search(body):
        raise RuntimeError('control flow')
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
        raise RuntimeError('no return')
    for name, val in reversed(assigns):
        ret = re.sub(rf'\b{name}\b', f'({val})', ret)
    return ret


RESULTS = os.path.join(HERE, 'scale_results.json')


def load():
    try:
        return json.load(open(RESULTS))
    except Exception:
        return {}


def save(d):
    json.dump(d, open(RESULTS, 'w'), indent=1)


def main():
    sizes = [8, 32, 128, 512, 2048]
    done = load()
    if done:
        print(f'resuming: {len(done)} size(s) already measured '
              f'({", ".join(sorted(done))})\n')
    proj = angr.Project(os.path.join(HERE, 'obf_scale.o'), auto_load_libs=False)
    t0 = time.time()
    cfg = proj.analyses.CFGFast(normalize=True)
    print(f'CFG built in {time.time()-t0:.1f}s\n')
    print(f"{'func':8s} {'decomp':>8s} {'max in':>9s} {'simplify':>9s} "
          f"{'out ch':>8s} {'peak':>10s}  verdict")
    print('-' * 66)
    for n in sizes:
        name = f'g_{n}'
        if name in done:
            r = done[name]
            print(f'{name:8s} {r["decomp"]:>8s} {r["expr"]:>9s} '
                  f'{r["gamba"]:>9s} {r["out"]:>8s}  {r["verdict"]} (cached)')
            continue
        row = {'decomp': '-', 'expr': '-', 'gamba': '-', 'out': '-'}
        try:
            f = proj.kb.functions.function(name=name)
            t = time.time()
            d = proj.analyses.Decompiler(f, cfg=cfg.model)
            row['decomp'] = f'{time.time()-t:.1f}s'
            if not d.codegen:
                print(f'{name:8s} {row["decomp"]:>8s} {"":>9s} {"":>8s} {"":>8s}  no codegen')
                continue
            def prep(e):
                # Tigress introduces globals and the decompiler renders their
                # ADDRESS (`&g_56921f`). That is a runtime constant, not an MBA
                # operator, so resolve it from the symbol table. If the address
                # does not cancel algebraically the oracle check will say so.
                def resolve_sym(nm):
                    # angr names an unattributed global by its ADDRESS:
                    # `g_56921f` is 0x56921f, not a symbol -- it appears in
                    # neither nm nor the Tigress source. Real symbols still go
                    # through the symbol table.
                    sy = proj.loader.find_symbol(nm)
                    if sy is not None:
                        return str(sy.rebased_addr)
                    m2 = re.fullmatch(r'g_([0-9a-fA-F]+)', nm)
                    if m2:
                        return str(int(m2.group(1), 16))
                    return None

                def addr(m):
                    r = resolve_sym(m.group(3))
                    return m.group(1) + m.group(2) + (r if r else '&' + m.group(3))
                e = re.sub(r'([|^&+\-*(,])(\s*)&([A-Za-z_]\w*)', addr, e)
                e = re.sub(r'^\s*&([A-Za-z_]\w*)',
                           lambda m: resolve_sym(m.group(1)) or m.group(0), e)
                e = rewrite_casts(e)
                e = re.sub(r'0x([0-9a-fA-F]+)',
                           lambda m: str(int(m.group(1), 16)), e)
                e = e.replace('UL', '').replace('U', '')
                return ' '.join(e.split())
            t = time.time()
            rss0 = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
            prog, stt = simplify_program(d.codegen.text, prep,
                                         abstract_atoms, concretize_atoms)
            rss1 = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
            row['gamba'] = f'{time.time()-t:.1f}s'
            row['peak_child_mb'] = round(max(rss0, rss1) / 1024)
            row['expr'] = str(stt['max_in'])
            row['out'] = str(stt['max_out'])
            row['stmts'] = len(prog)
            row['unsimplified'] = stt['unsimplified']
            save_program(prog, os.path.join(HERE, f'prog_{name}.txt'))
            rng = random.Random(5)
            bad = 0
            for _ in range(200):
                x = rng.getrandbits(64)
                y = rng.getrandbits(64)
                try:
                    got = evaluate(prog, {'a0': x, 'a1': y})
                except Exception as ex:
                    bad = -1
                    row['eval_error'] = f'{type(ex).__name__}: {str(ex)[:120]}'
                    break
                if got != ORACLES[name](x, y):
                    bad += 1
            v = ('RECOVERED' if bad == 0 else
                 (f'eval: {row.get("eval_error","?")}' if bad < 0
                  else f'WRONG {bad}/200'))
            row['verdict'] = v
            done[name] = row
            save(done)
            print(f'{name:8s} {row["decomp"]:>8s} {row["expr"]:>9s} '
                  f'{row["gamba"]:>9s} {row["out"]:>8s} '
                  f'{row.get("peak_child_mb","?"):>7} MB  {v}', flush=True)
        except subprocess.TimeoutExpired:
            row['gamba'] = 'timeout'
            row['verdict'] = 'GAMBA timeout'
            done[name] = row
            save(done)
            print(f'{name:8s} {row["decomp"]:>8s} {row["expr"]:>9s} '
                  f'{"timeout":>9s} {"":>8s}  GAMBA timeout', flush=True)
        except Exception as e:
            row['verdict'] = f'{type(e).__name__}: {str(e)[:28]}'
            done[name] = row
            save(done)
            print(f'{name:8s} {row["decomp"]:>8s} {row["expr"]:>9s} '
                  f'{"":>9s} {"":>8s}  {row["verdict"]}', flush=True)


if __name__ == '__main__':
    main()
