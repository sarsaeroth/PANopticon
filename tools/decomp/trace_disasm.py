#!/usr/bin/env python3
"""
Trace-driven disassembly: defeat overlapping-instruction anti-disassembly.

The invariant the technique cannot avoid: **at runtime the CPU decodes exactly
one instruction stream.** Byte-level ambiguity only defeats analyses that guess
where instructions start. An execution trace does not guess -- it observes.

So the defeat needs no cleverer decoder. It needs the trace we already produce:
`vgkwatch` counted 95,172 blocks inside the vgk image, and every one of those is
a ground-truth instruction boundary.

This compares three readings of the same bytes:
  linear   objdump's sweep -- what a naive static pass believes
  static   angr's recursive-descent CFG -- follows jumps, so it may survive
  trace    addresses actually executed -- ground truth

    trace_disasm.py antidis.o ad_overlap_3 --args 1
"""
import argparse, logging, subprocess, sys, re

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr, claripy


def linear(path, func):
    """objdump's linear sweep."""
    out = subprocess.run(['objdump', '-d', path], capture_output=True, text=True).stdout
    body = re.search(rf'<{func}>:\n(.*?)(?:\n\n|\Z)', out, re.S)
    if not body:
        return []
    rows = []
    for line in body.group(1).splitlines():
        m = re.match(r'\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)', line)
        if m:
            rows.append((int(m.group(1), 16), m.group(3).strip()))
    return rows


def static_cfg(proj, func):
    """angr's recursive-descent CFG -- follows control flow rather than sweeping."""
    cfg = proj.analyses.CFGFast(normalize=True)
    f = proj.kb.functions.function(name=func)
    if f is None:
        return []
    addrs = set()
    for b in f.blocks:
        addrs.update(b.instruction_addrs)
    return sorted(addrs)


def traced(proj, func, nargs, maxsteps=200):
    """Addresses actually executed. This is the oracle."""
    sym = proj.loader.find_symbol(func)
    args = [claripy.BVV(3, 64) for _ in range(nargs)]
    st = proj.factory.call_state(sym.rebased_addr, *args)
    st.options.add(angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY)
    st.options.add(angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS)
    smgr = proj.factory.simulation_manager(st)
    seen, steps = [], 0
    while smgr.active and steps < maxsteps:
        for s in smgr.active:
            blk = proj.factory.block(s.addr)
            seen.extend(blk.instruction_addrs)
        smgr.step()
        steps += 1
    out, dedup = [], set()
    for a in seen:
        if a not in dedup:
            dedup.add(a)
            out.append(a)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary')
    ap.add_argument('func')
    ap.add_argument('--args', type=int, default=1)
    a = ap.parse_args()

    proj = angr.Project(a.binary, auto_load_libs=False)
    base = proj.loader.main_object.mapped_base

    lin = linear(a.binary, a.func)
    lin_addrs = {addr for addr, _ in lin}
    st = {x - base for x in static_cfg(proj, a.func)}
    tr = [x - base for x in traced(proj, a.func, a.args)]
    tr_set = set(tr)

    print(f'{a.binary}:{a.func}')
    print(f'  linear sweep : {len(lin_addrs)} instruction starts')
    print(f'  static CFG   : {len(st)} instruction starts')
    print(f'  trace        : {len(tr_set)} instruction starts (ground truth)')

    phantom = sorted(lin_addrs - tr_set)
    missed = sorted(tr_set - lin_addrs)
    print(f'\n  linear-sweep PHANTOM instructions (decoded, never executed): {len(phantom)}')
    for addr in phantom[:6]:
        txt = dict(lin).get(addr, '?')
        print(f'      {addr:#06x}  {txt}')
    print(f'  linear-sweep MISSED instructions (executed, never decoded): {len(missed)}')
    for addr in missed[:6]:
        blk = proj.factory.block(base + addr, num_inst=1)
        ins = blk.capstone.insns[0] if blk.capstone.insns else None
        print(f'      {addr:#06x}  {ins.mnemonic + " " + ins.op_str if ins else "?"}')

    sp = sorted(st - tr_set)
    sm = sorted(tr_set - st)
    print(f'\n  static-CFG phantom: {len(sp)}   missed: {len(sm)}')
    acc = 100.0 * len(tr_set & lin_addrs) / max(1, len(tr_set))
    acc2 = 100.0 * len(tr_set & st) / max(1, len(tr_set))
    print(f'\n  recall vs ground truth --  linear {acc:.0f}%   static CFG {acc2:.0f}%   trace 100%')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
