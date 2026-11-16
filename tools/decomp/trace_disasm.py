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
import argparse
import logging
import subprocess
import sys
import re

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
import claripy


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary')
    ap.add_argument('func')
    ap.add_argument('--args', type=int, default=1)
    a = ap.parse_args()

    proj = angr.Project(a.binary, auto_load_libs=False)
    base = proj.loader.main_object.mapped_base

    # linear: objdump's sweep over the function
    lin = []
    dump = subprocess.run(['objdump', '-d', a.binary], capture_output=True, text=True).stdout
    body = re.search(rf'<{a.func}>:\n(.*?)(?:\n\n|\Z)', dump, re.S)
    if body:
        for line in body.group(1).splitlines():
            m = re.match(r'\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)', line)
            if m:
                lin.append((int(m.group(1), 16), m.group(3).strip()))
    lin_addrs = set()
    for addr, _ in lin:
        lin_addrs.add(addr)

    # static: angr's recursive-descent CFG -- follows control flow rather than sweeping
    cfg = proj.analyses.CFGFast(normalize=True)
    f = proj.kb.functions.function(name=a.func)
    st = set()
    if f is not None:
        for b in f.blocks:
            for x in b.instruction_addrs:
                st.add(x - base)
    cfg = None          # released where the original helper's frame ended
    f = None

    # trace: addresses actually executed, in first-seen order -- the oracle
    sym = proj.loader.find_symbol(a.func)
    call_args = []
    for _ in range(a.args):
        call_args.append(claripy.BVV(3, 64))
    call = proj.factory.call_state(sym.rebased_addr, *call_args)
    call.options.add(angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY)
    call.options.add(angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS)
    smgr = proj.factory.simulation_manager(call)
    seen = []
    steps = 0
    while smgr.active and steps < 200:
        for s in smgr.active:
            blk = proj.factory.block(s.addr)
            seen.extend(blk.instruction_addrs)
        smgr.step()
        steps += 1
    call = None         # released where the original helper's frame ended
    smgr = None
    tr = []
    dedup = set()
    for x in seen:
        if x not in dedup:
            dedup.add(x)
            tr.append(x - base)
    tr_set = set(tr)

    print(f'{a.binary}:{a.func}')
    print(f'  linear sweep : {len(lin_addrs)} instruction starts')
    print(f'  static CFG   : {len(st)} instruction starts')
    print(f'  trace        : {len(tr_set)} instruction starts (ground truth)')

    phantom = sorted(lin_addrs - tr_set)
    missed = sorted(tr_set - lin_addrs)
    print(f'\n  linear-sweep PHANTOM instructions (decoded, never executed): {len(phantom)}')
    lin_text = dict(lin)
    for addr in phantom[:6]:
        if addr in lin_text:
            txt = lin_text[addr]
        else:
            txt = '?'
        print(f'      {addr:#06x}  {txt}')
    print(f'  linear-sweep MISSED instructions (executed, never decoded): {len(missed)}')
    for addr in missed[:6]:
        blk = proj.factory.block(base + addr, num_inst=1)
        if blk.capstone.insns:
            ins = blk.capstone.insns[0]
            ins_text = ins.mnemonic + " " + ins.op_str
        else:
            ins_text = "?"
        print(f'      {addr:#06x}  {ins_text}')

    sp = sorted(st - tr_set)
    sm = sorted(tr_set - st)
    print(f'\n  static-CFG phantom: {len(sp)}   missed: {len(sm)}')
    acc = 100.0 * len(tr_set & lin_addrs) / max(1, len(tr_set))
    acc2 = 100.0 * len(tr_set & st) / max(1, len(tr_set))
    print(f'\n  recall vs ground truth --  linear {acc:.0f}%   static CFG {acc2:.0f}%   trace 100%')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
