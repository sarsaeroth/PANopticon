#!/usr/bin/env python3
"""
Capture a self-decrypting payload at peak unpack.

The invariant packing cannot avoid: **the plaintext must be in memory to
execute.** Which cipher, which schedule, how many regions -- all implementation
detail we never need to understand. What we need is the moment, and that has a
generic signal: control transferring into a region that is writable. Legitimate
code does not execute from writable pages; unpackers must.

That is exactly the observation `vgkwatch` can make in the guest, so this is the
same defeat rehearsed against ground truth we generated.

    capture_unpack.py packed --expect plaintext.bin --symbol blob
"""
import argparse
import logging
import sys

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr


def writable_regions(proj):
    out = []
    for obj in proj.loader.all_objects:
        for seg in getattr(obj, 'segments', []):
            if getattr(seg, 'is_writable', False):
                out.append((seg.min_addr, seg.max_addr))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary')
    ap.add_argument('--expect', help='ground-truth plaintext to compare against')
    ap.add_argument('--symbol', default='blob', help='region symbol to dump')
    ap.add_argument('--maxsteps', type=int, default=4000)
    a = ap.parse_args()

    proj = angr.Project(a.binary, auto_load_libs=True)
    sym = proj.loader.find_symbol(a.symbol)
    if sym is None:
        raise SystemExit(f'no symbol {a.symbol!r}')
    wr = writable_regions(proj)
    print(f'{a.binary}: watching {len(wr)} writable region(s); '
          f'{a.symbol} @ {sym.rebased_addr:#x}')

    st = proj.factory.entry_state(args=[a.binary])
    st.options.add(angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY)
    st.options.add(angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS)
    smgr = proj.factory.simulation_manager(st)

    want = open(a.expect, 'rb').read() if a.expect else None
    steps = 0
    while smgr.active and steps < a.maxsteps:
        for s in list(smgr.active):
            pc = s.addr
            if any(lo <= pc < hi for lo, hi in wr):
                n = len(want) if want else 64
                got = s.memory.load(sym.rebased_addr, n)
                if got.symbolic:
                    print('  control entered a writable region but memory is '
                          'symbolic -- cannot capture')
                    return 2
                data = s.solver.eval(got, cast_to=bytes)
                print(f'\n  *** control entered WRITABLE memory at {pc:#x} '
                      f'-- peak unpack ***')
                print(f'  captured {len(data)} bytes from {a.symbol}')
                print(f'    {data[:16].hex()} ...')
                if want:
                    ok = data == want
                    print(f'    ground truth: {want[:16].hex()} ...')
                    print(f'    MATCH: {ok}')
                    if ok:
                        return 0
                    return 1
                return 0
        smgr.step()
        steps += 1
    print(f'  no transfer into writable memory within {steps} steps')
    return 3


if __name__ == '__main__':
    raise SystemExit(main())
