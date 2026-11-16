#!/usr/bin/env python3
"""
Symbolic simplification of vgk's obfuscated code, via angr.

targets/vanguard/docs/vgk-entry-path.md establishes the problem: the body is MBA-obfuscated
native code, and the status it returns (0xC0000365) appears nowhere in the file
-- constants are synthesized at runtime rather than stored. So the decision
cannot be found by reading the disassembly or grepping for values; the
arithmetic has to be collapsed.

What this does: lift a region to VEX, execute it symbolically over fresh
symbols, and print the simplified expression each register ends up holding.
Where the obfuscation is mixed boolean-arithmetic over concrete inputs, the
solver folds it back to the value; where it is genuinely input-dependent, the
expression names which inputs.

Usage:
    mba.py IMAGE --rva 0x42618d [--steps 8] [--verify]

--verify runs the tool against the entry stub at 0x3dea13c, whose behaviour is
already known from static reading, so a wrong answer is visible before the tool
is trusted on code nobody has read.
"""
import argparse
import logging

logging.getLogger('angr').setLevel(logging.CRITICAL)
logging.getLogger('cle').setLevel(logging.CRITICAL)
logging.getLogger('pyvex').setLevel(logging.CRITICAL)

import angr
import claripy


REGS = ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'r8', 'r9',
        'r10', 'r11', 'r12', 'r13', 'r14', 'r15']


def run(proj, rva, steps, quiet=False):
    addr = 0x140000000 + rva
    state = proj.factory.blank_state(
        addr=addr,
        add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                     angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS})
    simgr = proj.factory.simulation_manager(state)
    for i in range(steps):
        simgr.step()
        if not simgr.active:
            break
    return simgr


def show(simgr, label, quiet=False):
    print(f"--- {label}: {len(simgr.active)} active state(s) ---")
    for n, st in enumerate(simgr.active[:3]):
        print(f"  state {n}: pc = {st.solver.simplify(st.regs.pc)}")
        for r in REGS:
            v = getattr(st.regs, r)
            s = st.solver.simplify(v)
            if s.concrete:
                print(f"    {r:4s} = {s.concrete_value:#x}")
            elif not quiet:
                txt = str(s)
                if len(txt) > 110:
                    ellipsis = '...'
                else:
                    ellipsis = ''
                print(f"    {r:4s} = {txt[:110]}{ellipsis}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--rva', type=lambda s: int(s, 0))
    ap.add_argument('--steps', type=int, default=8)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--quiet', action='store_true')
    a = ap.parse_args()

    # A 68 MB driver with no dependencies we care about: skip libraries, and do
    # not let angr try to resolve kernel imports it cannot have.
    proj = angr.Project(a.image, auto_load_libs=False,
                        main_opts={'base_addr': 0x140000000})
    print(f"loaded {a.image}: arch={proj.arch.name} base={proj.loader.main_object.mapped_base:#x}")

    if a.verify:
        # The entry stub. Known from static reading: pushes five registers,
        # subtracts 0x20, loads rbx with the descriptor at rip-0x8e, and calls.
        # If the tool is working, rbx should come out concrete and equal to
        # 0x143dea0c1 (the lea target), and pc should reach the call.
        print("\n=== verification: entry stub 0x3dea13c ===")
        sm = run(proj, 0x3dea13c, 3)
        show(sm, 'entry stub')
        expect = 0x143dea147 + 7 - 0x8e   # rip after the lea, minus 0x8e
        print(f"  expected rbx = {expect:#x}")
        return

    if a.rva is None:
        ap.error('need --rva or --verify')
    print(f"\n=== rva {a.rva:#x} ===")
    sm = run(proj, a.rva, a.steps, a.quiet)
    show(sm, f'rva {a.rva:#x}', a.quiet)


if __name__ == '__main__':
    main()
