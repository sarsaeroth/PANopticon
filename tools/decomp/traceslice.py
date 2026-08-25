#!/usr/bin/env python3
"""
Trace-directed slicing: decompile an execution window as straight-line code.

Everything that tried to rebuild structure from the binary failed on vgk. The
CFG is dispersed across 59.7 MB, `ret` is a computed jump so function recovery
assigns 20% of blocks with a one-block median, and 409 indirect jumps have no
static target.

None of that matters if you follow the trace instead. **An execution trace is a
straight-line program**: the blocks ran in a definite order, so concatenating
them yields a linear instruction sequence with no control flow left to
reconstruct. That is precisely the form the simplifier handles best -- verified
to 2048 operations with flat memory.

So: take a window of executed blocks, symbolically execute it while *forcing*
each recorded successor, and read off what each register holds as an expression
over the window's entry state.

    traceslice.py vgk.sys --blocks vgk-blocks.txt --window 40 --reg rax
"""
import argparse, logging, os, sys

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr, claripy

M = (1 << 64) - 1


def read_blocks(path, limit=None):
    """[(rva, size)] in execution order."""
    out = []
    with open(path) as f:
        for line in f:
            parts = line.split()
            if len(parts) != 2:
                continue
            try:
                out.append((int(parts[0], 16), int(parts[1])))
            except ValueError:
                continue
            if limit and len(out) >= limit:
                break
    return out


def run_window(proj, base, blocks, quiet=True):
    """Force execution along the recorded block sequence."""
    start = base + blocks[0][0]
    st = proj.factory.blank_state(
        addr=start,
        add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                     angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS})
    forced = 0
    natural = 0
    for i, (rva, size) in enumerate(blocks):
        want = base + rva
        if st.solver.eval(st.regs.pc) != want:
            st.regs.pc = claripy.BVV(want, 64)
            forced += 1
        try:
            succ = proj.factory.successors(st, num_inst=None)
        except Exception as e:
            return st, {'stopped': f'{type(e).__name__} at block {i}',
                        'executed': i, 'forced': forced, 'natural': natural}
        flows = succ.successors or succ.unconstrained_successors
        if not flows:
            return st, {'stopped': f'no successor at block {i}',
                        'executed': i, 'forced': forced, 'natural': natural}
        nxt = base + blocks[i + 1][0] if i + 1 < len(blocks) else None
        chosen = None
        if nxt is not None:
            for s in flows:
                try:
                    if s.solver.eval(s.regs.pc) == nxt:
                        chosen = s; natural += 1; break
                except Exception:
                    continue
        st = chosen if chosen is not None else flows[0]
    return st, {'stopped': None, 'executed': len(blocks),
                'forced': forced, 'natural': natural}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--blocks', required=True)
    ap.add_argument('--window', type=int, default=40)
    ap.add_argument('--end', type=int, default=None,
                    help='index of the last block in the window (default: last)')
    ap.add_argument('--reg', action='append', default=None,
                    help='register to report; repeatable (default rax rcx rdx r8)')
    ap.add_argument('--base', type=lambda s: int(s, 0), default=0x140000000)
    a = ap.parse_args()

    seq = read_blocks(a.blocks)
    if not seq:
        raise SystemExit(f'{a.blocks}: no blocks (has the run reached vgk yet?)')
    end = a.end if a.end is not None else len(seq)
    lo = max(0, end - a.window)
    win = seq[lo:end]
    print(f'{a.blocks}: {len(seq):,} executed blocks')
    print(f'window: blocks [{lo}:{end}] = {len(win)} blocks, '
          f'{win[0][0]:#x} .. {win[-1][0]:#x}')
    print(f'  instructions in window (by size): {sum(s for _, s in win):,} bytes')

    proj = angr.Project(a.image, auto_load_libs=False,
                        main_opts={'base_addr': a.base})
    st, info = run_window(proj, a.base, win)
    print(f'\nexecuted {info["executed"]}/{len(win)} blocks '
          f'(natural successors {info["natural"]}, forced {info["forced"]})')
    if info['stopped']:
        print(f'  stopped: {info["stopped"]}')

    print('\nregister state at end of window:')
    for r in (a.reg or ['rax', 'rcx', 'rdx', 'r8']):
        try:
            v = st.solver.simplify(getattr(st.regs, r))
        except Exception as e:
            print(f'  {r:4s} <{type(e).__name__}>'); continue
        if v.concrete:
            print(f'  {r:4s} = {v.concrete_value:#x}   CONCRETE')
        else:
            t = str(v)
            print(f'  {r:4s} = {t[:150]}{"..." if len(t) > 150 else ""}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
