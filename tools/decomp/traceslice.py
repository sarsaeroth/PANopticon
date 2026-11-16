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
import argparse
import logging
import os
import sys

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
import claripy

M = (1 << 64) - 1


class MbaAddressConcretizer(angr.concretization_strategies.SimConcretizationStrategy):
    """Concretize a symbolic memory address without asking Z3.

    Obfuscated code builds stack addresses through MBA identities over values
    the window never sees (rax = f(x) - f(x) + rsp + 0x40). In the real run they
    are constants, but Z3 times out bounding them (SimSolverModeError), which
    used to stop the walk after a dozen blocks. Evaluate the address with the
    concrete backend under several random assignments of its inputs: if they
    all agree, that is the address. If they disagree it really is
    input-dependent; take the all-zero value so the walk can go on, and count
    it so the report can say the result is approximate.
    """

    def __init__(self):
        super().__init__()
        self.agreed = 0
        self.guessed = 0

    def _concretize(self, memory, addr, **kwargs):
        leaves = {}
        for leaf in addr.leaf_asts():
            if leaf.op == 'BVS':
                leaves[leaf.hash()] = leaf
        values = []
        for trial in range(4):
            repl = {}
            for h, leaf in leaves.items():
                if trial == 0:
                    v = 0
                else:
                    v = int.from_bytes(os.urandom(8), 'little') & ((1 << leaf.size()) - 1)
                repl[h] = claripy.BVV(v, leaf.size())
            try:
                values.append(claripy.backends.concrete.eval(claripy.replace_dict(addr, repl), 1)[0])
            except Exception:
                return None
        agree = True
        for v in values:
            if v != values[0]:
                agree = False
        if agree:
            self.agreed += 1
        else:
            self.guessed += 1
        return [values[0]]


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
    ap.add_argument('--blob', action='store_true',
                    help='image is a raw decrypted memory dump at --base, not a PE')
    ap.add_argument('--mba-addrs', action='store_true',
                    help='concretize symbolic addresses by concrete evaluation instead '
                         'of Z3 (see MbaAddressConcretizer); lets the walk pass MBA stack '
                         'addressing that otherwise stops it with SimSolverModeError')
    ap.add_argument('--entry-dump', default=None,
                    help='vgksteer dump file taken at the window\'s first block: '
                         'seeds registers and stack with the live values')
    a = ap.parse_args()

    # [(rva, size)] in execution order
    seq = []
    with open(a.blocks) as f:
        for line in f:
            parts = line.split()
            if len(parts) != 2:
                continue
            try:
                seq.append((int(parts[0], 16), int(parts[1])))
            except ValueError:
                continue
    if not seq:
        raise SystemExit(f'{a.blocks}: no blocks (has the run reached vgk yet?)')
    if a.end is not None:
        end = a.end
    else:
        end = len(seq)
    lo = max(0, end - a.window)
    win = seq[lo:end]
    print(f'{a.blocks}: {len(seq):,} executed blocks')
    print(f'window: blocks [{lo}:{end}] = {len(win)} blocks, '
          f'{win[0][0]:#x} .. {win[-1][0]:#x}')
    window_bytes = 0
    for _, size in win:
        window_bytes += size
    print(f'  instructions in window (by size): {window_bytes:,} bytes')

    if a.blob:
        # Load a raw decrypted memory image (page-aligned dump at the image base)
        # so self-decrypted/flattened regions decode correctly, not the packed PE.
        proj = angr.Project(a.image, auto_load_libs=False, main_opts={
            'backend': 'blob', 'arch': 'amd64', 'base_addr': a.base})
    else:
        proj = angr.Project(a.image, auto_load_libs=False,
                            main_opts={'base_addr': a.base})
    # force execution along the recorded block sequence
    base = a.base
    st = proj.factory.blank_state(
        addr=base + win[0][0],
        add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                     angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS})
    if a.entry_dump:
        # Real entry state recorded live (vgksteer dump rule): registers and the
        # stack above rsp become concrete, so only what the window reads from
        # elsewhere (globals, heap) stays symbolic. Image-relative pointers are
        # rebased from the live vgk base onto --base.
        live_base = 0
        for line in open(a.entry_dump):
            parts = line.split()
            if len(parts) < 2:
                continue
            if parts[0] == 'base':
                live_base = int(parts[1], 16)
        for line in open(a.entry_dump):
            parts = line.split()
            if len(parts) < 2 or parts[0] in ('base', 'rva'):
                continue
            if parts[0] == 'stack':
                rsp = int(parts[1], 16)
                st.memory.store(rsp, bytes.fromhex(parts[2]))
                continue
            v = int(parts[1], 16)
            if live_base <= v < live_base + 0x4419000:
                v = v - live_base + base
            if parts[0] == 'eflags':
                continue
            setattr(st.regs, parts[0], claripy.BVV(v, 64))
        print(f'entry state from {a.entry_dump} (live base {live_base:#x})')
    mba = None
    if a.mba_addrs:
        mba = MbaAddressConcretizer()
        st.memory.read_strategies = [mba]
        st.memory.write_strategies = [mba]
    forced = 0
    natural = 0
    stopped = None
    executed = len(win)
    for i, (rva, size) in enumerate(win):
        want = base + rva
        if st.solver.eval(st.regs.pc) != want:
            st.regs.pc = claripy.BVV(want, 64)
            forced += 1
        try:
            succ = proj.factory.successors(st, num_inst=None)
        except Exception as e:
            stopped = f'{type(e).__name__} at block {i}'
            executed = i
            break
        flows = succ.successors
        if not flows:
            flows = succ.unconstrained_successors
        if not flows:
            stopped = f'no successor at block {i}'
            executed = i
            break
        if i + 1 < len(win):
            nxt = base + win[i + 1][0]
        else:
            nxt = None
        chosen = None
        if nxt is not None:
            for cand in flows:
                try:
                    if cand.solver.eval(cand.regs.pc) == nxt:
                        chosen = cand
                        natural += 1
                        break
                except Exception:
                    continue
        if chosen is not None:
            st = chosen
        else:
            st = flows[0]
    # drop the loop's angr objects where the original helper frame ended
    succ = None
    flows = None
    chosen = None
    cand = None
    info = {'stopped': stopped, 'executed': executed,
            'forced': forced, 'natural': natural}
    print(f'\nexecuted {info["executed"]}/{len(win)} blocks '
          f'(natural successors {info["natural"]}, forced {info["forced"]})')
    if info['stopped']:
        print(f'  stopped: {info["stopped"]}')
    if mba is not None:
        print(f'  symbolic addresses: {mba.agreed} constant under MBA, '
              f'{mba.guessed} input-dependent (taken at all-zero inputs; approximate)')

    print('\nregister state at end of window:')
    if a.reg:
        regs = a.reg
    else:
        regs = ['rax', 'rcx', 'rdx', 'r8']
    for r in regs:
        try:
            v = st.solver.simplify(getattr(st.regs, r))
        except Exception as e:
            print(f'  {r:4s} <{type(e).__name__}>')
            continue
        if v.concrete:
            print(f'  {r:4s} = {v.concrete_value:#x}   CONCRETE')
        else:
            t = str(v)
            if len(t) > 150:
                ellipsis = "..."
            else:
                ellipsis = ""
            print(f'  {r:4s} = {t[:150]}{ellipsis}')
            # distinct symbolic inputs this register depends on (the real inputs)
            leaves = sorted(set(v.variables))
            print(f'       depends on {len(leaves)} input(s): {leaves}')
            if os.environ.get('TRACESLICE_DUMP'):
                with open(os.environ['TRACESLICE_DUMP'] + f'.{r}', 'w') as fh:
                    fh.write(t)
                print(f'       full expression written to {os.environ["TRACESLICE_DUMP"]}.{r} ({len(t)} chars)')
            if os.environ.get('TRACESLICE_PKL'):
                import pickle
                try:
                    with open(os.environ['TRACESLICE_PKL'] + f'.{r}.pkl', 'wb') as fh:
                        pickle.dump(v, fh)
                    print(f'       pickled AST -> {os.environ["TRACESLICE_PKL"]}.{r}.pkl')
                except Exception as ex:
                    print(f'       pickle failed: {type(ex).__name__}: {ex}')
            # Sensitivity: which inputs actually determine the value? (MBA is full
            # of junk inputs that cancel.) Baseline all-zero, then flip each input.
            if os.environ.get('TRACESLICE_SENS') and r == 'rax':
                syms = {}
                # recursive walk collecting BVS leaves; the mutable default
                # `seen` is kept as written (it persists across calls)
                def collect(a, seen=set()):
                    h = hash(a)
                    if h in seen:
                        return
                    seen.add(h)
                    if a.op == 'BVS':
                        leaf_name = list(a.variables)[0]
                        if leaf_name not in syms:
                            syms[leaf_name] = a
                    for c in a.args:
                        if isinstance(c, claripy.ast.Base):
                            collect(c, seen)
                collect(v)
                def ev(assign):
                    # substitute concrete values into the AST and use the concrete
                    # backend (no z3) -- fast even for a huge MBA expression.
                    vv = v
                    for n, val in assign.items():
                        # claripy 9.3.3 dropped AST.replace(); use the module fn.
                        vv = claripy.replace(vv, syms[n], claripy.BVV(val, syms[n].size()))
                    try:
                        return claripy.backends.concrete.eval(vv, 1)[0]
                    except Exception as ex:
                        return f'<{type(ex).__name__}>'
                zeros = {}
                for n in syms:
                    zeros[n] = 0
                v0 = ev(zeros)
                if isinstance(v0, str):
                    v0_text = v0
                else:
                    v0_text = hex(v0)
                print(f'       SENSITIVITY: all-inputs=0 -> rax = {v0_text}')
                for n in sorted(syms):
                    changed = []
                    for tv in (0xffffffffffffffff, 1, 5, 0x40):
                        assign = dict(zeros)
                        assign[n] = tv
                        r2 = ev(assign)
                        if r2 != v0:
                            if isinstance(r2, str):
                                changed.append((hex(tv), r2))
                            else:
                                changed.append((hex(tv), hex(r2)))
                    if changed:
                        print(f'         {n}: DETERMINES  e.g. {changed[0]}')
                    else:
                        print(f'         {n}: no effect (cancels)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
