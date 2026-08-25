#!/usr/bin/env python3
"""
Build a CFG over trace-anchored blocks, then collapse dispatch chains.

Measured on vgk: 26.9% of executed blocks are a single instruction and 29.8%
terminate in `jmp`. The real control flow is buried under trampolines, and the
blocks are dispersed across 59.7 MB rather than laid out contiguously. Slicing
works within straight-line code and has nothing to slice until that is undone.

Leaders come from the execution trace, not from a static sweep, because .grfn1
hides jumps inside immediates -- the trace shows the CPU executing at 0x426190,
three bytes into a `mov`, which no sweep would call a boundary.

Collapsing merges A into B when A ends in an unconditional direct jump to B and
B has exactly one predecessor: semantics-preserving, and it is what turns a
chain of one-instruction hops back into a basic block.

    cfg.py vgk.sys --coverage vgk-coverage.bin
"""
import argparse, collections

import capstone
import pefile

TERM_UNCOND = {'jmp'}
TERM_RET = {'ret', 'retf', 'iret', 'iretd', 'iretq'}
TERM_STOP = TERM_RET | {'hlt', 'ud2'}
JCC = {'jo', 'jno', 'js', 'jns', 'je', 'jne', 'jb', 'jnb', 'ja', 'jbe',
       'jl', 'jge', 'jle', 'jg', 'jp', 'jnp'}


def load_image(path):
    pe = pefile.PE(path, fast_load=True)
    secs = []
    for s in pe.sections:
        nm = s.Name.rstrip(b'\x00').decode('latin1')
        secs.append((nm, s.VirtualAddress,
                     s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData),
                     s.get_data()))
    return pe.OPTIONAL_HEADER.ImageBase, secs


def read_at(secs, rva, n):
    for nm, lo, hi, data in secs:
        if lo <= rva < hi:
            off = rva - lo
            return data[off:off + n], nm
    return b'', None


def leaders_from(bitmap):
    out = []
    for i, b in enumerate(bitmap):
        if b:
            for k in range(8):
                if b & (1 << k):
                    out.append((i << 3) | k)
    return sorted(out)


def build(secs, ib, leaders, max_insn=96, window=2048):
    """A basic block ends at its first control-flow instruction.

    Extending to the next executed leader is wrong: the bytes between two
    executed points are not necessarily executed, because the first block may
    branch elsewhere entirely -- and vgk's blocks are dispersed across 59.7 MB.
    Doing so decoded unexecuted filler, and 2,164 blocks ran past 100
    instructions that way, inflating the instruction count more than tenfold.

    Median real block length here is 2 instructions and p75 is 62, so a block
    with no terminator inside max_insn is reported as suspect rather than
    padded out with whatever follows it.
    """
    """Blocks keyed by leader RVA -> dict(insns, end, term, targets)."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    lead = set(leaders)
    blocks = {}
    for rva in leaders:
        raw, nm = read_at(secs, rva, window)
        if not raw:
            continue
        insns, term, targets, callee = [], None, [], None
        for i in md.disasm(raw, ib + rva):
            cur = i.address - ib
            # Stop before another leader only when it is adjacent-ish; a distant
            # leader means we have run off the end of this block into filler.
            if insns and cur in lead:
                term = 'fallthrough'
                targets = [cur]
                break
            insns.append((cur, i.mnemonic, i.op_str, i.size))
            m, ops = i.mnemonic, i.op_str
            if m in TERM_STOP:
                term = m
                break
            if m in TERM_UNCOND:
                if ops.startswith('0x'):
                    term = 'jmp'; targets = [int(ops, 16) - ib]
                else:
                    term = 'jmp_indirect'
                break
            if m in JCC:
                nxt = cur + i.size
                if ops.startswith('0x'):
                    term = 'jcc'; targets = [int(ops, 16) - ib, nxt]
                else:
                    term = 'jcc_indirect'; targets = [nxt]
                break
            if m == 'call':
                nxt = cur + i.size
                if ops.startswith('0x'):
                    term = 'call'
                    callee = int(ops, 16) - ib
                else:
                    term = 'call_indirect'
                    callee = None
                targets = [nxt]           # control returns here
                break
            if len(insns) >= max_insn:
                term = 'no_terminator'      # suspect: probably decoding filler
                targets = []
                break
        if insns:
            blocks[rva] = {'insns': insns, 'term': term or 'undecoded',
                           'targets': targets, 'sec': nm, 'callee': callee}
    return blocks


def collapse(blocks):
    """Merge A->B when A ends in a direct jmp to B and B has in-degree 1."""
    indeg = collections.Counter()
    for b in blocks.values():
        for t in b['targets']:
            indeg[t] += 1
    merged, gone, rounds = dict(blocks), set(), 0
    changed = True
    while changed:
        changed = False
        rounds += 1
        for a, blk in list(merged.items()):
            if a in gone or blk['term'] not in ('jmp', 'fallthrough'):
                continue
            tgt = blk['targets'][0] if blk['targets'] else None
            if tgt is None or tgt not in merged or tgt in gone or tgt == a:
                continue
            if indeg[tgt] != 1:
                continue
            nxt = merged[tgt]
            blk['insns'] = blk['insns'][:-1] if blk['term'] == 'jmp' else blk['insns']
            blk['insns'] = blk['insns'] + nxt['insns']
            blk['term'] = nxt['term']
            blk['targets'] = nxt['targets']
            blk['callee'] = nxt.get('callee')
            gone.add(tgt)
            changed = True
        if rounds > 64:
            break
    return {k: v for k, v in merged.items() if k not in gone}, rounds


def stats(blocks, label):
    n = len(blocks)
    tot = sum(len(b['insns']) for b in blocks.values())
    ones = sum(1 for b in blocks.values() if len(b['insns']) == 1)
    terms = collections.Counter(b['term'] for b in blocks.values())
    print(f'\n{label}')
    print(f'  blocks              : {n:,}')
    print(f'  instructions        : {tot:,}   mean {tot/max(n,1):.2f}/block')
    print(f'  single-instruction  : {ones:,}  ({100.0*ones/max(n,1):.1f}%)')
    print('  terminators         : ' + ', '.join(
        f'{k}={v:,}' for k, v in terms.most_common(6)))
    return n, tot


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--coverage', required=True)
    ap.add_argument('--section', help='restrict to one section')
    a = ap.parse_args()

    ib, secs = load_image(a.image)
    leaders = leaders_from(open(a.coverage, 'rb').read())
    if a.section:
        rng = next(((lo, hi) for nm, lo, hi, _ in secs if nm == a.section), None)
        if rng is None:
            raise SystemExit(f'no section {a.section}')
        leaders = [r for r in leaders if rng[0] <= r < rng[1]]
    print(f'{a.image}: {len(leaders):,} trace-anchored leaders'
          + (f' in {a.section}' if a.section else ''))

    blocks = build(secs, ib, leaders)
    n0, t0 = stats(blocks, 'before collapsing')
    merged, rounds = collapse(blocks)
    n1, t1 = stats(merged, f'after collapsing ({rounds} rounds)')
    print(f'\n  block reduction     : {n0:,} -> {n1:,}  '
          f'({100.0*(n0-n1)/max(n0,1):.1f}% fewer)')
    longest = sorted(merged.values(), key=lambda b: -len(b['insns']))[:5]
    print('\n  largest recovered blocks:')
    for b in longest:
        s = b['insns'][0][0]
        print(f'    {s:#09x}  {len(b["insns"]):4d} insns  ends in {b["term"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
