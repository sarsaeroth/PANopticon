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

Two ways in, and they are not equivalent:

  --coverage  a bitmap of executed bytes. Gives leaders and nothing else, so
              where a block ENDS has to be guessed, and 2,806 of them ran past
              the instruction cap into filler and were marked `no_terminator`.

  --blocks    start and size, appended in execution order. Gives exact extents
              -- measured on vgk, 12,257/12,257 distinct blocks decode to
              precisely their traced size, none undecodable, none overrunning --
              and, because the order is preserved, the OBSERVED successor of
              every indirect jump, call and computed `ret`. Prefer it.

The observed successors are what makes this tractable at all. 409 indirect jumps
and 83 indirect calls have no static target, and `ret` at 0x42617b is a computed
jump; statically the graph falls apart there. The trace does not give the
relation, only the edges taken on that run -- which is exactly the honest scope
of the result, and enough to slice within.

    cfg.py vgk.sys --blocks vgk-blocks-run2.txt
"""
import argparse, collections, itertools

import capstone
import pefile

TERM_UNCOND = {'jmp'}
TERM_RET = {'ret', 'retf', 'iret', 'iretd', 'iretq'}
TERM_STOP = TERM_RET | {'hlt', 'ud2'}
# Kept only for the --coverage path. Do NOT extend it: a hand-written list of
# conditional-jump mnemonics is how 223 blocks ending in `jae` were counted as
# "not control flow" during bring-up. capstone's CS_GRP_JUMP knows the aliases
# and the --blocks path uses that instead.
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

    LEGACY, and it undercounts badly. Prefer build_traced(). Measured against
    the traced extents on the same run, this path sees 28.6% of the instructions
    that executed: 822,664 of them sit past max_insn in the 2,763 blocks it
    labels `no_terminator`, whose true mean length is 393.7. Those are not
    filler -- 2,139 end with no branch at all, and 1,187 traced blocks are
    exactly 512 instructions long, QEMU's TB cap, reached without meeting a
    single control-flow instruction. Raising max_insn does not fix it either,
    because without extents there is nothing to say where to stop.

    Blocks keyed by leader RVA -> dict(insns, end, term, targets).
    """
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


def read_trace(path):
    """(start, size) in execution order, as vgkwatch appends them.

    Returns the raw sequence, not a set: the ORDER is the whole point. The
    coverage bitmap this replaces threw it away, and with it every indirect
    edge.
    """
    seq = []
    for line in open(path):
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            seq.append((int(parts[0], 16), int(parts[1])))
        except ValueError:
            continue
    return seq


def build_traced(secs, ib, seq):
    """Blocks with the extents the CPU actually used.

    A traced block is decoded to exactly `size` bytes -- not to the first
    control-flow instruction, and not to the next leader. That distinction is
    what removes the guessing: `no_terminator` disappears as a category because
    nothing is being inferred about where the block stops.

    A block that ends without a control-flow instruction is not malformed. QEMU
    ends a translation block at a page boundary and at its instruction cap too,
    so ~33% of vgk's blocks end mid-computation on `mov`, `and`, `not`, `popfq`.
    Those fall through, and the trace says so.
    """
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    JUMP, CALL, RET = (capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL,
                       capstone.CS_GRP_RET)
    sizes = {}
    for a, n in seq:
        sizes[a] = n
    blocks, bad = {}, collections.Counter()
    for rva, size in sizes.items():
        raw, nm = read_at(secs, rva, size)
        if len(raw) < size:
            bad['unreadable'] += 1
            continue
        insns, off, last = [], 0, None
        for i in md.disasm(raw, ib + rva):
            if i.address - ib - rva != off:
                break
            insns.append((i.address - ib, i.mnemonic, i.op_str, i.size))
            last, off = i, off + i.size
            if off >= size:
                break
        if off != size or last is None:
            bad['misdecoded'] += 1
            continue
        groups = set(last.groups)
        end = rva + size
        term, targets, callee = 'fallthrough', [end], None
        if RET in groups:
            # NOT a function return. At 0x42617b vgk does
            # `lea rax,[rip+8]; push [rsp+0x228]; ret`, which is a computed
            # jump. Treating it as a boundary is what capped function recovery
            # at 20.2% of blocks, so here it is just an indirect transfer whose
            # target the trace supplies.
            term, targets = 'ret', []
        elif JUMP in groups:
            direct = last.op_str.startswith('0x')
            tgt = int(last.op_str, 16) - ib if direct else None
            if last.mnemonic in TERM_UNCOND:
                term = 'jmp' if direct else 'jmp_indirect'
                targets = [tgt] if direct else []
            else:
                term = 'jcc' if direct else 'jcc_indirect'
                targets = ([tgt, end] if direct else [end])
        elif CALL in groups:
            direct = last.op_str.startswith('0x')
            term = 'call' if direct else 'call_indirect'
            callee = int(last.op_str, 16) - ib if direct else None
            targets = [end]
        blocks[rva] = {'insns': insns, 'term': term, 'targets': targets,
                       'sec': nm, 'callee': callee, 'size': size}
    if bad:
        print('  ' + ', '.join(f'{k}: {v:,}' for k, v in bad.items()))
    return blocks


def observed_edges(seq, blocks):
    """Successors actually taken, from consecutive trace entries.

    Only consecutive pairs count. A block appearing twice in the trace with two
    different successors has two observed edges, and the count matters: an
    indirect jump with exactly ONE observed target over 94,208 entries is a
    dispatch that only ever went one way on this run, which is collapsible with
    the trace as the warrant. One with many is a real dispatcher.
    """
    edges = collections.defaultdict(collections.Counter)
    for (a, _), (b, _) in zip(seq, itertools.islice(seq, 1, None)):
        if a in blocks and b in blocks:
            edges[a][b] += 1
    return edges


def indegree(blocks, edges=None):
    """Distinct predecessors per block, over static targets AND observed edges.

    Both sources, or the merge is unsound: a block reached only by an indirect
    jump has static in-degree 0, and merging its one static predecessor into it
    would silently drop the indirect path.

    DISTINCT predecessors, counted from a set of (pred, target) pairs. Counting
    edge instances instead double-counts every direct jump -- it appears once as
    a static target and again as an observed successor -- which puts every
    trampoline at in-degree 2 and collapses exactly nothing. That was the first
    result this produced: 12,257 -> 12,257, 0.0% fewer, which reads like a
    finding about the obfuscator and was a bug in this function.
    """
    pairs = set()
    for a, b in blocks.items():
        for t in b['targets']:
            pairs.add((a, t))
    if edges:
        for a, succ in edges.items():
            for t in succ:
                pairs.add((a, t))
    indeg = collections.Counter()
    for _, t in pairs:
        indeg[t] += 1
    return indeg


def collapse(blocks, edges=None, trace_edges=False):
    """Merge A into B when control reaches B from A and only from A.

    Two warrants, kept apart on purpose:

    STATIC -- A ends in a direct `jmp` to B, or runs off its end into B with no
    control-flow instruction at all (a QEMU translation block that stopped at a
    page boundary). Both are unconditional and provable from the bytes, so the
    merge is semantics-preserving and the result is valid on any run.

    TRACE (--trace-collapse) -- A ends in an indirect jump, an indirect call or
    a computed `ret`, and across all 94,208 trace entries it was only ever
    followed by B. That is evidence, not proof: the dispatch may have other
    targets this run never took. Such a merge is valid along the traced path
    only, which is the same scope traceslice already works in -- but it is a
    different claim, so it is off by default and counted separately.
    """
    indeg = indegree(blocks, edges)
    merged, gone = dict(blocks), set()
    counts = collections.Counter()
    rounds = 0
    changed = True
    while changed:
        changed = False
        rounds += 1
        for a, blk in list(merged.items()):
            if a in gone:
                continue
            term = blk['term']
            kind = None
            if term == 'jmp' and blk['targets']:
                tgt, kind = blk['targets'][0], 'static-jmp'
            elif term == 'fallthrough' and blk['targets']:
                tgt, kind = blk['targets'][0], 'static-fallthrough'
            elif trace_edges and term in ('jmp_indirect', 'ret') and edges:
                succ = edges.get(a) or {}
                live = [t for t in succ if t not in gone]
                if len(succ) != 1 or not live:
                    continue
                tgt, kind = live[0], 'trace-indirect'
            else:
                continue
            if tgt is None or tgt not in merged or tgt in gone or tgt == a:
                continue
            if indeg[tgt] != 1:
                continue
            nxt = merged[tgt]
            # Drop A's terminator only when it IS one. A fallthrough block ends
            # on ordinary computation -- `mov`, `not`, `popfq` -- and dropping
            # its last instruction would delete a live definition.
            body = blk['insns'] if kind == 'static-fallthrough' else blk['insns'][:-1]
            blk['insns'] = body + nxt['insns']
            blk['term'] = nxt['term']
            blk['targets'] = nxt['targets']
            blk['callee'] = nxt.get('callee')
            blk['size'] = blk.get('size', 0) + nxt.get('size', 0)
            gone.add(tgt)
            counts[kind] += 1
            changed = True
        if rounds > 64:
            break
    return {k: v for k, v in merged.items() if k not in gone}, rounds, counts


def dispatch_report(blocks, edges):
    """How much of the graph is indirect, and how far the trace gets us."""
    kinds = ('jmp_indirect', 'call_indirect', 'jcc_indirect', 'ret')
    rows = []
    for k in kinds:
        sites = [a for a, b in blocks.items() if b['term'] == k]
        if not sites:
            continue
        seen = [len(edges.get(a, ())) for a in sites]
        one = sum(1 for c in seen if c == 1)
        none = sum(1 for c in seen if c == 0)
        rows.append((k, len(sites), one, none, max(seen) if seen else 0))
    print('\n  indirect control flow (static target: none; trace target: observed)')
    print(f'    {"terminator":16} {"sites":>7} {"1 target":>9} '
          f'{"0 targets":>10} {"max":>5}')
    for k, n, one, none, mx in rows:
        print(f'    {k:16} {n:7,} {one:9,} {none:10,} {mx:5,}')
    return rows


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
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument('--coverage', help='executed-byte bitmap (leaders only)')
    src.add_argument('--blocks', help='start and size in execution order')
    ap.add_argument('--section', help='restrict to one section')
    ap.add_argument('--trace-collapse', action='store_true',
                    help='also merge indirect transfers that had exactly one '
                         'observed successor. Valid along the traced path only.')
    ap.add_argument('--dump', help='write the collapsed blocks as JSON')
    a = ap.parse_args()

    ib, secs = load_image(a.image)
    rng = None
    if a.section:
        rng = next(((lo, hi) for nm, lo, hi, _ in secs if nm == a.section), None)
        if rng is None:
            raise SystemExit(f'no section {a.section}')

    edges = {}
    if a.blocks:
        seq = read_trace(a.blocks)
        if rng:
            seq = [(x, n) for x, n in seq if rng[0] <= x < rng[1]]
        uniq = len({x for x, _ in seq})
        print(f'{a.image}: {len(seq):,} trace entries, {uniq:,} distinct blocks'
              + (f' in {a.section}' if a.section else ''))
        blocks = build_traced(secs, ib, seq)
        edges = observed_edges(seq, blocks)
        print(f'  decoded {len(blocks):,}/{uniq:,} to their traced extent')
    else:
        leaders = leaders_from(open(a.coverage, 'rb').read())
        if rng:
            leaders = [r for r in leaders if rng[0] <= r < rng[1]]
        print(f'{a.image}: {len(leaders):,} trace-anchored leaders'
              + (f' in {a.section}' if a.section else ''))
        blocks = build(secs, ib, leaders)

    n0, t0 = stats(blocks, 'before collapsing')
    if edges:
        dispatch_report(blocks, edges)
    merged, rounds, counts = collapse(blocks, edges, a.trace_collapse)
    n1, t1 = stats(merged, f'after collapsing ({rounds} rounds)')
    print('  merges              : ' + (', '.join(
        f'{k}={v:,}' for k, v in counts.most_common()) or 'none'))
    print(f'\n  block reduction     : {n0:,} -> {n1:,}  '
          f'({100.0*(n0-n1)/max(n0,1):.1f}% fewer)')
    if t0 != t1:
        # Collapsing drops one jmp per static merge and nothing else. Any other
        # movement means instructions were lost or duplicated -- check it here
        # rather than discovering it in a decompilation weeks later.
        lost = t0 - t1
        expect = counts['static-jmp'] + counts['trace-indirect']
        flag = 'ok' if lost == expect else 'UNEXPECTED'
        print(f'  instructions        : {t0:,} -> {t1:,}  '
              f'({lost:,} dropped, {expect:,} terminators merged away) {flag}')

    longest = sorted(merged.values(), key=lambda b: -len(b['insns']))[:5]
    print('\n  largest recovered blocks:')
    for b in longest:
        st = b['insns'][0][0]
        print(f'    {st:#09x}  {len(b["insns"]):4d} insns  '
              f'ends in {b["term"]}  [{b.get("sec")}]')

    if a.dump:
        import json
        with open(a.dump, 'w') as fh:
            json.dump({f'{k:#x}': {'insns': [[f'{c:#x}', m, o, sz]
                                             for c, m, o, sz in v['insns']],
                                   'term': v['term'],
                                   'targets': [f'{t:#x}' for t in v['targets']],
                                   'sec': v['sec'],
                                   'callee': (f'{v["callee"]:#x}'
                                              if v.get('callee') else None)}
                       for k, v in merged.items()}, fh)
        print(f'\n  wrote {a.dump}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
