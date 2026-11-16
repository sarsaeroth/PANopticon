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
import argparse
import collections
import itertools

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
        if lo <= rva and rva < hi:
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
        insns = []
        term = None
        targets = []
        callee = None
        for i in md.disasm(raw, ib + rva):
            cur = i.address - ib
            # Stop before another leader only when it is adjacent-ish; a distant
            # leader means we have run off the end of this block into filler.
            if insns and cur in lead:
                term = 'fallthrough'
                targets = [cur]
                break
            insns.append((cur, i.mnemonic, i.op_str, i.size))
            m = i.mnemonic
            ops = i.op_str
            if m in TERM_STOP:
                term = m
                break
            if m in TERM_UNCOND:
                if ops.startswith('0x'):
                    term = 'jmp'
                    targets = [int(ops, 16) - ib]
                else:
                    term = 'jmp_indirect'
                break
            if m in JCC:
                nxt = cur + i.size
                if ops.startswith('0x'):
                    term = 'jcc'
                    targets = [int(ops, 16) - ib, nxt]
                else:
                    term = 'jcc_indirect'
                    targets = [nxt]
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
            if not term:
                term = 'undecoded'
            blocks[rva] = {'insns': insns, 'term': term,
                           'targets': targets, 'sec': nm, 'callee': callee}
    return blocks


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
    # Distinct predecessors per block, over static targets AND observed edges.
    # Both sources, or the merge is unsound: a block reached only by an
    # indirect jump has static in-degree 0. DISTINCT, from a set of (pred,
    # target) pairs: counting edge instances double-counts every direct jump
    # (static target + observed successor) and collapses nothing -- the first
    # result this produced, 12,257 -> 12,257, was that bug.
    pairs = set()
    for src_rva, b in blocks.items():
        for t in b['targets']:
            pairs.add((src_rva, t))
    if edges:
        for src_rva, succ in edges.items():
            for t in succ:
                pairs.add((src_rva, t))
    indeg = collections.Counter()
    for _, t in pairs:
        indeg[t] += 1

    merged = dict(blocks)
    gone = set()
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
                tgt = blk['targets'][0]
                kind = 'static-jmp'
            elif term == 'fallthrough' and blk['targets']:
                tgt = blk['targets'][0]
                kind = 'static-fallthrough'
            elif trace_edges and term in ('jmp_indirect', 'ret') and edges:
                succ = {}
                if a in edges and edges[a]:
                    succ = edges[a]
                live = []
                for t in succ:
                    if t not in gone:
                        live.append(t)
                if len(succ) != 1 or not live:
                    continue
                tgt = live[0]
                kind = 'trace-indirect'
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
            if kind == 'static-fallthrough':
                body = blk['insns']
            else:
                body = blk['insns'][:-1]
            blk['insns'] = body + nxt['insns']
            blk['term'] = nxt['term']
            blk['targets'] = nxt['targets']
            if 'callee' in nxt:
                blk['callee'] = nxt['callee']
            else:
                blk['callee'] = None
            size_a = 0
            if 'size' in blk:
                size_a = blk['size']
            size_b = 0
            if 'size' in nxt:
                size_b = nxt['size']
            blk['size'] = size_a + size_b
            gone.add(tgt)
            counts[kind] += 1
            changed = True
        if rounds > 64:
            break
    survivors = {}
    for k, v in merged.items():
        if k not in gone:
            survivors[k] = v
    return survivors, rounds, counts


def stats(blocks, label):
    n = len(blocks)
    tot = 0
    ones = 0
    terms = collections.Counter()
    for b in blocks.values():
        tot += len(b['insns'])
        if len(b['insns']) == 1:
            ones += 1
        terms[b['term']] += 1
    print(f'\n{label}')
    print(f'  blocks              : {n:,}')
    print(f'  instructions        : {tot:,}   mean {tot/max(n,1):.2f}/block')
    print(f'  single-instruction  : {ones:,}  ({100.0*ones/max(n,1):.1f}%)')
    term_parts = []
    for k, v in terms.most_common(6):
        term_parts.append(f'{k}={v:,}')
    print('  terminators         : ' + ', '.join(term_parts))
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
        for nm, lo, hi, _ in secs:
            if nm == a.section:
                rng = (lo, hi)
                break
        if rng is None:
            raise SystemExit(f'no section {a.section}')

    edges = {}
    if a.section:
        section_note = f' in {a.section}'
    else:
        section_note = ''
    if a.blocks:
        # (start, size) in execution order, as vgkwatch appends them. The ORDER
        # is the point: the coverage bitmap this replaces threw it away, and
        # with it every indirect edge.
        seq = []
        for line in open(a.blocks):
            parts = line.split()
            if len(parts) != 2:
                continue
            try:
                seq.append((int(parts[0], 16), int(parts[1])))
            except ValueError:
                continue
        if rng:
            in_range = []
            for x, n in seq:
                if rng[0] <= x and x < rng[1]:
                    in_range.append((x, n))
            seq = in_range
        distinct = set()
        for x, _ in seq:
            distinct.add(x)
        uniq = len(distinct)
        print(f'{a.image}: {len(seq):,} trace entries, {uniq:,} distinct blocks'
              + section_note)

        # Blocks with the extents the CPU actually used: each decoded to exactly
        # `size` bytes, so nothing is inferred about where a block stops. A block
        # ending without a control-flow instruction is not malformed -- QEMU ends
        # a TB at a page boundary and at its instruction cap, so ~33% of vgk's
        # blocks end mid-computation and fall through, as the trace says.
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        JUMP = capstone.CS_GRP_JUMP
        CALL = capstone.CS_GRP_CALL
        RET = capstone.CS_GRP_RET
        sizes = {}
        for start, n in seq:
            sizes[start] = n
        blocks = {}
        bad = collections.Counter()
        for rva, size in sizes.items():
            raw, nm = read_at(secs, rva, size)
            if len(raw) < size:
                bad['unreadable'] += 1
                continue
            insns = []
            off = 0
            last = None
            for i in md.disasm(raw, ib + rva):
                if i.address - ib - rva != off:
                    break
                insns.append((i.address - ib, i.mnemonic, i.op_str, i.size))
                last = i
                off = off + i.size
                if off >= size:
                    break
            if off != size or last is None:
                bad['misdecoded'] += 1
                continue
            groups = set(last.groups)
            end = rva + size
            term = 'fallthrough'
            targets = [end]
            callee = None
            if RET in groups:
                # NOT a function return. At 0x42617b vgk does
                # `lea rax,[rip+8]; push [rsp+0x228]; ret`, which is a computed
                # jump. Treating it as a boundary is what capped function recovery
                # at 20.2% of blocks, so here it is just an indirect transfer whose
                # target the trace supplies.
                term = 'ret'
                targets = []
            elif JUMP in groups:
                direct = last.op_str.startswith('0x')
                tgt = None
                if direct:
                    tgt = int(last.op_str, 16) - ib
                if last.mnemonic in TERM_UNCOND:
                    if direct:
                        term = 'jmp'
                        targets = [tgt]
                    else:
                        term = 'jmp_indirect'
                        targets = []
                else:
                    if direct:
                        term = 'jcc'
                        targets = [tgt, end]
                    else:
                        term = 'jcc_indirect'
                        targets = [end]
            elif CALL in groups:
                direct = last.op_str.startswith('0x')
                if direct:
                    term = 'call'
                    callee = int(last.op_str, 16) - ib
                else:
                    term = 'call_indirect'
                    callee = None
                targets = [end]
            blocks[rva] = {'insns': insns, 'term': term, 'targets': targets,
                           'sec': nm, 'callee': callee, 'size': size}
        if bad:
            bad_parts = []
            for k, v in bad.items():
                bad_parts.append(f'{k}: {v:,}')
            print('  ' + ', '.join(bad_parts))

        # Successors actually taken, from consecutive trace entries only. An
        # indirect jump with exactly ONE observed target is a dispatch that went
        # one way on this run (collapsible with the trace as warrant); one with
        # many is a real dispatcher.
        edges = collections.defaultdict(collections.Counter)
        for idx in range(len(seq) - 1):
            src_rva = seq[idx][0]
            dst_rva = seq[idx + 1][0]
            if src_rva in blocks and dst_rva in blocks:
                edges[src_rva][dst_rva] += 1
        print(f'  decoded {len(blocks):,}/{uniq:,} to their traced extent')
    else:
        leaders = leaders_from(open(a.coverage, 'rb').read())
        if rng:
            in_range = []
            for r in leaders:
                if rng[0] <= r and r < rng[1]:
                    in_range.append(r)
            leaders = in_range
        print(f'{a.image}: {len(leaders):,} trace-anchored leaders'
              + section_note)
        blocks = build(secs, ib, leaders)

    n0, t0 = stats(blocks, 'before collapsing')
    # how much of the graph is indirect, and how far the trace gets us
    if edges:
        rows = []
        for k in ('jmp_indirect', 'call_indirect', 'jcc_indirect', 'ret'):
            sites = []
            for site_rva, b in blocks.items():
                if b['term'] == k:
                    sites.append(site_rva)
            if not sites:
                continue
            seen = []
            for site_rva in sites:
                if site_rva in edges:
                    seen.append(len(edges[site_rva]))
                else:
                    seen.append(0)
            one = 0
            none = 0
            for c in seen:
                if c == 1:
                    one += 1
                if c == 0:
                    none += 1
            rows.append((k, len(sites), one, none, max(seen)))
        print('\n  indirect control flow (static target: none; trace target: observed)')
        print(f'    {"terminator":16} {"sites":>7} {"1 target":>9} '
              f'{"0 targets":>10} {"max":>5}')
        for k, n, one, none, mx in rows:
            print(f'    {k:16} {n:7,} {one:9,} {none:10,} {mx:5,}')
    merged, rounds, counts = collapse(blocks, edges, a.trace_collapse)
    n1, t1 = stats(merged, f'after collapsing ({rounds} rounds)')
    merge_parts = []
    for k, v in counts.most_common():
        merge_parts.append(f'{k}={v:,}')
    merge_text = ', '.join(merge_parts)
    if not merge_text:
        merge_text = 'none'
    print('  merges              : ' + merge_text)
    print(f'\n  block reduction     : {n0:,} -> {n1:,}  '
          f'({100.0*(n0-n1)/max(n0,1):.1f}% fewer)')
    if t0 != t1:
        # Collapsing drops one jmp per static merge and nothing else. Any other
        # movement means instructions were lost or duplicated -- check it here
        # rather than discovering it in a decompilation weeks later.
        lost = t0 - t1
        expect = counts['static-jmp'] + counts['trace-indirect']
        if lost == expect:
            flag = 'ok'
        else:
            flag = 'UNEXPECTED'
        print(f'  instructions        : {t0:,} -> {t1:,}  '
              f'({lost:,} dropped, {expect:,} terminators merged away) {flag}')

    by_length = list(merged.values())
    by_length.sort(key=lambda b: -len(b['insns']))
    longest = by_length[:5]
    print('\n  largest recovered blocks:')
    for b in longest:
        st = b['insns'][0][0]
        print(f'    {st:#09x}  {len(b["insns"]):4d} insns  '
              f'ends in {b["term"]}  [{b.get("sec")}]')

    if a.dump:
        import json
        out = {}
        for k, v in merged.items():
            insns = []
            for c, m, o, sz in v['insns']:
                insns.append([f'{c:#x}', m, o, sz])
            targets = []
            for t in v['targets']:
                targets.append(f'{t:#x}')
            if v.get('callee'):
                callee = f'{v["callee"]:#x}'
            else:
                callee = None
            out[f'{k:#x}'] = {'insns': insns, 'term': v['term'], 'targets': targets,
                              'sec': v['sec'], 'callee': callee}
        with open(a.dump, 'w') as fh:
            json.dump(out, fh)
        print(f'\n  wrote {a.dump}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
