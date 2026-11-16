#!/usr/bin/env python3
"""
Group trace-anchored blocks into functions.

slice.py needs boundaries. A CFG of 7,536 dispersed blocks has none, so this
recovers them the only way the data supports: every direct `call` names its
callee, and those callees are function entries. From each entry, walk the CFG
following intraprocedural edges (jmp, jcc, and the return side of a call) until
`ret`, and the blocks touched are that function's body.

What this cannot do is honest and worth stating: 409 indirect jumps and 83
indirect calls have no static target, so traversal stops there. Blocks reachable
only through them end up unassigned rather than silently attached to whichever
function happened to reach them.

    funcs.py vgk.sys --coverage cov.bin
"""
import argparse
import collections
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg as cfgmod


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--coverage', required=True)
    ap.add_argument('--min-blocks', type=int, default=2)
    a = ap.parse_args()

    ib, secs = cfgmod.load_image(a.image)
    leaders = cfgmod.leaders_from(open(a.coverage, 'rb').read())
    blocks = cfgmod.build(secs, ib, leaders)
    merged, _, _ = cfgmod.collapse(blocks)
    print(f'{len(merged):,} collapsed blocks from {len(leaders):,} leaders')

    # function entries are direct call targets; a body is everything reachable
    # from its entry without passing another entry or a return
    entries = set()
    for b in merged.values():
        if b.get('callee') is not None and b['callee'] in merged:
            entries.add(b['callee'])
    owner = {}
    bodies = {}
    for e in sorted(entries):
        body = set()
        work = [e]
        while work:
            blk_rva = work.pop()
            if blk_rva in body or blk_rva not in merged:
                continue
            body.add(blk_rva)
            blk = merged[blk_rva]
            if blk['term'] in ('ret', 'retf', 'iret', 'iretd', 'iretq'):
                continue
            for t in blk['targets']:
                if t in merged and t not in entries:
                    work.append(t)
        bodies[e] = body
        for b in body:
            if b not in owner:
                owner[b] = e

    sizes = []
    for v in bodies.values():
        sizes.append(len(v))
    sizes.sort(reverse=True)
    assigned = len(owner)
    print(f'\nfunction entries (direct call targets) : {len(entries):,}')
    print(f'blocks assigned to a function          : {assigned:,} '
          f'({100.0*assigned/max(len(merged),1):.1f}%)')
    print(f'blocks unassigned                      : {len(merged)-assigned:,}')
    if sizes:
        import statistics
        print(f'\nfunction size (blocks): median {statistics.median(sizes):.0f}  '
              f'mean {sum(sizes)/len(sizes):.1f}  max {sizes[0]:,}')
        for p in (50, 75, 90, 99):
            print(f'   p{p:<3} {sizes[int(len(sizes)*p/100)-1]:,}')

    insns = {}
    for e, body in bodies.items():
        total = 0
        for b in body:
            total += len(merged[b]['insns'])
        insns[e] = total
    ranked = list(insns.items())
    ranked.sort(key=lambda kv: -kv[1])
    top = ranked[:8]
    print('\nlargest functions by instruction count:')
    for e, n in top:
        print(f'   {e:#09x}  {len(bodies[e]):4d} blocks  {n:6,} insns  '
              f'[{merged[e]["sec"]}]')

    small = []
    for e, b in bodies.items():
        if len(b) >= a.min_blocks:
            small.append(e)
    print(f'\nfunctions with >= {a.min_blocks} blocks: {len(small):,} '
          f'-- these are what slice.py can be pointed at')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
