#!/usr/bin/env python3
"""Measure the EFLAGS-in-memory obfuscation in an executed trace.

Vanguard's obfuscator spills the flags register to a stack slot and reloads it
before the branch that consumes it:

    cmp  ...                    ; defines flags
    pushfq
    pop   qword [rsp + K]       ; spill  -> slot K
    ... arbitrary relocated code ...
    push  qword [rsp + K]       ; reload <- slot K
    popfq
    jne   target                ; consumes flags

The point of the transform is that a branch no longer has to sit next to its
comparison, so blocks become freely relocatable. The cost to us is that the
flag def-use chain runs through memory: VEX models EFLAGS lazily, so once the
value escapes to a stack slot the decompiler cannot fold the comparison back
into a condition. No condition means no `if` and no `while`, which is a direct
mechanical cause of the goto rate on obfuscated sections.

This script does not rewrite anything. It answers the question that decides
whether a rewrite is worth building: how many spills pair up with a reload, and
how many of those reach exactly one condition?

    flagslots.py vgk.sys --blocks blocks.txt
"""
import argparse
import collections
import sys

import capstone
import pefile

FLAG_DEF = {'cmp', 'test', 'add', 'sub', 'and', 'or', 'xor', 'inc', 'dec',
            'shl', 'shr', 'sar', 'neg', 'bt', 'cmpxchg'}
JCC = {'jo','jno','js','jns','je','jne','jb','jnb','ja','jbe',
       'jl','jge','jle','jg','jp','jnp'}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--blocks', required=True,
                    help='vgkwatch block file, in EXECUTION order')
    ap.add_argument('--limit', type=int, default=200000)
    a = ap.parse_args()

    # sections as (name, lo, hi, bytes)
    pe = pefile.PE(a.image, fast_load=True)
    secs = []
    for sec in pe.sections:
        secs.append((sec.Name.rstrip(b'\x00').decode('latin1'), sec.VirtualAddress,
                     sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData),
                     sec.get_data()))
    ib = pe.OPTIONAL_HEADER.ImageBase

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = []
    for l in open(a.blocks, errors='replace'):
        if l.split():
            rows.append(l.split())

    # Linearise: the trace is already a straight-line program.
    seq = []
    for r in rows[:a.limit]:
        rva = int(r[0], 16)
        size = int(r[1])
        n = min(size, 64)
        raw = b''
        for _, l, h, d in secs:
            if l <= rva and rva < h:
                raw = d[rva - l:rva - l + n]
                break
        for ins in md.disasm(raw, ib + rva):
            seq.append(ins)

    spills = []
    reloads = []
    for i, ins in enumerate(seq[:-1]):
        nxt = seq[i + 1]
        if ins.mnemonic in ('pushfq', 'pushf') and nxt.mnemonic == 'pop' \
                and 'rsp' in nxt.op_str:
            spills.append((i, nxt.op_str))
        if ins.mnemonic == 'push' and 'rsp' in ins.op_str \
                and nxt.mnemonic in ('popfq', 'popf'):
            reloads.append((i, ins.op_str))

    print(f'linearised {len(seq):,} instructions from {len(rows[:a.limit]):,} '
          f'executed blocks')
    print(f'  spills  (pushfq -> pop [rsp+K]) : {len(spills):,}')
    print(f'  reloads (push [rsp+K] -> popfq) : {len(reloads):,}')

    # Match each reload to the nearest preceding spill of the same slot.
    matched = 0
    unmatched = 0
    dists = []
    conds = collections.Counter()
    defs = collections.Counter()
    for ri, slot in reloads:
        cand = []
        for si, sp_slot in spills:
            if sp_slot == slot and si < ri:
                cand.append(si)
        if not cand:
            unmatched += 1
            continue
        si = max(cand)
        matched += 1
        dists.append(ri - si)
        # what consumes the flags after the reload?
        for k in range(ri + 2, min(ri + 8, len(seq))):
            m = seq[k].mnemonic
            if m in JCC or m.startswith('set') or m.startswith('cmov'):
                conds[m] += 1
                break
            if m in FLAG_DEF:
                break
        # what defined the flags before the spill?
        for k in range(si - 1, max(si - 8, 0), -1):
            if seq[k].mnemonic in FLAG_DEF:
                defs[seq[k].mnemonic] += 1
                break

    print(f'\nreload -> spill matching (same slot, nearest preceding):')
    print(f'  matched   : {matched:,}')
    print(f'  unmatched : {unmatched:,}')
    if dists:
        dists.sort()
        print(f'  distance in instructions: min {dists[0]}, '
              f'median {dists[len(dists)//2]}, max {dists[-1]}')
    print(f'\n  condition consumed after reload: {dict(conds.most_common(8))}')
    print(f'  flag definer before spill      : {dict(defs.most_common(8))}')
    # "mem2reg for EFLAGS", analysis half. A pair is promotable when
    #   1. `pushfq ; pop [rsp+K]` is later followed by `push [rsp+K] ; popfq`
    #      for the SAME slot, and
    #   2. nothing writes slot K in between.
    # Condition 2 is expensive statically (no aliasing store may touch the slot)
    # and free on a trace: any writer of K is right there in the list. Promoting
    # replaces the memory round-trip with a virtual flag register, reconnecting
    # the def-use chain so the `cmp` and the `jcc` reassociate.
    live = {}                      # slot -> index of the spill that defined it
    pairs = []
    blocked = []
    for i, ins in enumerate(seq):
        if i:
            prev = seq[i - 1]
        else:
            prev = None

        if ins.mnemonic == 'pop' and 'rsp' in ins.op_str and prev is not None \
                and prev.mnemonic in ('pushfq', 'pushf'):
            live[ins.op_str] = i
            continue

        if ins.mnemonic in ('popfq', 'popf') and prev is not None \
                and prev.mnemonic == 'push' and 'rsp' in prev.op_str:
            if prev.op_str in live:
                si = live.pop(prev.op_str)
                pairs.append((si, i, prev.op_str))
            continue

        # slots whose value this instruction overwrites (destination operand)
        written = []
        if ins.mnemonic in WRITERS:
            dest = ins.op_str.split(',')[0].strip()
            for live_slot in live:
                if dest == live_slot:
                    written.append(live_slot)
        for live_slot in written:
            blocked.append((live.pop(live_slot), i, live_slot))
    print(f'\n  PROMOTABLE pairs (spill->reload, no intervening write): {len(pairs):,}')
    print(f'  blocked by an intervening write to the slot          : {len(blocked):,}')
    if pairs:
        span = []
        for i, j, _ in pairs:
            span.append(j - i)
        span.sort()
        print(f'  span in instructions: min {span[0]}, median {span[len(span)//2]}, '
              f'max {span[-1]}')

    slots = collections.Counter()
    for _, sp_slot in spills:
        slots[sp_slot] += 1
    print(f'\n  distinct slots used: {len(slots)}; busiest {slots.most_common(3)}')
    return 0

WRITERS = {'mov', 'and', 'or', 'xor', 'add', 'sub', 'pop', 'inc', 'dec', 'not',
           'imul', 'lea', 'cmovne', 'cmove', 'shl', 'shr', 'neg'}


if __name__ == '__main__':
    raise SystemExit(main())
