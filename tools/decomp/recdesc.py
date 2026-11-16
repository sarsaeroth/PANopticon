#!/usr/bin/env python3
"""
Recursive-descent disassembly seeded from verified addresses.

A linear sweep of .grfn1 is fiction: ~9,293 conditional jumps per MB target
something that is not an instruction boundary, because jumps are hidden inside
immediates (targets/vanguard/docs/grfn1-antidisasm.md). Sweeping decodes the carrier and misses
the payload.

Following control flow instead resolves those, because the decoder lands where
execution lands. This is the static half of the trace-anchored approach: it
needs a correct seed, and it cannot resolve indirect branches -- which is
exactly where a real execution trace has to take over.

    recdesc.py vgk.sys --seed 0x42618d --budget 4000
"""
import argparse
import collections

import capstone
import pefile

UNCOND = {'jmp'}
JCC = {'jo','jno','js','jns','je','jne','jb','jnb','ja','jbe','jl','jge',
       'jle','jg','jp','jnp'}
STOP = {'ret', 'retf', 'iret', 'iretd', 'iretq', 'hlt', 'ud2'}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--section', default='.grfn1')
    ap.add_argument('--seed', action='append', default=[],
                    help='RVA to seed from (hex ok); repeatable')
    ap.add_argument('--seeds-file',
                    help='file of RVAs, one per line -- 6k seeds do not fit in argv')
    ap.add_argument('--budget', type=int, default=5000)
    a = ap.parse_args()

    # the section's bytes and its VA
    pe = pefile.PE(a.image, fast_load=True)
    secs = {}
    for sec in pe.sections:
        secs[sec.Name.rstrip(b'\x00').decode()] = sec
    if a.section not in secs:
        raise SystemExit(f'no section {a.section}; have {sorted(secs)}')
    ib = pe.OPTIONAL_HEADER.ImageBase
    data = secs[a.section].get_data()
    base = ib + secs[a.section].VirtualAddress

    raw = list(a.seed)
    if a.seeds_file:
        for ln in open(a.seeds_file):
            if ln.strip():
                raw.append(ln.strip())
    if not raw:
        raise SystemExit('need --seed or --seeds-file')
    seeds = []
    for x in raw:
        seeds.append(ib + int(x, 0))
    print(f'{a.section}: {len(data):,} bytes at {base - ib:#x}')
    if len(seeds) <= 6:
        seed_hex = []
        for sd in seeds:
            seed_hex.append(hex(sd - ib))
        print(f'seeds: {", ".join(seed_hex)}')
    else:
        print(f'seeds: {len(seeds):,} (from {a.seeds_file})')

    # recursive descent: follow control flow from the seeds, within budget
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    found = set()
    work = list(seeds)
    stats = collections.Counter()
    while work and len(found) < a.budget:
        pc = work.pop()
        while pc not in found and len(found) < a.budget:
            off = pc - base
            if off < 0 or off >= len(data):
                stats['out_of_range'] += 1
                break
            ins = None
            for decoded in md.disasm(data[off:off + 16], pc):
                ins = decoded
                break
            if ins is None:
                stats['undecodable'] += 1
                break
            found.add(pc)
            stats['insns'] += 1
            m = ins.mnemonic
            ops = ins.op_str
            if m in STOP:
                stats['stop'] += 1
                break
            if m in JCC and ops.startswith('0x'):
                work.append(int(ops, 16))          # taken branch
                pc = ins.address + ins.size        # fallthrough
                continue
            if m in UNCOND:
                if ops.startswith('0x'):
                    pc = int(ops, 16)
                    continue
                stats['indirect_jmp'] += 1
                break
            if m == 'call':
                if ops.startswith('0x'):
                    work.append(int(ops, 16))
                else:
                    stats['indirect_call'] += 1
                pc = ins.address + ins.size
                continue
            pc = ins.address + ins.size
    if not found:
        print('nothing decoded')
        return 1

    # Compare ONLY on instructions descent proved reachable. Sweeping the whole
    # min..max span and calling everything it finds a "phantom" is an artifact:
    # descent explores one path, so most of that span is simply unvisited, not
    # wrong.
    lo = min(found)
    hi = max(found) + 16
    # linear sweep over [lo, hi), resuming past undecodable bytes
    lin = set()
    off = lo - base
    end = hi - base
    while off < end:
        got = 0
        for i in md.disasm(data[off:end], base + off):
            lin.add(i.address)
            got += i.size
        if got:
            off += got
        else:
            off += 1
    only_rd = sorted(found - lin)
    agree = len(found & lin)

    print(f'\nreachable instructions proved by descent : {len(found):,}')
    print(f'  also seen by the linear sweep          : {agree:,}')
    print(f'  MISSED by the sweep                    : {len(only_rd):,}')
    print(f'  sweep recall on reachable code         : '
          f'{100.0*agree/len(found):.1f}%')
    print(f'\n(the sweep also decodes {len(lin)-agree:,} addresses across the '
          f'{hi-lo:,}-byte span\n that descent never visited -- unvisited, not '
          f'necessarily wrong)')
    for k, v in sorted(stats.items()):
        print(f'    {k:16s} {v:,}')
    print('\nfirst few instructions the sweep cannot see:')
    for addr in only_rd[:6]:
        ins = None
        for decoded in md.disasm(data[addr - base:addr - base + 16], addr):
            ins = decoded
            break
        if ins:
            print(f'    {addr-ib:#08x}  {ins.bytes.hex():<14} '
                  f'{ins.mnemonic} {ins.op_str[:40]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
