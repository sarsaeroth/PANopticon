#!/usr/bin/env python3
"""
Recursive-descent disassembly seeded from verified addresses.

A linear sweep of .grfn1 is fiction: ~9,293 conditional jumps per MB target
something that is not an instruction boundary, because jumps are hidden inside
immediates (docs/grfn1-antidisasm.md). Sweeping decodes the carrier and misses
the payload.

Following control flow instead resolves those, because the decoder lands where
execution lands. This is the static half of the trace-anchored approach: it
needs a correct seed, and it cannot resolve indirect branches -- which is
exactly where a real execution trace has to take over.

    recdesc.py vgk.sys --seed 0x42618d --budget 4000
"""
import argparse, collections

import capstone
import pefile

UNCOND = {'jmp'}
JCC = {'jo','jno','js','jns','je','jne','jb','jnb','ja','jbe','jl','jge',
       'jle','jg','jp','jnp'}
STOP = {'ret', 'retf', 'iret', 'iretd', 'iretq', 'hlt', 'ud2'}


def load(path, section):
    pe = pefile.PE(path, fast_load=True)
    secs = {s.Name.rstrip(b'\x00').decode(): s for s in pe.sections}
    if section not in secs:
        raise SystemExit(f'no section {section}; have {sorted(secs)}')
    s = secs[section]
    ib = pe.OPTIONAL_HEADER.ImageBase
    return pe, s.get_data(), ib + s.VirtualAddress, ib


def descend(data, base, seeds, budget):
    """Follow control flow. Returns (boundaries, stats)."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    seen, work = set(), list(seeds)
    stats = collections.Counter()
    while work and len(seen) < budget:
        a = work.pop()
        while a not in seen and len(seen) < budget:
            off = a - base
            if off < 0 or off >= len(data):
                stats['out_of_range'] += 1
                break
            ins = next(md.disasm(data[off:off + 16], a), None)
            if ins is None:
                stats['undecodable'] += 1
                break
            seen.add(a)
            stats['insns'] += 1
            m, ops = ins.mnemonic, ins.op_str
            if m in STOP:
                stats['stop'] += 1
                break
            if m in JCC and ops.startswith('0x'):
                work.append(int(ops, 16))          # taken branch
                a = ins.address + ins.size         # fallthrough
                continue
            if m in UNCOND:
                if ops.startswith('0x'):
                    a = int(ops, 16)
                    continue
                stats['indirect_jmp'] += 1
                break
            if m == 'call':
                if ops.startswith('0x'):
                    work.append(int(ops, 16))
                else:
                    stats['indirect_call'] += 1
                a = ins.address + ins.size
                continue
            a = ins.address + ins.size
    return seen, stats


def sweep(data, base, lo, hi):
    """Linear sweep over [lo,hi), resuming past undecodable bytes."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out, off = set(), lo - base
    end = hi - base
    while off < end:
        got = 0
        for i in md.disasm(data[off:end], base + off):
            out.add(i.address)
            got += i.size
        off += got if got else 1
    return out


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

    pe, data, base, ib = load(a.image, a.section)
    raw = list(a.seed)
    if a.seeds_file:
        raw += [ln.strip() for ln in open(a.seeds_file) if ln.strip()]
    if not raw:
        raise SystemExit('need --seed or --seeds-file')
    seeds = [ib + int(x, 0) for x in raw]
    print(f'{a.section}: {len(data):,} bytes at {base - ib:#x}')
    if len(seeds) <= 6:
        print(f'seeds: {", ".join(hex(s - ib) for s in seeds)}')
    else:
        print(f'seeds: {len(seeds):,} (from {a.seeds_file})')

    found, stats = descend(data, base, seeds, a.budget)
    if not found:
        print('nothing decoded'); return 1

    # Compare ONLY on instructions descent proved reachable. Sweeping the whole
    # min..max span and calling everything it finds a "phantom" is an artifact:
    # descent explores one path, so most of that span is simply unvisited, not
    # wrong.
    lo, hi = min(found), max(found) + 16
    lin = sweep(data, base, lo, hi)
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
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    print('\nfirst few instructions the sweep cannot see:')
    for addr in only_rd[:6]:
        ins = next(md.disasm(data[addr - base:addr - base + 16], addr), None)
        if ins:
            print(f'    {addr-ib:#08x}  {ins.bytes.hex():<14} '
                  f'{ins.mnemonic} {ins.op_str[:40]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
