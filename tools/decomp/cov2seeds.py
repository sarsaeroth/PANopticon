#!/usr/bin/env python3
"""
Turn a vgkwatch coverage bitmap into disassembly seeds.

The bitmap has one bit per image byte, set when a basic block *started* at that
RVA. Those starts are exactly what static analysis of .grfn1 cannot obtain on
its own: a linear sweep decodes carriers instead of payloads (~20% of provably
reachable instructions missed), and recursive descent stalls at the first
indirect branch, which is where vgk's entry path goes (`jmp rax`).

An executed block start is ground truth -- the CPU decoded exactly one stream,
and this is where it began.

    cov2seeds.py vgk-coverage.bin --image vgk.sys --report
    cov2seeds.py vgk-coverage.bin --image vgk.sys --seeds-out seeds.txt
"""
import argparse, collections

import pefile


def bits(data):
    """Yield the RVA of every set bit."""
    for byte_i, b in enumerate(data):
        if not b:
            continue
        for bit in range(8):
            if b & (1 << bit):
                yield (byte_i << 3) | bit


def sections(image):
    pe = pefile.PE(image, fast_load=True)
    out = []
    for s in pe.sections:
        nm = s.Name.rstrip(b'\x00').decode('latin1')
        out.append((nm, s.VirtualAddress,
                    s.VirtualAddress + max(s.Misc_VirtualSize,
                                           s.SizeOfRawData)))
    return out, pe.OPTIONAL_HEADER.ImageBase


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('bitmap')
    ap.add_argument('--image', required=True)
    ap.add_argument('--report', action='store_true')
    ap.add_argument('--seeds-out')
    ap.add_argument('--section', help='restrict seeds to this section')
    a = ap.parse_args()

    data = open(a.bitmap, 'rb').read()
    secs, ib = sections(a.image)
    rvas = list(bits(data))
    print(f'{a.bitmap}: {len(data):,} bytes, {len(rvas):,} executed block starts')
    if not rvas:
        print('  bitmap is empty -- the driver never reached the watched image')
        return 1

    per = collections.Counter()
    for r in rvas:
        hit = next((nm for nm, lo, hi in secs if lo <= r < hi), '(outside)')
        per[hit] += 1

    if a.report:
        print(f'\n{"section":12s} {"executed":>10s} {"size":>12s} {"covered":>9s}')
        print('-' * 48)
        size = {nm: hi - lo for nm, lo, hi in secs}
        for nm, n in per.most_common():
            sz = size.get(nm, 0)
            cov = f'{100.0*n/sz:.4f}%' if sz else '-'
            print(f'{nm:12s} {n:10,} {sz:12,} {cov:>9s}')

    if a.seeds_out:
        keep = rvas
        if a.section:
            rng = next(((lo, hi) for nm, lo, hi in secs if nm == a.section), None)
            if rng is None:
                raise SystemExit(f'no section {a.section}')
            keep = [r for r in rvas if rng[0] <= r < rng[1]]
        with open(a.seeds_out, 'w') as f:
            for r in keep:
                f.write(f'{r:#x}\n')
        print(f'\nwrote {len(keep):,} seeds to {a.seeds_out}'
              + (f' (section {a.section})' if a.section else ''))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
