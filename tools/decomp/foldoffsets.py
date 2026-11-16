#!/usr/bin/env python3
"""
Score whether folding an opaque constant turns its multipliers into frame offsets.

The construct, verified by hand at vgk .grfn1 0x143551b48 and generalised here:
memory is addressed as `&(&base)[N * v]` where v is an opaque constant, and the
protector chose N = offset * v^-1 (mod 2^32). Fold v and the addressing becomes
ordinary frame offsets.

Element size matters and is not always 1. Where the decompiled base is a
`long long *`, C scales the index, so the byte offset is (N*v*8) mod 2^32 --
which is why one function scored 0/34 under the byte-indexed assumption and
34/34 once scaling was allowed.

THE CONTROL GETS THE SAME FREEDOM. Letting the real constant try four element
sizes and best-of-four while the random control gets one would manufacture the
result. Both pick their best S from the same set.

    foldoffsets.py <opaque-report.tsv> [--ctrl N]
"""
import argparse
import collections
import random
import re

M32 = 0xffffffff
SIZES = (1, 2, 4, 8)


def s32(x):
    if x >= (1 << 31):
        return x - (1 << 32)
    return x


def sane(p):
    return p % 8 == 0 and abs(s32(p)) < 0x2000


def best(mult, K):
    """Best element size for this constant, and how many multipliers resolve."""
    bs = 1
    bn = -1
    for S in SIZES:
        n = sum(1 for m in mult if sane((m * K * S) & M32))
        if n > bn:
            bs = S
            bn = n
    return bs, bn


def multipliers(txt, var):
    out = [int(m.group(1)) for m in
           re.finditer(r'\b(\d{6,12})\s*\*\s*' + re.escape(var) + r'\b', txt)]
    out += [int(m.group(1), 16) for m in
            re.finditer(r'\b0x([0-9a-fA-F]{6,8})\s*\*\s*' + re.escape(var) + r'\b', txt)]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('report')
    ap.add_argument('--ctrl', type=int, default=20)
    a = ap.parse_args()

    rnd = random.Random(11)
    real_ok = real_n = ctrl_ok = ctrl_n = 0
    sizes = collections.Counter()
    per = []
    full = 0
    for line in open(a.report):
        p = line.rstrip('\n').split('\t')
        if len(p) < 3:
            continue
        path = p[0]
        var = p[1]
        K = int(p[2], 16) & M32
        try:
            txt = open(path).read()
        except OSError:
            continue
        mult = multipliers(txt, var)
        if not mult:
            continue
        S, n = best(mult, K)
        sizes[S] += 1
        real_ok += n
        real_n += len(mult)
        if n == len(mult) and len(mult) >= 4:
            full += 1
        per.append((path.split('/')[-1], len(mult), n, S))
        for _ in range(a.ctrl):
            R = rnd.getrandbits(32) | 1
            _, cn = best(mult, R)          # same best-of-S freedom
            ctrl_ok += cn
            ctrl_n += len(mult)

    print(f'{len(per)} functions where an opaque constant is used as a multiplier')
    print(f'  multipliers                     : {real_n:,}')
    print(f'  resolve to frame offsets        : {real_ok:,}  '
          f'({100.0*real_ok/max(real_n,1):.1f}%)')
    print(f'  NULL CONTROL (same S freedom)   : {ctrl_ok:,}/{ctrl_n:,}  '
          f'({100.0*ctrl_ok/max(ctrl_n,1):.3f}%)')
    print(f'  functions resolving 100% (n>=4) : {full}')
    print(f'  element size chosen             : '
          + ', '.join(f'S={k}: {v}' for k, v in sorted(sizes.items())))
    part = []
    for r in per:
        if r[2] < r[1]:
            part.append(r)
    if part:
        print(f'\n  {len(part)} function(s) not fully resolved:')
        for nm, n, g, S in sorted(part, key=lambda r: r[2] - r[1])[:8]:
            print(f'    {nm:22} {g:3}/{n:3}  S={S}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
