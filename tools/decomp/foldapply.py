#!/usr/bin/env python3
"""
Rewrite a decompiled function with its opaque constants folded.

Two substitutions, both justified by measurement rather than by looking right:

  1. The opaque variable's assignment becomes its constant. foldconst.py proved
     the expression yields that value for every input.
  2. `(&base)[N * v]` becomes `(&base)[i]` with i the resolved index.
     foldoffsets.py measured 541/542 of these landing 8-byte aligned inside the
     frame against 0/10,840 for random constants.

Element size is carried through: where the base is a wider type C scales the
index, so the byte offset is (N*v*S) mod 2^32 and the index is that over S.

    foldapply.py <report.tsv> --out <dir>
"""
import argparse
import os
import re
import sys

M32 = 0xffffffff
SIZES = (1, 2, 4, 8)


def s32(x):
    if x >= (1 << 31):
        return x - (1 << 32)
    return x


def sane(p):
    return p % 8 == 0 and abs(s32(p)) < 0x2000


def pick_size(mult, K):
    bs = 1
    bn = -1
    for S in SIZES:
        n = sum(1 for m in mult if sane((m * K * S) & M32))
        if n > bn:
            bs = S
            bn = n
    return bs, bn


def apply(txt, var, K, verbose=False):
    pat = re.compile(r'\b(\d{6,12}|0x[0-9a-fA-F]{6,8})\s*\*\s*' + re.escape(var) + r'\b')
    mult = []
    for m in pat.finditer(txt):
        mult.append(int(m.group(1), 0))
    if not mult:
        return txt, 0, 1
    S, _ = pick_size(mult, K)

    def sub(m):
        n = int(m.group(1), 0)
        off = s32((n * K * S) & M32)
        return str(off // S)

    txt = pat.sub(sub, txt)
    # the opaque assignment itself
    txt = re.sub(r'(\b' + re.escape(var) + r'\s*=\s*)[^;]+;',
                 lambda m: f'{m.group(1)}0x{K:x}ULL;', txt, count=1)
    return txt, len(mult), S


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('report')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    byfile = {}
    for line in open(a.report):
        p = line.rstrip('\n').split('\t')
        if len(p) >= 3:
            byfile.setdefault(p[0], []).append((p[1], int(p[2], 16) & M32))
    n = tot = 0
    for path, consts in byfile.items():
        try:
            txt = open(path).read()
        except OSError:
            continue
        applied = 0
        for var, K in consts:
            txt, k, _ = apply(txt, var, K)
            applied += k
        if not applied:
            continue
        open(os.path.join(a.out, os.path.basename(path)), 'w').write(txt)
        n += 1
        tot += applied
    print(f'rewrote {n} files, {tot:,} index expressions folded -> {a.out}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
