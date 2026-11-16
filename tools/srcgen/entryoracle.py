#!/usr/bin/env python3
"""Infer function entry points from call targets, and measure the inference.

`.pdata` says where a PE's functions begin, and vgk, vgc and vgm encrypt it. So
the check that separates real functions from mid-function fragments -- the one
that showed every previously-claimed behavioural agreement was a fragment -- is
unavailable on exactly the binaries that matter.

There is another signal. If any recovered function calls `sub_X`, then `sub_X`
is a function entry: something in the program transfers control to it with a
return expected. That evidence survives encryption, because it lives in the
decompiled code rather than in a section header.

The point of doing it this way: `vgtray` ships `.pdata` in the clear, so the
oracle can be scored against ground truth on one binary before being trusted on
the three where no ground truth exists. That is the same argument the surrogate
in tools/obfchain makes, applied to a different question.

    entryoracle.py <corpus-dir> [--truth entries.txt]
"""
import argparse
import collections
import os
import re
import sys

DEF  = re.compile(r'^[A-Za-z_][\w \*]*?\b(sub_[0-9a-fA-F]+)\s*\(', re.M)
CALL = re.compile(r'\b(sub_[0-9a-fA-F]+)\s*\(')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('corpus')
    ap.add_argument('--truth')
    ap.add_argument('-o', '--out')
    a = ap.parse_args()

    called = collections.Counter()
    defined = set()
    for fn in os.listdir(a.corpus):
        if not fn.endswith('.c'):
            continue
        src = open(os.path.join(a.corpus, fn), errors='replace').read()
        d = DEF.search(src)
        if not d:
            continue
        me = d.group(1)
        defined.add(me)
        for c in CALL.findall(src):
            if c != me:                      # a self-call is not evidence
                called[c] += 1

    inferred = set()
    for c in called:
        if c in defined:
            inferred.add(c)
    print(f'  corpus functions      {len(defined):,}')
    print(f'  called by another     {len(inferred):,}  '
          f'({100*len(inferred)/max(1,len(defined)):.1f}%)')

    if a.truth and os.path.exists(a.truth):
        truth = set()
        for l in open(a.truth):
            if l.strip():
                truth.add('sub_' + l.strip().lstrip('0'))
        # names normalised to drop leading zeros after `sub_`
        D = set()
        for x in defined:
            D.add('sub_' + x[4:].lstrip('0'))
        I = set()
        for x in inferred:
            I.add('sub_' + x[4:].lstrip('0'))
        T = truth & D                        # only judge what the corpus contains
        tp = len(I & T)
        fp = len(I - T)
        fn_ = len(T - I)
        print(f'  ground truth (.pdata) {len(T):,} of the corpus are real entries')
        print(f'    inferred correct    {tp:,}')
        print(f'    inferred wrongly    {fp:,}   (called, but .pdata says not an entry)')
        print(f'    missed              {fn_:,}   (real entry nothing in the corpus calls)')
        if tp + fp:
            print(f'    precision           {100*tp/(tp+fp):.1f}%'
                  '   <- how often "is called" means "is a function"')
        if tp + fn_:
            print(f'    recall              {100*tp/(tp+fn_):.1f}%')
    if a.out:
        out_lines = []
        for x in inferred:
            out_lines.append(x[4:])
        out_lines.sort()
        open(a.out, 'w').write('\n'.join(out_lines))
        print(f'  wrote {a.out}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
