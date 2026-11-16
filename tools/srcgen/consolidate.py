#!/usr/bin/env python3
"""Merge several decompilation runs of one section into a single corpus.

A section gets decompiled more than once -- a first pass, a gap sweep, a
re-run with .pdata seeding -- and the runs overlap. Windows are chosen by
address range, not by function, so the same function comes out of two windows
with different quality: one run saw its entry, the other started mid-function.

Picking by "newest run wins" throws away good recoveries, and picking by file
size rewards the verbose failure mode (a long chain of `unknown_*` assignments
scores higher than a correct three-line body). So the choice is made by the
same predicate the rest of the pipeline uses to decide whether a unit was
recovered at all, and only then by statement count.

  consolidate.py -o <out> <dir> [<dir>...]

Inputs are searched recursively; the filename (an address) is the identity.
"""
import argparse
import os
import shutil
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recovery import under_recovered, statements


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs', nargs='+')
    ap.add_argument('-o', '--out', required=True)
    ap.add_argument('-n', '--dry-run', action='store_true')
    a = ap.parse_args()

    best = {}          # basename -> (rank, path)
    seen = 0
    for d in a.dirs:
        for root, _, files in os.walk(d):
            for f in files:
                if not f.endswith('.c'):
                    continue
                seen += 1
                p = os.path.join(root, f)
                # rank, higher is better: recovered beats under-recovered,
                # then more body; unreadable ranks lowest
                try:
                    t = open(p, errors='replace').read()
                except OSError:
                    t = None
                if t is None:
                    r = (-1, -1)
                else:
                    if under_recovered(t):
                        recovered_flag = 0
                    else:
                        recovered_flag = 1
                    r = (recovered_flag, statements(t))
                if f not in best or r > best[f][0]:
                    best[f] = (r, p)

    kept = len(best)
    good = 0
    for r, _ in best.values():
        if r[0] == 1:
            good += 1
    print(f"scanned {seen} files in {len(a.dirs)} dirs")
    print(f"unique addresses {kept}   recovered {good} ({good*100//max(kept,1)}%)"
          f"   under-recovered {kept-good}")
    print(f"duplicates resolved {seen - kept}")
    if a.dry_run:
        return

    os.makedirs(a.out, exist_ok=True)
    for f, (_, p) in best.items():
        shutil.copyfile(p, os.path.join(a.out, f))
    print(f"wrote {kept} files to {a.out}")


if __name__ == '__main__':
    main()
