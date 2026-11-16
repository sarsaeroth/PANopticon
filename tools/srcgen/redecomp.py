#!/usr/bin/env python3
"""Re-decompile under-recovered functions with the function list seeded.

`pdataseed` establishes that 93-95% of empty bodies are recoverable once angr
knows which addresses are functions. This applies that to a corpus in place:
find the units that came back empty, decompile them again with the seed, and
write back the ones that improved.

Only the under-recovered units are touched, so a run costs minutes rather than
the hours a full re-decompilation would, and a unit is only replaced if the new
output actually has more in it.

This writes IN PLACE, and it will refuse to follow a symlink. The staged corpus
directories under a build tree are symlinks into targets/vanguard/docs/decomp-output, and `cp -r`
copies symlinks as symlinks -- so a `cp -r` "copy" of one is not a copy, and
writing to it silently edits the original corpus. That happened here, to 3,222
files, before the check below existed. Use `cp -rL` for a real copy.

    redecomp.py <pe> <corpus-dir> [--limit N]
"""
import argparse
import logging
import os
import re
import struct
import sys
import tempfile

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pdataseed import seed, seed_from_branches
from recovery import under_recovered, statements as stmts

HDR = re.compile(r'@ 0x([0-9a-f]+)\s+(\d+) bytes')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pe')
    ap.add_argument('corpus')
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--blob-section', default=None, metavar='NAME',
                    help='load this section as a flat blob instead of loading the '
                         'PE. vgc and vgm declare NumberOfRvaAndSizes=11 and cle '
                         'dies indexing past the short data directory, so the only '
                         'way to reach them is the same blob path their '
                         'decompilation already uses.')
    ap.add_argument('--blob-range', default=None, metavar='LO-HI',
                    help='with --blob-section, load only this address range of the '
                         'section. vgc .grfn1 is 99 MB and vgm .grfn1 21 MB; a CFG '
                         'over either exceeds any practical budget, but slicing '
                         'makes them tractable the same way --region does for a PE.')
    ap.add_argument('--region', default=None, metavar='LO-HI',
                    help='hex address range to build the CFG over, e.g. '
                         '143db7000-143e00000. CFGFast over a 78 MB image spends '
                         'more than ten minutes before reaching a single function; '
                         'restricting it to the region the targets live in makes '
                         'the driver tractable.')
    a = ap.parse_args()

    under = []
    for f in sorted(os.listdir(a.corpus)):
        if not f.endswith('.c'):
            continue
        path = os.path.join(a.corpus, f)
        src = open(path, errors='replace').read()
        m = HDR.search(src)
        if not m:
            continue
        if under_recovered(src):
            under.append((int(m.group(1), 16), path, src.split('\n')[0]))
    if a.limit:
        under = under[:a.limit]
    print(f'  under-recovered units: {len(under):,}')

    if a.blob_section:
        d = open(a.pe, 'rb').read()
        pe = struct.unpack('<I', d[0x3c:0x40])[0]
        nsec = struct.unpack('<H', d[pe + 6:pe + 8])[0]
        optoff = pe + 24
        base = struct.unpack('<Q', d[optoff + 24:optoff + 32])[0]
        so = optoff + struct.unpack('<H', d[pe + 20:pe + 22])[0]
        blob = None
        for i in range(nsec):
            o = so + i * 40
            if d[o:o + 8].rstrip(b'\0').decode('latin1') != a.blob_section:
                continue
            vsz, va, rsz, ro = struct.unpack('<IIII', d[o + 8:o + 24])
            blob = d[ro:ro + rsz]
            blob_va = base + va
        if blob is None:
            print(f'  no section {a.blob_section}')
            return 1
        if a.blob_range:
            range_parts = a.blob_range.split('-')
            lo = int(range_parts[0], 16)
            hi = int(range_parts[1], 16)
            off_lo = max(0, lo - blob_va)
            off_hi = min(len(blob), hi - blob_va)
            if off_hi <= off_lo:
                print('  range does not intersect the section')
                return 1
            blob = blob[off_lo:off_hi]
            blob_va = blob_va + off_lo
        inside = []
        for u in under:
            if blob_va <= u[0] and u[0] < blob_va + len(blob):
                inside.append(u)
        under = inside
        print(f'  section {a.blob_section} at 0x{blob_va:x}, {len(blob):,} bytes; '
              f'{len(under):,} under-recovered units inside it')
        tf = tempfile.NamedTemporaryFile(suffix='.bin', delete=False)
        tf.write(blob)
        tf.close()
        proj = angr.Project(tf.name, main_opts={
            'backend': 'blob', 'arch': 'AMD64',
            'base_addr': blob_va, 'entry_point': blob_va})
        cfg = proj.analyses.CFGFast(normalize=True, force_complete_scan=False)
        # branch targets computed from the blob itself -- no header needed
        targets = set()
        for i in range(len(blob) - 5):
            if blob[i] not in (0xE9, 0xE8):
                continue
            t = blob_va + i + 5 + struct.unpack('<i', blob[i + 1:i + 5])[0]
            if blob_va <= t and t < blob_va + len(blob):
                targets.add(t)
        added = 0
        for t in sorted(targets):
            if not proj.kb.functions.contains_addr(t):
                try:
                    proj.kb.functions.function(addr=t, create=True)
                    added += 1
                except Exception:
                    pass
        print(f'  seeded {added:,} of {len(targets):,} branch targets in the blob')
        return rerun(proj, cfg, under)

    proj = angr.Project(a.pe, auto_load_libs=False)
    if a.region:
        range_parts = a.region.split('-')
        lo = int(range_parts[0], 16)
        hi = int(range_parts[1], 16)
        inside = []
        for u in under:
            if lo <= u[0] and u[0] < hi:
                inside.append(u)
        under = inside
        print(f'  restricted to 0x{lo:x}-0x{hi:x}: {len(under):,} units')
        cfg = proj.analyses.CFGFast(normalize=True, force_complete_scan=False,
                                    regions=[(lo, hi)])
    else:
        cfg = proj.analyses.CFGFast(normalize=True, force_complete_scan=False)
    k, added = seed(proj, a.pe)
    n_t, added2 = seed_from_branches(proj, a.pe)
    print(f'  seeded: {added:,} from .pdata, {added2:,} from {n_t:,} branch targets')

    return rerun(proj, cfg, under)


def rerun(proj, cfg, under):
    improved = 0
    same = 0
    failed = 0
    symlinked = 0
    for addr, path, header in under:
        try:
            fn = proj.kb.functions.get_by_addr(addr)
            d = proj.analyses.Decompiler(fn, cfg=cfg.model)
            text = ''
            if d.codegen and d.codegen.text:
                text = d.codegen.text
        except Exception:
            failed += 1
            continue
        # improved means it is no longer under-recovered by the shared rule --
        # not merely that it gained a statement
        if not under_recovered(header + '\n\n' + text):
            if os.path.islink(path):
                # Writing here would edit whatever the link points at, which is
                # the shared corpus, not this caller's copy.
                symlinked += 1
                continue
            open(path, 'w').write(header + '\n\n' + text + '\n')
            improved += 1
        else:
            same += 1
    if symlinked:
        print(f'  REFUSED   {symlinked:,} units are symlinks -- writing would edit the '
              f'shared corpus, not this copy. Re-copy with `cp -rL`.')
    print(f'  improved  {improved:,}')
    print(f'  unchanged {same:,}')
    print(f'  errored   {failed:,}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
