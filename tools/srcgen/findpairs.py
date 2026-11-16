#!/usr/bin/env python3
"""Find caller/callee pairs where both sides were recovered.

Substitution needs two things at once: a callee whose rebuilt version can stand
in for it, and a caller in the original image that actually calls it and can be
driven from outside. Direct `call rel32` sites give both -- the target is the
callee, and whichever recovered function contains the site is the caller.

    findpairs.py <pe> <trusted-list> <tu-dir> -o pairs.txt
"""
import argparse
import os
import struct
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from diffcheck import arity


IMAGE_SCN_MEM_EXECUTE = 0x20000000


def code_sections(d):
    """Every executable section, not just .text.

    vgk's recovered code is mostly in .grfn1 and .riot1 -- the protector's own
    sections -- so scanning .text alone found one usable pair out of 129 trusted
    functions. The call sites are there, in the sections the protector added.
    """
    pe = struct.unpack('<I', d[0x3c:0x40])[0]
    nsec = struct.unpack('<H', d[pe + 6:pe + 8])[0]
    optoff = pe + 24
    base = struct.unpack('<Q', d[optoff + 24:optoff + 32])[0]
    so = optoff + struct.unpack('<H', d[pe + 20:pe + 22])[0]
    out = []
    for i in range(nsec):
        o = so + i * 40
        name = d[o:o + 8].rstrip(b'\0').decode('latin1')
        vsz, va, rsz, ro = struct.unpack('<IIII', d[o + 8:o + 24])
        flags = struct.unpack('<I', d[o + 36:o + 40])[0]
        if rsz and (flags & IMAGE_SCN_MEM_EXECUTE):
            out.append((name, base + va, rsz, ro))
    return base, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pe')
    ap.add_argument('trusted')
    ap.add_argument('tudir')
    ap.add_argument('-o', '--out', required=True)
    ap.add_argument('--span', type=lambda x: int(x, 0), default=0x400,
                    help='how far back a call site may sit from its function start')
    a = ap.parse_args()
    d = open(a.pe, 'rb').read()
    base, sections = code_sections(d)
    if not sections:
        print('no executable sections')
        return 1

    # Callees: every trusted function. Arity does not matter for substitution --
    # the trampoline hands over four registers and a narrower function ignores
    # the extra ones -- so the arity filter that diffcheck needs only shrinks
    # this set for no reason.
    trusted = {}
    for l in open(a.trusted):
        n = l.strip()
        if not n:
            continue
        p = os.path.join(a.tudir, n + '.c')
        if not os.path.exists(p):
            continue
        addr, kinds = arity(p)
        if addr is None and n.startswith('sub_'):
            addr = int(n[4:], 16)
        if addr is not None:
            if kinds:
                trusted[addr] = (n, len(kinds))
            else:
                trusted[addr] = (n, 0)

    # Callers: ANY function in the corpus. A caller runs the original machine
    # code either way -- it does not have to be one we recovered -- so limiting
    # callers to the trusted set threw away most of the drivable call sites.
    callers = {}
    for f in os.listdir(a.tudir):
        if not f.endswith('.c') or not f.startswith('sub_'):
            continue
        addr, kinds = arity(os.path.join(a.tudir, f))
        if addr is None:
            continue
        if kinds:
            callers[addr] = (f[:-2], len(kinds))
        else:
            callers[addr] = (f[:-2], 0)

    pairs = []
    seen = set()
    for name, sva, ssz, sro in sections:
        blob = d[sro:sro + ssz]
        for i in range(len(blob) - 5):
            if blob[i] != 0xE8:
                continue
            site = sva + i
            tgt = site + 5 + struct.unpack('<i', blob[i + 1:i + 5])[0]
            if tgt not in trusted or tgt in seen:
                continue
            cands = []
            for x in callers:
                if x <= site and site < x + a.span:
                    cands.append(x)
            if not cands:
                continue
            c = max(cands)
            if c == tgt or callers[c][1] > 4:
                continue
            seen.add(tgt)
            pairs.append((callers[c][0], c, callers[c][1],
                          trusted[tgt][0], tgt, trusted[tgt][1]))
    with open(a.out, 'w') as f:
        for cn, c, ca, tn, t, ta in pairs:
            f.write(f'{cn} {c:x} {ca} {tn} {t:x} {ta}\n')
    section_names = []
    for n, _, _, _ in sections:
        section_names.append(n)
    print(f'  executable sections    ' + ', '.join(section_names))
    print(f'  trusted callees        {len(trusted):,}')
    print(f'  candidate callers      {len(callers):,}')
    print(f'  caller/callee pairs    {len(pairs):,}  -> {a.out}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
