#!/usr/bin/env python3
"""Argument values the binary uses anywhere, as a fallback for flattened code.

callargs.py pairs a call site with its callee, which needs a direct `call rel32`.
Control-flow flattening removes those: vgtray has a call site for 34.9% of its
recovered functions, vgm for 0.03%. So on the protected binaries there is no
per-function argument evidence at all.

There is still weaker evidence. Every value the program writes into an argument
register is a value some function is called with, even when which function is
not recoverable. Sampling that pool is not as good as knowing a function's own
arguments, but it is drawn from the program's actual domain rather than from
2^32.

Validated on vgtray, where per-function arguments ARE available, so the loss
from using the pool instead can be measured before trusting it anywhere else.

    argpool.py <pe> <trusted> <tu-dir> -o vectors.txt [--per-func N]
"""
import argparse
import os
import random
import struct
import sys
import capstone
import collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from findpairs import code_sections
from callargs import ARGREG
from diffcheck import arity


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pe')
    ap.add_argument('trusted')
    ap.add_argument('tudir')
    ap.add_argument('-o', '--out', required=True)
    ap.add_argument('--per-func', type=int, default=6)
    ap.add_argument('--seed', type=int, default=11)
    a = ap.parse_args()

    d = open(a.pe, 'rb').read()
    base, sections = code_sections(d)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    pool = collections.Counter()
    for name, sva, ssz, sro in sections:
        blob = d[sro:sro + ssz]
        # Linear disassembly stops dead at the first undecodable byte, and in
        # obfuscated code that is almost immediately -- scanning a 3.4 MB section
        # in one call yielded 25 distinct values. Restart past each failure.
        off = 0
        while off < len(blob):
            got = 0
            for ins in md.disasm(blob[off:], sva + off):
                got = (ins.address - sva) + ins.size - off
                if ins.mnemonic not in ('mov', 'lea'):
                    continue
                ops = ins.operands
                if len(ops) != 2 or ops[0].type != capstone.x86.X86_OP_REG:
                    continue
                if ARGREG.get(ins.reg_name(ops[0].reg)) is None:
                    continue
                if ops[1].type == capstone.x86.X86_OP_IMM:
                    pool[ops[1].imm & 0xFFFFFFFFFFFFFFFF] += 1
                elif ins.mnemonic == 'lea' and ops[1].type == capstone.x86.X86_OP_MEM \
                        and ops[1].mem.base == capstone.x86.X86_REG_RIP:
                    pool[ins.address + ins.size + ops[1].mem.disp] += 1
            off += max(got, 1)

    vals = []
    weights = []
    for v, c in pool.most_common():
        vals.append(v)
        weights.append(c)
    print(f'  distinct values written to argument registers : {len(vals):,}')
    if not vals:
        return 1
    # weights (collected above) lean toward values the program uses often
    rng = random.Random(a.seed)
    n = 0
    with open(a.out, 'w') as f:
        for line in open(a.trusted):
            fn = line.strip()
            if not fn:
                continue
            p = os.path.join(a.tudir, fn + '.c')
            if not os.path.exists(p):
                continue
            addr, kinds = arity(p)
            if addr is None or not kinds or len(kinds) > 4:
                continue
            for _ in range(a.per_func):
                vec = rng.choices(vals, weights=weights, k=len(kinds))
                hex_vals = []
                for v in vec:
                    hex_vals.append(f'{v:x}')
                f.write(f'{fn} {addr:x} {len(kinds)} '
                        + ' '.join(hex_vals) + '\n')
                n += 1
    print(f'  vectors written                               : {n:,}  -> {a.out}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
