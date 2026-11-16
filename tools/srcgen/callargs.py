#!/usr/bin/env python3
"""Recover the arguments the program actually passes, from its own call sites.

The binding limit on behavioural comparison is not recovery any more -- 97% of
the trusted set substitutes into the original image cleanly. It is that internal
functions cannot be driven from outside: 392 of 403 fault when handed arbitrary
values, because those values are outside any domain they are ever called with.

The program contains the answer. A call site sets up its arguments immediately
before the call, and a large share of them are immediates:

    mov ecx, 5
    mov edx, 0x140000000
    call sub_...

Reading those back gives arguments the binary really passes, obtained
statically -- no running process, no carve. Each one is a concrete input the
function is known to accept.

    callargs.py <pe> <trusted-list> <tu-dir> -o args.txt
"""
import argparse
import os
import struct
import sys
import capstone
import collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from findpairs import code_sections

ARGREG = {}
for i, names in enumerate((('rcx', 'ecx', 'cx', 'cl'), ('rdx', 'edx', 'dx', 'dl'),
                           ('r8', 'r8d', 'r8w', 'r8b'), ('r9', 'r9d', 'r9w', 'r9b'))):
    for n in names:
        ARGREG[n] = i


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pe')
    ap.add_argument('trusted')
    ap.add_argument('tudir')
    ap.add_argument('-o', '--out', required=True)
    ap.add_argument('--window', type=int, default=48,
                    help='bytes before the call to scan for argument setup')
    a = ap.parse_args()

    d = open(a.pe, 'rb').read()
    base, sections = code_sections(d)

    # Full section map, so a RIP-relative load can be resolved by reading the
    # value out of the image. `mov rcx, [rip+disp]` is an argument the program
    # passes just as much as `mov ecx, 5` is -- it is simply stored rather than
    # encoded, and the store is right there in the file.
    pe_off = struct.unpack('<I', d[0x3c:0x40])[0]
    nsec = struct.unpack('<H', d[pe_off + 6:pe_off + 8])[0]
    so = pe_off + 24 + struct.unpack('<H', d[pe_off + 20:pe_off + 22])[0]
    smap = []
    for i in range(nsec):
        o = so + i * 40
        vsz, va, rsz, ro = struct.unpack('<IIII', d[o + 8:o + 24])
        if rsz:
            smap.append((base + va, max(vsz, rsz), rsz, ro))

    trusted = {}
    for l in open(a.trusted):
        n = l.strip()
        if n and n.startswith('sub_'):
            trusted[int(n[4:], 16)] = n

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    found = collections.defaultdict(list)
    for name, sva, ssz, sro in sections:
        blob = d[sro:sro + ssz]
        for i in range(len(blob) - 5):
            if blob[i] != 0xE8:
                continue
            site = sva + i
            tgt = site + 5 + struct.unpack('<i', blob[i + 1:i + 5])[0]
            if tgt not in trusted:
                continue
            # walk forward from a little before the call and keep the last
            # immediate written to each argument register
            start = max(0, i - a.window)
            args = {}
            for ins in md.disasm(blob[start:i], sva + start):
                if ins.mnemonic not in ('mov', 'xor', 'lea'):
                    continue
                ops = ins.operands
                if len(ops) != 2 or ops[0].type != capstone.x86.X86_OP_REG:
                    continue
                reg = ins.reg_name(ops[0].reg)
                if reg not in ARGREG:
                    continue
                idx = ARGREG[reg]
                if ins.mnemonic == 'xor' and ops[1].type == capstone.x86.X86_OP_REG \
                        and ins.reg_name(ops[1].reg) == reg:
                    args[idx] = 0                       # xor r, r
                elif ops[1].type == capstone.x86.X86_OP_IMM:
                    args[idx] = ops[1].imm & 0xFFFFFFFFFFFFFFFF
                elif ins.mnemonic == 'lea' and ops[1].type == capstone.x86.X86_OP_MEM \
                        and ops[1].mem.base == capstone.x86.X86_REG_RIP:
                    args[idx] = ins.address + ins.size + ops[1].mem.disp
                elif ins.mnemonic == 'mov' and ops[1].type == capstone.x86.X86_OP_MEM \
                        and ops[1].mem.base == capstone.x86.X86_REG_RIP \
                        and ops[1].mem.index == 0:
                    # read the loaded value out of the file image, if mapped
                    src = ins.address + ins.size + ops[1].mem.disp
                    width_bytes = min(ops[1].size, 8)
                    val = None
                    for map_va, map_vsz, map_rsz, map_ro in smap:
                        if map_va <= src and src < map_va + map_vsz:
                            off = map_ro + (src - map_va)
                            if off + width_bytes <= len(d):
                                val = int.from_bytes(d[off:off + width_bytes], 'little')
                                break
                    if val is None:
                        if idx in args:
                            del args[idx]
                    else:
                        args[idx] = val
                else:
                    if idx in args:                     # set from something unknown
                        del args[idx]
            if args:
                found[tgt].append(args)

    n_vec = 0
    with open(a.out, 'w') as f:
        for tgt, calls in found.items():
            seen = set()
            for args in calls:
                width = max(args) + 1
                vec_list = []
                for i in range(width):
                    if i in args:
                        vec_list.append(args[i])
                    else:
                        vec_list.append(0)
                vec = tuple(vec_list)
                if vec in seen:
                    continue
                seen.add(vec)
                hex_vals = []
                for v in vec:
                    hex_vals.append(f'{v:x}')
                f.write(f'{trusted[tgt]} {tgt:x} {width} '
                        + ' '.join(hex_vals) + '\n')
                n_vec += 1
    print(f'  trusted functions with a recovered call site : {len(found):,}')
    print(f'  distinct in-domain argument vectors          : {n_vec:,}  -> {a.out}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
