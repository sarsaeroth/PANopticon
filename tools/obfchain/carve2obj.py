#!/usr/bin/env python3
"""Rebuild a relocatable object from code carved out of live memory.

THE PROBLEM THIS SOLVES

Carving gives you bytes, not a program. Code lifted from a running process has
every RIP-relative operand already resolved against the address space it was
carved from, so the moment you relink it somewhere else those displacements
point at nothing. On Vanguard this is not a detail: the packed image decrypts
itself into memory and its references reach data that only exists at runtime,
so a byte-perfect carve still yields something that cannot be rebuilt or
usefully decompiled.

Recovering a relinkable object means doing what an analyst does by hand:

  1. disassemble the carved bytes at the address they were carved from
  2. find every RIP-relative reference and compute where it actually pointed
  3. read the referenced data back out of the same live process
  4. re-emit the code with real relocations against recovered data symbols

The result is position-independent again -- it links and runs anywhere. That is
the step that turns a memory dump into source-recoverable code, and it is the
one the surrogate exists to test, because here we can check the answer.

    carve2obj.py ./packed_prog manifest.json -o carved.s
"""
import argparse
import json
import re
import subprocess
import sys
import capstone

# Bytes recovered at each referenced address.
#
# 8 covers a scalar, and is what a dword or qword load needs. It is not enough
# for real code: Tigress's EncodeLiterals reaches an aggregate, and with an
# 8-byte window the recovered object rebuilt cleanly, linked, ran, and was
# wrong on every input. At 512 it is correct. Nothing in the carved code says
# how large the referenced object is -- that is genuinely unrecoverable from
# the instruction alone -- so this is a parameter, and over-reading is the
# safe direction. Reads shrink to fit the mapping.
DATA_BYTES = 512


def read_mem(pid, addr, n, shrink=False):
    """Read n bytes, or as many as the mapping holds.

    A widened data window will often run off the end of a mapping -- the size of
    a referenced object is exactly what carved code does not tell you. Shrink to
    whatever is readable rather than failing the carve."""
    with open(f'/proc/{pid}/mem', 'rb') as m:
        while n > 0:
            try:
                m.seek(addr)
                b = m.read(n)
                if b:
                    return b
            except OSError:
                pass
            if not shrink:
                raise OSError(f'unreadable at 0x{addr:x}')
            n //= 2
    return b''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('prog')
    ap.add_argument('manifest')
    ap.add_argument('-o', '--output', required=True)
    ap.add_argument('--data-window', type=int, default=DATA_BYTES,
                    help='bytes recovered at each referenced address. 8 covers a '
                         'scalar; a reference to an array or table needs more, and '
                         'nothing in the carved code says how much.')
    a = ap.parse_args()
    man = json.load(open(a.manifest))
    func = man['function']
    size = man['size']

    p = subprocess.Popen([a.prog], stdout=subprocess.PIPE, text=True, bufsize=1)
    base = None
    for line in p.stdout:
        m = re.match(r'ADDR ([0-9a-fx]+)', line.strip())
        if m:
            base = int(m.group(1), 16)
            break
    if base is None:
        p.kill()
        print('FAIL: program never reported the unpacked address')
        return 2

    try:
        code = read_mem(p.pid, base, size)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True

        sites = []          # (off, disp_off, insn_size, target)
        data = {}           # target -> bytes
        for ins in md.disasm(code, base):
            # only instructions with a RIP-relative memory operand
            rip_relative = False
            for o in ins.operands:
                if o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP:
                    rip_relative = True
                    break
            if not rip_relative:
                continue
            target = ins.address + ins.size + ins.disp
            sites.append((ins.address - base, ins.encoding.disp_offset, ins.size, target))
            if target not in data:
                data[target] = read_mem(p.pid, target, a.data_window, shrink=True)
    finally:
        p.kill()
        p.wait()

    names = {}
    for i, t in enumerate(sorted(data)):
        names[t] = f'__rec_{i}'
    out = ['/* Recovered from live memory by carve2obj.py.',
           f' * carved {size} bytes of {func} from 0x{base:x};',
           f' * {len(sites)} RIP-relative references resolved to {len(data)} data sites. */',
           '\t.text', f'\t.globl {func}', f'\t.type {func}, @function', f'{func}:']

    cur = 0
    for off, dispo, isz, target in sites:
        site = off + dispo
        if site > cur:
            hex_bytes = []
            for b in code[cur:site]:
                hex_bytes.append(f'0x{b:02x}')
            out.append('\t.byte ' + ', '.join(hex_bytes))
        # PC32: the field holds (symbol - address_of_next_instruction)
        out.append(f'\t.long {names[target]} - . - {off + isz - site}')
        cur = site + 4
    if cur < len(code):
        hex_bytes = []
        for b in code[cur:]:
            hex_bytes.append(f'0x{b:02x}')
        out.append('\t.byte ' + ', '.join(hex_bytes))
    out += [f'\t.size {func}, .-{func}', '', '\t.data']
    for t in sorted(data):
        hex_bytes = []
        for b in data[t]:
            hex_bytes.append(f'0x{b:02x}')
        out.append(f'\t.globl {names[t]}')
        out.append('\t.align 8')
        out.append(f'{names[t]}:')                     # was 0x%x at runtime
        out.append('\t.byte ' + ', '.join(hex_bytes) + f'\t/* recovered from 0x{t:x} */')
    open(a.output, 'w').write('\n'.join(out) + '\n')
    print(f'  carved 0x{base:x} +{size}: {len(sites)} references -> {len(data)} recovered symbols')
    return 0


if __name__ == '__main__':
    sys.exit(main())
