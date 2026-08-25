#!/usr/bin/env python3
"""
Turn an execution trace into a straight-line function, then decompile it.

The trace already resolved control flow: the blocks ran in a definite order, so
the branch at the end of each block carries no information we do not already
have. Dropping those terminators and concatenating the bodies yields ordinary
straight-line code.

That matters because it feeds the part of the pipeline that is already
validated. Handing claripy ASTs to GAMBA does not work -- claripy bit-slices
every shift and mask into Extract/Concat -- but angr's decompiler emits
`+ - * & | ^ ~` directly, and straight-line bodies are exactly what
gamba_bridge and the corpus scorer were built for (99.1%, 0% wrong, verified to
2048 operations).

So: trace window -> linearised bytes -> object file -> decompiler -> simplifier.

    trace2func.py vgk.sys --blocks blocks.txt --window 60 --out win.o
"""
import argparse, os, subprocess, sys

import capstone

CF = {'jmp', 'ret', 'retf', 'iret', 'iretd', 'iretq', 'call',
      'jo', 'jno', 'js', 'jns', 'je', 'jne', 'jb', 'jnb', 'ja', 'jbe',
      'jl', 'jge', 'jle', 'jg', 'jp', 'jnp', 'loop', 'loope', 'loopne',
      'jrcxz', 'jecxz'}


def load(image, base=None):
    """Use angr's loader so PE and ELF are handled the same way."""
    import logging
    for n in ('angr', 'cle', 'pyvex', 'claripy'):
        logging.getLogger(n).setLevel(logging.CRITICAL)
    import angr
    opts = {'base_addr': base} if base is not None else {}
    proj = angr.Project(image, auto_load_libs=False, main_opts=opts)
    return proj.loader.main_object.mapped_base, proj


def fetch(proj, ib, rva, n):
    try:
        return proj.loader.memory.load(ib + rva, n)
    except Exception:
        return b''


def materialise_rip(proj, ib, insn):
    """`mov r64, [rip+disp]` -> `movabs r64, <bytes at that address>`.

    Returns encoded bytes, or None when the shape is not handled.
    """
    import re as _re
    m = _re.match(r'^(r[a-z0-9]+), qword ptr \[rip ([+-]) (0x[0-9a-f]+)\]$',
                  insn.op_str)
    if not m or insn.mnemonic != 'mov':
        return None
    reg, sign, disp = m.group(1), m.group(2), int(m.group(3), 16)
    tgt = insn.address + insn.size + (disp if sign == '+' else -disp)
    try:
        val = int.from_bytes(proj.loader.memory.load(tgt, 8), 'little')
    except Exception:
        return None
    # REX.W + B8+rd  imm64   (movabs)
    order = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
             'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
    if reg not in order:
        return None
    n = order.index(reg)
    rex = 0x48 | (1 if n >= 8 else 0)
    return bytes([rex, 0xB8 + (n & 7)]) + val.to_bytes(8, 'little')


def linearise(proj, ib, window, keep_calls=False):
    """Concatenate block bodies with their terminating branches removed."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out, dropped, kept, matted = bytearray(), 0, 0, 0
    for rva, size in window:
        raw = fetch(proj, ib, rva, size if size else 64)
        if not raw:
            continue
        for i in md.disasm(raw, ib + rva):
            if i.mnemonic in CF:
                # The trace says where control went; the branch adds nothing.
                if i.mnemonic == 'call' and keep_calls:
                    out += i.bytes; kept += 1
                else:
                    dropped += 1
                continue
            # RIP-relative operands resolve against the ORIGINAL image, not the
            # new layout, so they cannot be copied verbatim. Dropping them loses
            # real data -- the vgk prologue's `mov rax,[rip-0x290538]` is the
            # __security_cookie load, and without it the decompiler emitted
            # `return v2 ^ &v0` with v2 never assigned.
            #
            # Where the target is readable in the image, materialise it as an
            # immediate instead. Note this freezes the value AT REST: for
            # runtime-initialised data such as the cookie, that is a placeholder
            # and the recovered expression is structurally right but not
            # value-accurate.
            if 'rip' in i.op_str:
                mat = materialise_rip(proj, ib, i)
                if mat:
                    out += mat; kept += 1; matted += 1
                else:
                    dropped += 1
                continue
            out += i.bytes
            kept += 1
    return bytes(out), kept, dropped, matted


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--blocks', required=True)
    ap.add_argument('--window', type=int, default=60)
    ap.add_argument('--end', type=int, default=None)
    ap.add_argument('--out', default='window.o')
    ap.add_argument('--name', default='traced')
    ap.add_argument('--base', type=lambda x: int(x, 0), default=None)
    a = ap.parse_args()

    seq = []
    with open(a.blocks) as f:
        for line in f:
            p = line.split()
            if len(p) == 2:
                try:
                    seq.append((int(p[0], 16), int(p[1])))
                except ValueError:
                    pass
    if not seq:
        raise SystemExit(f'{a.blocks}: no blocks recorded yet')
    end = a.end if a.end is not None else len(seq)
    win = seq[max(0, end - a.window):end]

    ib, proj = load(a.image, a.base)
    code, kept, dropped, matted = linearise(proj, ib, win)
    print(f'{a.blocks}: {len(seq):,} blocks; window {len(win)}')
    print(f'  linearised: {kept:,} kept ({matted:,} rip-relative materialised),'
          f' {dropped:,} dropped, {len(code):,} bytes')
    if not code:
        raise SystemExit('nothing left after linearising')

    asm = a.out + '.s'
    with open(asm, 'w') as f:
        f.write('    .text\n')
        f.write(f'    .globl {a.name}\n{a.name}:\n')
        for b in code:
            f.write(f'    .byte 0x{b:02x}\n')
        f.write('    ret\n')
    r = subprocess.run(['gcc', '-c', asm, '-o', a.out],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr[:400]); raise SystemExit('assembly failed')
    print(f'  wrote {a.out} with symbol {a.name}()')
    print(f'\nnext: gamba_bridge.py {a.out} {a.name}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
