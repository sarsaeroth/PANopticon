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
import argparse
import os
import re
import subprocess
import sys

import capstone

CF = {'jmp', 'ret', 'retf', 'iret', 'iretd', 'iretq', 'call',
      'jo', 'jno', 'js', 'jns', 'je', 'jne', 'jb', 'jnb', 'ja', 'jbe',
      'jl', 'jge', 'jle', 'jg', 'jp', 'jnp', 'loop', 'loope', 'loopne',
      'jrcxz', 'jecxz'}


FLAG_USE = {'jo','jno','js','jns','je','jne','jb','jnb','ja','jbe','jl','jge',
            'jle','jg','jp','jnp','adc','sbb','pushfq','pushf','lahf','sahf'}
FLAG_DEF = {'cmp','test','add','sub','and','or','xor','inc','dec','neg','not',
            'shl','shr','sar','rol','ror','imul','mul','div','idiv','bt','bts',
            'btr','popfq','popf','cmpxchg','xadd'}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--blocks', required=True)
    ap.add_argument('--window', type=int, default=60)
    ap.add_argument('--end', type=int, default=None)
    ap.add_argument('--out', default='window.o')
    ap.add_argument('--name', default='traced')
    ap.add_argument('--base', type=lambda x: int(x, 0), default=None)
    ap.add_argument('--kill-dead-flags', action='store_true',
                    help='remove flag spill/reload traffic whose restored value '
                         'is never used (see drop_dead_flags)')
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
    if a.end is not None:
        end = a.end
    else:
        end = len(seq)
    win = seq[max(0, end - a.window):end]

    # load with angr so PE and ELF are handled the same way
    import logging
    for logger_name in ('angr', 'cle', 'pyvex', 'claripy'):
        logging.getLogger(logger_name).setLevel(logging.CRITICAL)
    import angr
    if a.base is not None:
        opts = {'base_addr': a.base}
    else:
        opts = {}
    proj = angr.Project(a.image, auto_load_libs=False, main_opts=opts)
    ib = proj.loader.main_object.mapped_base

    # linearise: concatenate block bodies with their terminating branches
    # removed -- the trace says where control went, so a branch adds nothing
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    keep_calls = False
    dropped = 0
    kept = 0
    matted = 0
    collected = []          # (bytes, insn) for the dead-flag pass
    for rva, size in win:
        if size:
            fetch_len = size
        else:
            fetch_len = 64
        try:
            raw = proj.loader.memory.load(ib + rva, fetch_len)
        except Exception:
            raw = b''
        if not raw:
            continue
        for insn in md.disasm(raw, ib + rva):
            if insn.mnemonic in CF:
                if insn.mnemonic == 'call' and keep_calls:
                    collected.append((insn.bytes, insn))
                    kept += 1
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
            # immediate (`mov r64, [rip+disp]` -> `movabs r64, <bytes there>`).
            # Note this freezes the value AT REST: for runtime-initialised data
            # such as the cookie, that is a placeholder and the recovered
            # expression is structurally right but not value-accurate.
            if 'rip' in insn.op_str:
                mat = None
                rm = re.match(r'^(r[a-z0-9]+), qword ptr \[rip ([+-]) (0x[0-9a-f]+)\]$',
                              insn.op_str)
                if rm and insn.mnemonic == 'mov':
                    reg = rm.group(1)
                    disp = int(rm.group(3), 16)
                    if rm.group(2) == '+':
                        tgt = insn.address + insn.size + disp
                    else:
                        tgt = insn.address + insn.size - disp
                    try:
                        val = int.from_bytes(proj.loader.memory.load(tgt, 8), 'little')
                    except Exception:
                        val = None
                    # REX.W + B8+rd  imm64   (movabs)
                    order = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
                             'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
                    if val is not None and reg in order:
                        reg_num = order.index(reg)
                        rex = 0x48
                        if reg_num >= 8:
                            rex = 0x49
                        mat = bytes([rex, 0xB8 + (reg_num & 7)]) + val.to_bytes(8, 'little')
                if mat:
                    collected.append((mat, insn))
                    kept += 1
                    matted += 1
                else:
                    dropped += 1
                continue
            collected.append((insn.bytes, insn))
            kept += 1

    # Remove flag spill/reload traffic whose restored value is never used.
    # Measured on the vgk trace: of 229 matched spill/reload pairs, 83% have
    # the restored flags clobbered before any use, 17% are immediately
    # re-spilled, and NONE reach a conditional branch -- the apparatus only
    # makes flags look live everywhere, which fills decompiled output with
    # cc_op/cc_dep. Two removals, both provably safe on a straight-line body:
    #   * a reload `push [rsp+K] ; popfq` is rsp-neutral and only sets flags;
    #     if they are clobbered before any use, both go.
    #   * a spill `pushfq ; pop [rsp+K]` is rsp-neutral and only writes slot K;
    #     if nothing in the window reads K, both go.
    if a.kill_dead_flags and collected:
        insns = []
        for c in collected:
            insns.append(c[1])
        count = len(insns)
        dead = set()
        # dead reloads
        for j in range(count - 1):
            first = insns[j]
            second = insns[j + 1]
            if first.mnemonic != 'push' or 'rsp' not in first.op_str:
                continue
            if second.mnemonic not in ('popfq', 'popf'):
                continue
            for k in range(j + 2, min(j + 40, count)):
                mn = insns[k].mnemonic
                if mn in FLAG_USE or mn.startswith('set') or mn.startswith('cmov'):
                    break                      # live: keep the pair
                if mn in FLAG_DEF:
                    dead.add(j)
                    dead.add(j + 1)
                    break
        # dead spills: slot written but never read anywhere in the window
        reads = {}
        for idx, ins in enumerate(insns):
            if 'rsp' not in ins.op_str:
                continue
            src = ins.op_str.split(',', 1)[-1].strip()
            if src.startswith('qword ptr [rsp'):
                if src not in reads:
                    reads[src] = []
                reads[src].append(idx)
            if ins.mnemonic == 'push' and ins.op_str.startswith('qword ptr [rsp'):
                if ins.op_str not in reads:
                    reads[ins.op_str] = []
                reads[ins.op_str].append(idx)
        for idx in range(count - 1):
            first = insns[idx]
            second = insns[idx + 1]
            if first.mnemonic not in ('pushfq', 'pushf'):
                continue
            if second.mnemonic != 'pop' or 'rsp' not in second.op_str:
                continue
            live = False
            if second.op_str in reads:
                for k in reads[second.op_str]:
                    if k > idx + 1 and k not in dead:
                        live = True
                        break
            if not live:
                dead.add(idx)
                dead.add(idx + 1)
        if dead:
            remaining = []
            for k, c in enumerate(collected):
                if k not in dead:
                    remaining.append(c)
            collected = remaining
            kept -= len(dead)
            dropped += len(dead)
            print(f'  dead-flag elimination: removed {len(dead):,} instructions')
    out_bytes = bytearray()
    for bs, _ in collected:
        out_bytes += bs
    code = bytes(out_bytes)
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
        print(r.stderr[:400])
        raise SystemExit('assembly failed')
    print(f'  wrote {a.out} with symbol {a.name}()')
    print(f'\nnext: gamba_bridge.py {a.out} {a.name}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
