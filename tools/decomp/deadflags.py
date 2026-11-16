#!/usr/bin/env python3
"""NOP out dead flag spill/reload traffic in a PE section, in place.

Why a byte rewriter and not a pass inside the decompiler. The `cc_op`/`cc_dep1`
artifacts that track the goto rate (64.2% of functions carrying them contain a
goto, against 18.3% of those without) come from the CFG-based path --
decomp_binary and decomp_blob. An earlier attempt put the elimination in
trace2func, which linearises a trace and therefore emits straight-line bodies
with no branches at all: measured on an A/B window it changed nothing, because
neither variant had a single `goto` or `cc_*` to begin with. Correct code,
wrong place.

Rewriting the section bytes puts it where CFGFast and the decompiler will
actually see it. Every instruction in the idiom has a same-length NOP
substitute, so all offsets, jump targets and function boundaries are preserved:

    9c                    pushfq                  -> 90
    8f 84 24 dd dd dd dd  pop  qword [rsp+disp32] -> 90 x7
    ff b4 24 dd dd dd dd  push qword [rsp+disp32] -> 90 x7
    9d                    popfq                   -> 90

Liveness here is deliberately LOCAL and conservative. A full liveness analysis
needs a CFG, which is exactly what obfuscated code denies us -- so a pair is
removed only when the decision needs no control-flow knowledge:

  * `popfq` is dead when, scanning forward in a straight line, a flag-DEFINING
    instruction is reached before any flag-USING one, with no branch crossed.
    A branch of any kind ends the scan and the pair is kept.

Anything not provably dead under that rule is left alone.

    deadflags.py vgc.exe --section .text --out clean.bin [--stats]
"""
import argparse
import collections
import re

import capstone
import pefile

USE = {'jo','jno','js','jns','je','jne','jb','jnb','ja','jbe','jl','jge','jle',
       'jg','jp','jnp','adc','sbb','pushfq','pushf','lahf','sahf'}
DEF = {'cmp','test','add','sub','and','or','xor','inc','dec','neg','not','shl',
       'shr','sar','rol','ror','imul','mul','div','idiv','bt','bts','btr',
       'popfq','popf','cmpxchg','xadd'}
BRANCH = {'jmp','call','ret','retf','iret','iretq','hlt','ud2','loop'} | \
         {m for m in USE if m.startswith('j')}


def uses(m):
    return m in USE or m.startswith('set') or m.startswith('cmov')


def rewrite(data, base, horizon=40):
    """Find the idiom by byte pattern, then decide liveness by local disasm.

    A linear sweep is useless here: capstone desynchronises on obfuscated code
    and stopped after 587 instructions in a 6.6 MB section. But the idiom has an
    unambiguous encoding, so search for the bytes instead and disassemble only
    forward from a known-good boundary:

        ff b4 24 dd dd dd dd   push qword [rsp+disp32]
        9d                     popfq
    """
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    buf = bytearray(data)
    stats = collections.Counter()

    RELOAD = re.compile(rb'\xff\xb4\x24....\x9d', re.S)
    for m in RELOAD.finditer(data):
        off = m.start()
        stats['reload_pairs'] += 1
        after = off + 8                      # first byte past popfq
        dead = False
        n = 0
        for ins in md.disasm(data[after:after + 256], base + after):
            n += 1
            if n > horizon:
                break
            mn = ins.mnemonic
            if mn in BRANCH:
                break                        # control flow: cannot decide
            if uses(mn):
                break                        # live
            if mn in DEF:
                dead = True
                break
        if not dead:
            continue
        buf[off:off + 8] = b'\x90' * 8
        stats['reloads_nopped'] += 1
        stats['bytes_nopped'] += 8

    # A spill whose slot is never referenced again anywhere in the section is
    # dead too, but proving that needs the slot to be frame-local, which we
    # cannot establish without a CFG. Left alone deliberately.
    SPILL = re.compile(rb'\x9c\x8f\x84\x24....', re.S)
    stats['spill_pairs'] = len(SPILL.findall(data))
    return bytes(buf), stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--section', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--horizon', type=int, default=40)
    a = ap.parse_args()

    pe = pefile.PE(a.image, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    sec = next((s for s in pe.sections
                if s.Name.rstrip(b'\x00').decode('latin1') == a.section), None)
    if sec is None:
        raise SystemExit(f'no section {a.section}')
    data = sec.get_data()
    base = ib + sec.VirtualAddress
    print(f'{a.image} {a.section}: {len(data):,} bytes at {base:#x}')

    out, st = rewrite(data, base, a.horizon)
    assert len(out) == len(data), 'rewrite changed length'
    open(a.out, 'wb').write(out)
    print(f'  spill  idioms    {st["spill_pairs"]:,}')
    print(f'  reload idioms    {st["reload_pairs"]:,}')
    print(f'  nopped as dead   {st["reloads_nopped"]:,} '
          f'({st["bytes_nopped"]:,} bytes)')
    print(f'  wrote {a.out} (same length, offsets preserved)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
