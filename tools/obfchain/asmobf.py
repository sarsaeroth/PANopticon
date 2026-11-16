#!/usr/bin/env python3
"""Post-compilation obfuscator: the stage Tigress cannot be.

WHY THIS EXISTS

Vanguard uses obfuscations that have no C representation, so a source-to-source
tool cannot emit them and our deobfuscators have never been tested against
them with known ground truth:

  * Constants synthesized at runtime. `0xC0000365` -- the status vgk returns --
    occurs ZERO times in the 68 MB file, and so does the log magic 0x76707670.
    They are computed. Every constant-based search or trigger fails by
    construction; a PANDA plugin scanning for the log magic ran 600 million
    blocks without a hit.
  * Overlapping instructions. At RVA 0x42618d a `mov r8, 0x5c761aeb` carries
    `eb 1a` inside its immediate -- a real `jmp +0x1a` the CPU executes and a
    linear sweep never sees.

That means there is a custom post-compilation stage in Riot's build chain. To
run our tools backwards against it we have to build our own, and record what it
did, so "did the deobfuscator recover this" is a question with an answer.

WHERE IT SITS

    C  --[gcc -S]-->  asm  --[THIS]-->  obfuscated asm  --[as]-->  .o

After the compiler, before the assembler. That is the same position a build-chain
obfuscator occupies, and it means the transforms operate on real compiler output
rather than on hand-written specimens.

Every transform records its site in a manifest, so recovery can be scored rather
than eyeballed.

    asmobf.py in.s -o out.s --manifest sites.json [--transforms const,overlap]
"""
import argparse
import json
import random
import re
import sys

MOVIMM = re.compile(r'^(\s*)movl\s+\$(\d+),\s*(%e[a-z0-9]+)$')


# Transforms, applied while copying the assembly line by line:
#
# const -- replace `movl $K, %reg` with arithmetic that computes K. The literal
#   disappears from the instruction stream, which defeats constant search. The
#   identity is (K - b) + b with b chosen per site: the base is loaded from .data
#   and the offset added with lea (no flags).
#
# overlap -- the construct vgk uses at RVA 0x42618d, generated rather than
#   hand-written:
#
#     eb 02        jmp +2        -> lands INSIDE the next instruction
#     48 b8        movabs rax,   -> never executed as a movabs
#     eb NN        ...           -> the real jump, hidden in the immediate
#     <6 bytes>                     the rest of the bogus immediate
#
#   A linear sweep decodes the movabs and consumes all 8 immediate bytes, so it
#   never sees the inner jump. The CPU executes only the two jumps and touches no
#   register, which is what makes this safe to splice into LIVE code -- unlike v1,
#   which sat after `ret` where angr's CFG correctly ignored it.
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('input')
    ap.add_argument('-o', '--output', required=True)
    ap.add_argument('--manifest')
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--rate', type=float, default=1.0)
    ap.add_argument('--transforms', default='const,overlap')
    a = ap.parse_args()
    src = open(a.input).read()
    which = a.transforms.split(',')
    rate = a.rate

    # rewrite; the rng call order is part of the output, keep it exact
    rng = random.Random(a.seed)
    const_slots = []
    sites = []
    lines_out = []
    in_func = False
    for line in src.split('\n'):
        if re.match(r'^\w[\w.]*:\s*$', line):
            in_func = True
        if line.strip().startswith('.size'):
            in_func = False
        emitted = None
        if in_func and 'const' in which:
            m = MOVIMM.match(line)
            if m and rng.random() < rate:
                ind = m.group(1)
                k = int(m.group(2))
                reg = m.group(3)
                if k != 0:
                    b = rng.getrandbits(16) | 1
                    base = (k - b) & 0xFFFFFFFF
                    slot = f'__vg_k{len(sites)}'
                    sites.append({'transform': 'const', 'value': k, 'addend': b,
                                  'reg': reg, 'slot': slot})
                    const_slots.append((slot, base))
                    emitted = (f'{ind}movl {slot}(%rip), {reg}\n'
                               f'{ind}leal {b}({reg}), {reg}')
        if emitted is None:
            lines_out.append(line)
        else:
            lines_out.append(emitted)
        # live carrier placement: immediately after the prologue marker, so it
        # is on a path the CPU actually executes and the CFG must walk through
        st = line.strip()
        if in_func and 'overlap' in which and st == '.cfi_startproc' \
                and rng.random() < rate:
            tail = []
            for _ in range(6):
                tail.append(rng.getrandbits(8))
            sites.append({'transform': 'overlap', 'kind': 'live-carrier',
                          'hidden_jmp_at': 4})
            tail_hex = []
            for byte in tail:
                tail_hex.append(f'0x{byte:02x}')
            lines_out.append('\t.byte 0xeb, 0x02\n'
                             '\t.byte 0x48, 0xb8\n'
                             '\t.byte 0xeb, 0x06\n'
                             '\t.byte ' + ', '.join(tail_hex))
    out = '\n'.join(lines_out)

    # constant slots
    if const_slots:
        out += '\n\t.data\n\t.align 4\n'
        for slot, val in const_slots:
            # global, or a rebuilt translation unit cannot reference it: the
            # decompiled source names the slot as an extern, and a local symbol
            # would fail to link -- scoring a harness artefact as a tool failure
            out += f'\t.globl {slot}\n{slot}:\n\t.long {val}\n'
    open(a.output, 'w').write(out)
    if a.manifest:
        json.dump({'input': a.input, 'seed': a.seed, 'sites': sites},
                  open(a.manifest, 'w'), indent=1)

    # summary: "<n> <transform>, ..." or "no sites"
    n = {}
    for site in sites:
        if site['transform'] in n:
            n[site['transform']] += 1
        else:
            n[site['transform']] = 1
    if n:
        parts = []
        for k, v in sorted(n.items()):
            parts.append(f'{v} {k}')
        print(f'{a.input} -> {a.output}: ' + ', '.join(parts))
    else:
        print('no sites')
    return 0


if __name__ == '__main__':
    sys.exit(main())
