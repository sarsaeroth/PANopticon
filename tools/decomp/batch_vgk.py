#!/usr/bin/env python3
"""
Decompile many trace-anchored vgk regions in one pass.

For each dense cluster of executed blocks: follow control flow to recover the
executed order, linearise, decompile, simplify, and print the C. Regions that
yield nothing but a prologue are reported as such rather than dressed up.
"""
import argparse, os, re, subprocess, sys, tempfile

import capstone
import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
UNCOND = {'jmp'}
STOP = {'ret', 'retf', 'iret', 'iretq', 'hlt', 'ud2'}
JCC = {'jo', 'jno', 'js', 'jns', 'je', 'jne', 'jb', 'jnb', 'ja', 'jbe',
       'jl', 'jge', 'jle', 'jg', 'jp', 'jnp'}


def clusters(bitmap, lo, hi, gap=256, top=12):
    rvas = []
    for i, b in enumerate(bitmap):
        if b:
            for k in range(8):
                if b & (1 << k):
                    r = (i << 3) | k
                    if lo <= r < hi:
                        rvas.append(r)
    rvas.sort()
    out, s, prev, n = [], rvas[0], rvas[0], 1
    for r in rvas[1:]:
        if r - prev > gap:
            out.append((s, prev, n)); s = r; n = 1
        else:
            n += 1
        prev = r
    out.append((s, prev, n))
    out.sort(key=lambda c: -c[2])
    return out[:top]


def follow(secs, ib, start, limit=300):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def rd(rva, n):
        for _, l, h, d in secs:
            if l <= rva < h:
                return d[rva - l:rva - l + n]
        return b''
    order, seen, rva = [], set(), start
    while len(order) < limit and rva not in seen:
        seen.add(rva)
        raw = rd(rva, 64)
        if not raw:
            break
        ins = next(md.disasm(raw, ib + rva), None)
        if ins is None:
            break
        order.append((rva, ins.size))
        m, ops = ins.mnemonic, ins.op_str
        if m in STOP:
            break
        if m in UNCOND or m in JCC:
            if ops.startswith('0x'):
                rva = int(ops, 16) - ib
                continue
            break
        rva += ins.size
    return order


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--coverage', required=True)
    ap.add_argument('--section', default='.grfn1')
    ap.add_argument('--top', type=int, default=10)
    ap.add_argument('--python', default=sys.executable)
    a = ap.parse_args()

    pe = pefile.PE(a.image, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = [(s.Name.rstrip(b'\x00').decode('latin1'), s.VirtualAddress,
             s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData),
             s.get_data()) for s in pe.sections]
    rng = next(((l, h) for nm, l, h, _ in secs if nm == a.section), None)
    cl = clusters(open(a.coverage, 'rb').read(), rng[0], rng[1], top=a.top)

    tmp = tempfile.mkdtemp(prefix='vgkbatch')
    good = 0
    for start, _end, nblk in cl:
        order = follow(secs, ib, start)
        if len(order) < 4:
            continue
        bf = os.path.join(tmp, f'{start:x}.txt')
        with open(bf, 'w') as f:
            for r, sz in order:
                f.write(f'{r:08x} {sz}\n')
        obj = os.path.join(tmp, f'{start:x}.o')
        name = f'vgk_{start:x}'
        r1 = subprocess.run([a.python, os.path.join(HERE, 'trace2func.py'),
                             a.image, '--blocks', bf, '--window', '400',
                             '--out', obj, '--name', name],
                            capture_output=True, text=True)
        if not os.path.exists(obj):
            continue
        r2 = subprocess.run([a.python, os.path.join(HERE, 'gamba_bridge.py'),
                             obj, name, '--show-c'],
                            capture_output=True, text=True)
        body = r2.stdout
        m = re.search(r'=> (.*)', body)
        cbody = re.search(r'\{(.*?)\n\}', body, re.S)
        insns = len(order)
        print(f'\n=== {start:#09x}  ({nblk} executed blocks, {insns} insns followed) ===')
        if cbody:
            txt = '\n'.join(l for l in cbody.group(1).splitlines()
                            if l.strip())[:600]
            print(txt)
        if m:
            print(f'  simplified: {m.group(1)[:200]}')
            good += 1
        else:
            err = [l for l in (r2.stdout + r2.stderr).splitlines()
                   if 'NOT CONVERTIBLE' in l or 'refus' in l or 'no result' in l]
            print(f'  (no simplification: {err[0][:90] if err else "unknown"})')
    print(f'\n{good}/{len(cl)} regions simplified')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
