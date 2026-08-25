#!/usr/bin/env python3
"""
Decompile the executed parts of vgk.sys .grfn1.

CFGFast cannot be pointed at this section: 62.6 MB of MBA-obfuscated code with
blocks dispersed across the whole extent, `ret` used as a computed jump, and 409
indirect branches with no static target. Function recovery there assigns 20% of
blocks with a one-block median.

What works instead is the trace. vgkwatch recorded 6,138 executed block starts
in .grfn1; clustered with gaps under 256 bytes those form 2,359 fragments
totalling ~78 KB -- 0.126% of the section, and the only part that runs on the
path where DriverEntry refuses. For each fragment: follow control flow to
recover execution order, linearise (an executed trace is already a straight-line
program), decompile, and simplify where the region is pure arithmetic.

Checkpoints per cluster so a kill costs one fragment.

    decomp_grfn1.py vgk.sys --coverage cov.bin --out out/grfn1
"""
import argparse, json, os, re, subprocess, sys, time

import capstone
import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
UNCOND = {'jmp'}
STOP = {'ret', 'retf', 'iret', 'iretq', 'hlt', 'ud2'}
JCC = {'jo', 'jno', 'js', 'jns', 'je', 'jne', 'jb', 'jnb', 'ja', 'jbe',
       'jl', 'jge', 'jle', 'jg', 'jp', 'jnp'}


def load(image):
    pe = pefile.PE(image, fast_load=True)
    secs = [(s.Name.rstrip(b'\x00').decode('latin1'), s.VirtualAddress,
             s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData),
             s.get_data()) for s in pe.sections]
    return pe.OPTIONAL_HEADER.ImageBase, secs


def clusters(bitmap, lo, hi, gap=256, min_blocks=3):
    rvas = []
    for i, b in enumerate(bitmap):
        if b:
            for k in range(8):
                if b & (1 << k):
                    r = (i << 3) | k
                    if lo <= r < hi:
                        rvas.append(r)
    rvas.sort()
    if not rvas:
        return []
    out, s, prev, n = [], rvas[0], rvas[0], 1
    for r in rvas[1:]:
        if r - prev > gap:
            out.append((s, n)); s = r; n = 1
        else:
            n += 1
        prev = r
    out.append((s, n))
    return [(a, c) for a, c in out if c >= min_blocks]


def follow(secs, ib, start, limit=400):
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
    ap.add_argument('--out', required=True)
    ap.add_argument('--section', default='.grfn1')
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--python', default=sys.executable)
    a = ap.parse_args()

    os.makedirs(a.out, exist_ok=True)
    state_path = os.path.join(a.out, 'progress.json')
    done = {}
    if os.path.exists(state_path):
        try:
            done = json.load(open(state_path))
        except Exception:
            done = {}

    ib, secs = load(a.image)
    rng = next(((l, h) for nm, l, h, _ in secs if nm == a.section), None)
    if rng is None:
        raise SystemExit(f'no section {a.section}')
    cl = clusters(open(a.coverage, 'rb').read(), rng[0], rng[1])
    if a.limit:
        cl = cl[:a.limit]
    print(f'{a.section}: {len(cl):,} executed clusters (>=3 blocks), '
          f'{len(done):,} already done', flush=True)

    tmp = os.path.join(a.out, '_work')
    os.makedirs(tmp, exist_ok=True)
    ok = simplified = failed = 0
    t0 = time.time()
    for i, (start, nblk) in enumerate(cl):
        key = hex(start)
        if key in done:
            continue
        order = follow(secs, ib, start)
        if len(order) < 4:
            done[key] = {'skip': 'too short'}
            continue
        bf = os.path.join(tmp, f'{start:x}.txt')
        with open(bf, 'w') as f:
            for r, sz in order:
                f.write(f'{r:08x} {sz}\n')
        obj = os.path.join(tmp, f'{start:x}.o')
        name = f'vgk_{start:x}'
        subprocess.run([a.python, os.path.join(HERE, 'trace2func.py'), a.image,
                        '--blocks', bf, '--window', '400', '--out', obj,
                        '--name', name], capture_output=True, text=True,
                       timeout=300)
        if not os.path.exists(obj):
            done[key] = {'error': 'linearise failed'}
            failed += 1
            continue
        try:
            r = subprocess.run([a.python, os.path.join(HERE, 'gamba_bridge.py'),
                                obj, name, '--show-c'],
                               capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            done[key] = {'error': 'timeout'}
            failed += 1
            continue
        body = r.stdout
        # (?:^|\n): the decompiled function is often the FIRST line of stdout,
        # so requiring a leading newline silently dropped working output.
        cm = re.search(r'(?:^|\n)((?:\w[\w \*]*)?' + re.escape(name)
                       + r'\(.*?\n\})', body, re.S)
        simp = re.search(r'=> (.*)', body)
        if cm:
            with open(os.path.join(a.out, f'{start:#x}.c'), 'w') as f:
                f.write(f'/* {a.image} {a.section} @ {start:#x}  '
                        f'{nblk} executed blocks, {len(order)} insns */\n')
                f.write(cm.group(1))
                if simp:
                    f.write(f'\n\n/* simplified: {simp.group(1)} */\n')
            done[key] = {'blocks': nblk, 'insns': len(order),
                         'simplified': bool(simp)}
            ok += 1
            simplified += bool(simp)
        else:
            done[key] = {'error': 'no codegen'}
            failed += 1
        if (i + 1) % 10 == 0:
            json.dump(done, open(state_path, 'w'))
            rate = (i + 1) / max(time.time() - t0, 0.01)
            print(f'  {i+1:,}/{len(cl):,}  ok={ok:,} simplified={simplified:,} '
                  f'failed={failed:,}  {rate:.2f} cl/s', flush=True)
    json.dump(done, open(state_path, 'w'))
    print(f'\ndecompiled {ok:,} clusters ({simplified:,} fully simplified), '
          f'{failed:,} failed')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
