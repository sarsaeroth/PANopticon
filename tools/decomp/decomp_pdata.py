#!/usr/bin/env python3
"""Decompile a section using .pdata function boundaries instead of guesses.

CFGFast on a blob has no symbol or boundary information, so it brute-forces
instruction starts and inevitably decodes data as code. Measured on the carved
vgc `.text`: of 17,748 emitted functions, **30.5% contain markers that cannot
occur in real usermode code** -- 3,452 references to x86 port I/O (`in`/`out`),
2,606 `Ijk_NoDecode`, 928 `Ijk_Privileged`, 1,303 `__debugbreak`. The decompiler
reported 2 failures, because "emitted output" and "emitted correct output" are
different questions and only the first was being measured.

x64 PEs carry the answer. `.pdata` is an array of RUNTIME_FUNCTION records --
{BeginAddress, EndAddress, UnwindData} -- that the OS uses for exception
unwinding, so it names every function's exact extent. For the carved vgc it
yields 14,629 records: none rejected, none overlapping, covering 90.6% of
`.text`. That internal consistency also confirms `.pdata` decrypted correctly,
since ciphertext would not parse into well-ordered non-overlapping ranges.

Passing those as `function_starts` seeds CFGFast with ground truth instead of
letting it discover boundaries by scanning.

    decomp_pdata.py vgc-unpacked.exe --out out/vgc-pdata
"""
import argparse
import json
import logging
import os
import signal
import struct
import tempfile
import time

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
import pefile


def runtime_functions(pe, text):
    """Parse .pdata into (begin_rva, end_rva) pairs inside `text`."""
    # The exception data directory is what the OS unwinder actually reads. In
    # most PEs it is the .pdata section, but not always: vgk's directory lives
    # elsewhere and its section named .pdata holds 1,016 records that all fall
    # outside .text. Use the directory; fall back to the named section.
    entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    data = b''
    if entry.VirtualAddress != 0 and entry.Size != 0:
        data = pe.get_data(entry.VirtualAddress, entry.Size)
    if not data:
        pd = None
        for sec in pe.sections:
            if sec.Name.rstrip(b'\x00').decode('latin1') == '.pdata':
                pd = sec
        if pd is None:
            raise SystemExit('no .pdata: cannot use ground-truth boundaries')
        data = pd.get_data()
    lo = text.VirtualAddress
    hi = lo + max(text.Misc_VirtualSize, text.SizeOfRawData)
    out = []
    bad = 0
    for off in range(0, len(data) - 11, 12):
        beg, end, _unw = struct.unpack_from('<III', data, off)
        if beg == 0 and end == 0:
            continue
        if not (lo <= beg < hi) or end <= beg or end - beg > 0x100000:
            bad += 1
            continue
        out.append((beg, end))
    out.sort()
    return out, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--section', default='.text')
    ap.add_argument('--out', required=True)
    ap.add_argument('--timeout', type=float, default=25.0)
    ap.add_argument('--max-gb', type=float, default=5.0)
    ap.add_argument('--limit', type=int, default=0)
    a = ap.parse_args()

    if a.max_gb:
        import resource
        n = int(a.max_gb * (1 << 30))
        resource.setrlimit(resource.RLIMIT_AS,
                           (n, resource.getrlimit(resource.RLIMIT_AS)[1]))
        print(f'  address space capped at {a.max_gb} GiB', flush=True)

    os.makedirs(a.out, exist_ok=True)
    state_path = os.path.join(a.out, 'progress.json')
    try:
        done = json.load(open(state_path))
    except Exception:
        done = {f[:-2] for f in os.listdir(a.out) if f.endswith('.c')}
        done = {k: {'recovered': True} for k in done}
        if done:
            print(f'  recovered {len(done):,} finished functions from disk')

    pe = pefile.PE(a.image, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    sec = next(s for s in pe.sections
               if s.Name.rstrip(b'\x00').decode('latin1') == a.section)
    fns, bad = runtime_functions(pe, sec)
    print(f'{a.image} {a.section}: {len(fns):,} RUNTIME_FUNCTION records '
          f'({bad} rejected)', flush=True)

    data = sec.get_data()
    va = ib + sec.VirtualAddress
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False,
                                     dir=a.out) as tf:
        tf.write(data)
        blob = tf.name
    try:
        t = time.time()
        proj = angr.Project(blob, main_opts={
            'backend': 'blob', 'arch': 'AMD64',
            'base_addr': va, 'entry_point': va}, auto_load_libs=False)
        starts = [ib + b for b, _ in fns]
        cfg = proj.analyses.CFGFast(normalize=True, force_complete_scan=False,
                                    function_starts=starts)
        print(f'  CFG in {time.time()-t:.1f}s with {len(starts):,} seeded '
              f'starts -> {len(proj.kb.functions):,} functions', flush=True)

        want = [f for f in proj.kb.functions.values()
                if (f.addr - ib) in {b for b, _ in fns}]
        want.sort(key=lambda f: f.size)
        if a.limit:
            want = want[:a.limit]
        print(f'  decompiling {len(want):,} .pdata-confirmed functions,'
              f' {len(done):,} cached', flush=True)

        ok = fail = 0
        t0 = time.time()
        for i, f in enumerate(want):
            key = hex(f.addr)
            if key in done:
                continue

            def _bail(s, fr):
                raise TimeoutError('decompiler timeout')
            old = signal.signal(signal.SIGALRM, _bail)
            signal.setitimer(signal.ITIMER_REAL, a.timeout)
            try:
                d = proj.analyses.Decompiler(f, cfg=cfg.model)
                if d.codegen and d.codegen.text:
                    with open(os.path.join(a.out, f'{f.addr:#x}.c'), 'w') as fh:
                        fh.write(f'/* {a.image} {a.section} @ {f.addr:#x}  '
                                 f'{f.size} bytes  (.pdata-confirmed) */\n')
                        fh.write(d.codegen.text)
                    done[key] = {'size': f.size}
                    ok += 1
                else:
                    done[key] = {'error': 'no codegen'}
                    fail += 1
            except Exception as e:
                done[key] = {'error': type(e).__name__}
                fail += 1
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, old)
            if (i + 1) % 20 == 0:
                tmp = state_path + '.tmp'
                json.dump(done, open(tmp, 'w'))
                os.replace(tmp, state_path)
                print(f'    {i+1:,}/{len(want):,} ok={ok:,} fail={fail:,} '
                      f'{(i+1)/max(time.time()-t0,0.01):.1f} fn/s', flush=True)
        tmp = state_path + '.tmp'
        json.dump(done, open(tmp, 'w'))
        os.replace(tmp, state_path)
        print(f'\n  decompiled {ok:,}, {fail:,} failed')
    finally:
        os.unlink(blob)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
