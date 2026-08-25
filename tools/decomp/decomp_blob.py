#!/usr/bin/env python3
"""
Decompile a section from a PE that cle refuses to load.

vgc.exe and vgm.exe declare NumberOfRvaAndSizes = 11 with
SizeOfOptionalHeader = 200, against the usual 16 / 240. Windows tolerates a
short data directory; cle indexes past the end and dies with

    IndexError: list index out of range   (cle/backends/pe/pe.py, _meta_dd)

so both binaries failed to load at all and produced zero functions -- silently,
since the queue only reported the tail of each job. That is an anti-analysis
measure: the file stays loadable by the OS and breaks the tooling.

Rebuilding the header would mean shifting the section table and every offset
after it. Loading the section as a flat blob at its virtual address avoids the
header entirely, which is all CFGFast needs.

    decomp_blob.py vgc.exe --section .riot1 --out out/vgc-riot1
"""
import argparse, json, logging, os, signal, tempfile, time

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
import pefile


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--section', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--min-size', type=int, default=16)
    ap.add_argument('--timeout', type=float, default=25.0)
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--chunk', type=int, default=0,
                    help='split the section into N-byte windows and build a CFG '
                         'per window. A 77 MB section defeats CFGFast even '
                         'without complete-scan -- vgc .grfn1 reached 6.5 GB in '
                         '32 minutes with nothing emitted -- while an 8 MB '
                         'window behaves like the 6.7 MB .riot1 that worked.')
    ap.add_argument('--no-complete-scan', action='store_true',
                    help='skip force_complete_scan. It brute-forces every byte '
                         'as a potential instruction, which is affordable on a '
                         '6.7 MB section and not on a 77 MB one -- vgc .grfn1 '
                         'reached 6.6 GB in 36 minutes without emitting a '
                         'single function.')
    a = ap.parse_args()

    os.makedirs(a.out, exist_ok=True)
    state_path = os.path.join(a.out, 'progress.json')
    done = {}
    if os.path.exists(state_path):
        try:
            done = json.load(open(state_path))
        except Exception:
            done = {}

    pe = pefile.PE(a.image, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    sec = next((s for s in pe.sections
                if s.Name.rstrip(b'\x00').decode('latin1') == a.section), None)
    if sec is None:
        raise SystemExit(f'no section {a.section}')
    data = sec.get_data()
    va = ib + sec.VirtualAddress
    print(f'{a.image} {a.section}: {len(data):,} bytes at {va:#x}')

    chunk = a.chunk if a.chunk else len(data)
    nchunks = (len(data) + chunk - 1) // chunk
    if nchunks > 1:
        print(f'  splitting into {nchunks} window(s) of {chunk:,} bytes')
    grand_ok = grand_fail = 0
    for ci in range(nchunks):
      off = ci * chunk
      part = data[off:off + chunk]
      part_va = va + off
      with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as tf:
        tf.write(part)
        blob = tf.name
      try:
        t = time.time()
        proj = angr.Project(blob, main_opts={
            'backend': 'blob', 'arch': 'AMD64',
            'base_addr': part_va, 'entry_point': part_va,
        }, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True,
                                    force_complete_scan=not a.no_complete_scan)
        print(f'  [{ci+1}/{nchunks}] {part_va:#x} CFG in {time.time()-t:.1f}s '
              f'-> {len(proj.kb.functions):,} functions', flush=True)

        funcs = [f for f in proj.kb.functions.values() if f.size >= a.min_size]
        funcs.sort(key=lambda f: f.size)          # smallest first: coverage
        if a.limit:
            funcs = funcs[:a.limit]
        print(f'  decompiling {len(funcs):,}, {len(done):,} cached', flush=True)

        ok = fail = 0
        t0 = time.time()
        for i, f in enumerate(funcs):
            key = hex(f.addr)
            if key in done:
                continue

            def _bail(signum, frame):
                raise TimeoutError('decompiler timeout')
            old = signal.signal(signal.SIGALRM, _bail)
            signal.setitimer(signal.ITIMER_REAL, a.timeout)
            try:
                d = proj.analyses.Decompiler(f, cfg=cfg.model)
                if d.codegen and d.codegen.text:
                    with open(os.path.join(a.out, f'{f.addr:#x}.c'), 'w') as fh:
                        fh.write(f'/* {a.image} {a.section} @ {f.addr:#x}  '
                                 f'{f.size} bytes */\n')
                        fh.write(d.codegen.text)
                    done[key] = {'size': f.size, 'chars': len(d.codegen.text)}
                    ok += 1
                else:
                    done[key] = {'size': f.size, 'error': 'no codegen'}
                    fail += 1
            except Exception as e:
                done[key] = {'size': f.size, 'error': type(e).__name__}
                fail += 1
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, old)
            if (i + 1) % 20 == 0:
                json.dump(done, open(state_path, 'w'))
                print(f'    {i+1:,}/{len(funcs):,} ok={ok:,} fail={fail:,} '
                      f'{(i+1)/max(time.time()-t0,0.01):.1f} fn/s', flush=True)
        json.dump(done, open(state_path, 'w'))
        grand_ok += ok; grand_fail += fail
      finally:
        os.unlink(blob)
    print(f'\n  decompiled {grand_ok:,}, {grand_fail:,} failed')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
