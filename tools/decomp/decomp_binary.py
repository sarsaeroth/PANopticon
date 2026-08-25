#!/usr/bin/env python3
"""
Decompile every function in an unobfuscated binary to C.

Tier 1 of the corpus -- vgtray.exe, log-uploader.exe, uninstall.exe -- is
ordinary compiled code. No MBA, no encryption, so it needs neither a trace nor a
simplifier: CFGFast plus the decompiler gets close to source directly.

Checkpoints per function, because a 3 MB .text is thousands of functions and an
interrupted run should not start over.

    decomp_binary.py uninstall.exe --out out/uninstall
"""
import argparse, json, logging, os, signal, time, traceback

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--out', required=True)
    ap.add_argument('--limit', type=int, default=0, help='0 = all functions')
    ap.add_argument('--min-size', type=int, default=16)
    ap.add_argument('--timeout', type=float, default=25.0,
                    help='seconds per function before giving up on it')
    ap.add_argument('--sections',
                    help='comma-separated sections to scope the CFG to. '
                         'vgk.sys needs this: scanning its 62 MB MBA body is '
                         'pointless, but .text and .stub0 yield 17k functions '
                         'in 100 seconds')
    a = ap.parse_args()

    os.makedirs(a.out, exist_ok=True)
    state_path = os.path.join(a.out, 'progress.json')
    done = {}
    if os.path.exists(state_path):
        try:
            done = json.load(open(state_path))
        except Exception:
            done = {}

    t = time.time()
    proj = angr.Project(a.image, auto_load_libs=False)
    kw = {}
    if a.sections:
        want = set(a.sections.split(','))
        base = proj.loader.main_object.mapped_base
        regions = []
        for s_ in proj.loader.main_object.sections:
            if s_.name in want:
                lo = s_.vaddr if s_.vaddr > base else base + s_.vaddr
                regions.append((lo, lo + s_.memsize))
                print(f'  scoping {s_.name}: {s_.memsize:,} bytes')
        if regions:
            kw = {'regions': regions, 'force_complete_scan': False}
    cfg = proj.analyses.CFGFast(normalize=True, **kw)
    print(f'{a.image}: CFG in {time.time()-t:.1f}s, '
          f'{len(proj.kb.functions):,} functions')

    funcs = [f for f in proj.kb.functions.values()
             if f.size >= a.min_size and not f.is_plt and not f.is_simprocedure]
    # Smallest first. Largest-first front-loads the slowest functions and
    # starves coverage: vgtray's median function takes 1.69s against
    # vgk-plain's 0.04s, so ordering decides whether a run yields thousands of
    # functions or hundreds. Giants still get processed, just last.
    funcs.sort(key=lambda f: f.size)
    if a.limit:
        funcs = funcs[:a.limit]
    print(f'decompiling {len(funcs):,} functions '
          f'(>= {a.min_size} bytes), {len(done):,} already done')

    ok = fail = skipped = 0
    t0 = time.time()
    for i, f in enumerate(funcs):
        key = hex(f.addr)
        if key in done:
            skipped += 1
            continue
        path = os.path.join(a.out, f'{f.addr:#x}.c')
        started = time.time()
        # The --timeout argument existed but was never enforced, so a single
        # pathological function could burn 25s+ with nothing to show. 12% of
        # vgtray's functions exceed 5s and dominated the run.
        def _bail(signum, frame):
            raise TimeoutError('decompiler timeout')
        old = signal.signal(signal.SIGALRM, _bail)
        signal.setitimer(signal.ITIMER_REAL, a.timeout)
        try:
            d = proj.analyses.Decompiler(f, cfg=cfg.model)
            if d.codegen and d.codegen.text:
                with open(path, 'w') as fh:
                    fh.write(f'/* {a.image} @ {f.addr:#x}  '
                             f'{f.size} bytes, {len(list(f.blocks))} blocks */\n')
                    fh.write(d.codegen.text)
                done[key] = {'size': f.size, 'chars': len(d.codegen.text),
                             'secs': round(time.time() - started, 2)}
                ok += 1
            else:
                done[key] = {'size': f.size, 'error': 'no codegen'}
                fail += 1
        except Exception as e:
            done[key] = {'size': f.size, 'error': f'{type(e).__name__}'}
            fail += 1
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)
        if (i + 1) % 20 == 0:
            json.dump(done, open(state_path, 'w'))
            rate = (i + 1 - skipped) / max(time.time() - t0, 0.01)
            print(f'  {i+1:,}/{len(funcs):,}  ok={ok:,} fail={fail:,}  '
                  f'{rate:.1f} fn/s', flush=True)
    json.dump(done, open(state_path, 'w'))

    chars = sum(v.get('chars', 0) for v in done.values())
    print(f'\ndecompiled {ok:,} functions, {fail:,} failed, {skipped:,} cached')
    print(f'  C written: {chars:,} chars across {a.out}/')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
