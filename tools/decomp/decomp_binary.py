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
import argparse
import json
import logging
import os
import signal
import time
import traceback

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr


def save_state(done, path):
    """Checkpoint atomically.

    `json.dump(done, open(path, 'w'))` truncates the file before writing, so a
    crash mid-dump leaves an EMPTY checkpoint -- which is precisely what
    happened: a MemoryError raised inside the dump wiped a journal recording
    10,333 finished functions, all of which would then be redone. Write to a
    temp file in the same directory and os.replace() it, which is atomic on
    POSIX: either the old journal survives intact or the new one does.
    """
    tmp = path + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(done, fh)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def load_state(path, out_dir):
    """Recover the journal, falling back to what is actually on disk.

    The .c files are the real output; the journal is bookkeeping. If the
    journal is missing or corrupt, rebuild it from the filenames rather than
    redoing thousands of functions.
    """
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception as e:
        recovered = {}
        try:
            for f in os.listdir(out_dir):
                if f.endswith('.c'):
                    recovered[f[:-2]] = {'recovered': True}
        except OSError:
            pass
        if recovered:
            print(f'  journal unusable ({type(e).__name__}); recovered '
                  f'{len(recovered):,} finished functions from .c files',
                  flush=True)
        return recovered


def cap_memory(gb):
    """Bound this process's address space.

    The systemd --scope wrapper used to provide this, but it is not always
    available to the caller, and an uncapped angr job is exactly what took the
    WSL box down four times: MemoryMax on one scope does not bound the sum, and
    no cap at all bounds nothing. RLIMIT_AS makes the job fail with MemoryError
    -- which the per-function handler already catches and checkpoints -- instead
    of taking the host with it.
    """
    if not gb:
        return
    import resource
    n = int(gb * (1 << 30))
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    if hard != resource.RLIM_INFINITY:
        n = min(n, hard)
    resource.setrlimit(resource.RLIMIT_AS, (n, hard))
    print(f'  address space capped at {n / (1<<30):.1f} GiB', flush=True)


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
    ap.add_argument('--max-gb', type=float, default=6.0,
                    help='cap this process address space (RLIMIT_AS). 0 = no '
                         'cap. Default 6 GiB leaves headroom on a 23 GiB box '
                         'for the OS and a 4 GiB TCG guest.')
    a = ap.parse_args()
    cap_memory(a.max_gb)

    os.makedirs(a.out, exist_ok=True)
    state_path = os.path.join(a.out, 'progress.json')
    done = load_state(state_path, a.out)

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
            save_state(done, state_path)
            rate = (i + 1 - skipped) / max(time.time() - t0, 0.01)
            print(f'  {i+1:,}/{len(funcs):,}  ok={ok:,} fail={fail:,}  '
                  f'{rate:.1f} fn/s', flush=True)
    save_state(done, state_path)

    chars = sum(v.get('chars', 0) for v in done.values())
    print(f'\ndecompiled {ok:,} functions, {fail:,} failed, {skipped:,} cached')
    print(f'  C written: {chars:,} chars across {a.out}/')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
