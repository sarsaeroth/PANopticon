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
import argparse
import json
import logging
import os
import signal
import tempfile
import time

for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
import pefile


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
    ap.add_argument('--section', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--min-size', type=int, default=16)
    ap.add_argument('--timeout', type=float, default=25.0)
    ap.add_argument('--cfg-timeout', type=float, default=600.0,
                    help='seconds to allow for one window CFG build before '
                         'abandoning that window (see the note in the chunk '
                         'loop). 0 disables.')
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--only-range', default=None, metavar='LO-HI',
                    help='process only windows inside this hex address range. '
                         'decomp_blob is single-threaded and spends about 0.6 s '
                         'per function, so a 66 MB section is many hours; giving '
                         'each of N workers its own range and its own output '
                         'directory divides that, with no shared state because '
                         'the journal is per directory.')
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
    ap.add_argument('--expr-depth', type=int, default=100000,
                    help='angr collapses any binary-operation expression deeper '
                         'than this into a literal `...` -- a DISPLAY default '
                         'of 16, not a decompilation failure. MBA-expanded code '
                         'is nothing but deep binop nesting, so 60 of 64 sampled '
                         'vgk .grfn1 functions hit it, and that was mistaken for '
                         'a hard recovery ceiling of 6.25%. Measured on five '
                         'gap-bearing functions, raising it removes every '
                         'ellipsis (5/5) and grows the output 6-11%.')
    ap.add_argument('--max-gb', type=float, default=6.0,
                    help='cap this process address space (RLIMIT_AS). 0 = no '
                         'cap. Default 6 GiB leaves headroom on a 23 GiB box '
                         'for the OS and a 4 GiB TCG guest.')
    a = ap.parse_args()
    cap_memory(a.max_gb)

    os.makedirs(a.out, exist_ok=True)
    state_path = os.path.join(a.out, 'progress.json')
    done = load_state(state_path, a.out)

    pe = pefile.PE(a.image, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    sec = next((s for s in pe.sections
                if s.Name.rstrip(b'\x00').decode('latin1') == a.section), None)
    if sec is None:
        raise SystemExit(f'no section {a.section}')
    data = sec.get_data()
    va = ib + sec.VirtualAddress
    print(f'{a.image} {a.section}: {len(data):,} bytes at {va:#x}')

    # /tmp is tmpfs here (12 GB, RAM-backed), so a NamedTemporaryFile section
    # blob is charged as shmem against the same cgroup doing the analysis --
    # the OOM dumps showed 475 MB of shmem-rss inside an 8 GB budget, spent
    # holding a copy of a file that is already on disk. Stage beside the
    # output instead, which is disk-backed.
    scratch = os.path.join(a.out, '_blob')
    os.makedirs(scratch, exist_ok=True)

    chunk = a.chunk if a.chunk else len(data)
    # remember the window size the journal was written with, so an index-keyed
    # entry from an older run is only trusted when the size still matches
    a.chunk_at_journal = done.get('_chunk_size', chunk) if isinstance(done, dict) else chunk
    if isinstance(done, dict):
        done['_chunk_size'] = chunk
    nchunks = (len(data) + chunk - 1) // chunk
    if nchunks > 1:
        print(f'  splitting into {nchunks} window(s) of {chunk:,} bytes')
    grand_ok = grand_fail = 0
    # Windows that already ran to completion are recorded in the journal.
    # Skipping them is the difference between a resume pass costing minutes and
    # costing hours: with 512 KB windows a 21 MB section is 42 windows, and
    # re-deriving a CFG for each one -- only to then skip every function as
    # cached -- consumed most of the wall clock on the big targets.
    #
    # The key is the ADDRESS RANGE, not the window index. It used to be
    # "_chunk:<n>", which silently breaks the moment --chunk changes: going from
    # 2 MB to 512 KB makes "_chunk:0" name a different region, so three windows
    # were skipped as finished when what had actually finished was three much
    # larger ones. The sweep then looks like it has stalled -- passes adding 320,
    # then 113, then 47 functions while the covered span never moves -- and the
    # cause is invisible unless you read the journal.
    for ci in range(nchunks):
      off = ci * chunk
      part_va = va + off
      # NOT `key` -- the per-function loop below already binds that name, so a
      # window key stored in it is silently replaced by the last function's key
      # before the window is marked complete.
      part_end = part_va + min(chunk, len(data) - off)
      if a.only_range:
          rlo, rhi = (int(x, 16) for x in a.only_range.split('-'))
          if part_end <= rlo or part_va >= rhi:
              continue
      wkey = f'_chunk:{part_va:x}-{part_end:x}'
      if wkey in done or (f'_chunk:{ci}' in done and chunk == a.chunk_at_journal):
          continue
      part = data[off:off + chunk]
      # Announce the window BEFORE entering it. Three passes over vgk .grfn1
      # ended in SIGABRT with plenty of memory free, and nothing in the output
      # said which window was being processed, so the crasher could not be
      # identified or skipped.
      print(f'  window {wkey} ({len(part):,} bytes)', flush=True)
      with tempfile.NamedTemporaryFile(suffix='.bin', delete=False,
                                       dir=scratch) as tf:
        tf.write(part)
        blob = tf.name
      try:
        t = time.time()
        proj = angr.Project(blob, main_opts={
            'backend': 'blob', 'arch': 'AMD64',
            'base_addr': part_va, 'entry_point': part_va,
        }, auto_load_libs=False)

        # Bound the CFG build. Some windows are pathological for CFGFast
        # regardless of size: a 2 MB window of vgm .grfn1 held a core at 100%
        # for 73 minutes with RSS flat at 3.25 GB and nothing emitted, and
        # shrinking to 512 KB moved the problem rather than removing it. Without
        # a cap one window can consume an entire 6-hour target timeout, so the
        # run makes no progress anywhere else.
        #
        # A window that times out is recorded as skipped rather than done, so it
        # is visible as a gap instead of silently counting as covered.
        def _cfg_bail(signum, frame):
            raise TimeoutError('CFG timeout')
        _old = signal.signal(signal.SIGALRM, _cfg_bail)
        signal.setitimer(signal.ITIMER_REAL, a.cfg_timeout)
        try:
            cfg = proj.analyses.CFGFast(
                normalize=True, force_complete_scan=not a.no_complete_scan)
        except TimeoutError:
            # NB: a Python signal handler only runs between bytecode
            # instructions, so this fires reliably because CFGFast is Python.
            # It would not interrupt a long-running C extension.
            print(f'  [{ci+1}/{nchunks}] {part_va:#x} CFG TIMEOUT after '
                  f'{a.cfg_timeout:.0f}s -- skipping window', flush=True)
            done[wkey] = {'skipped': 'cfg timeout'}
            save_state(done, state_path)
            continue
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, _old)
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
                d = proj.analyses.Decompiler(f, cfg=cfg.model,
                                             expr_collapse_depth=a.expr_depth)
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
                save_state(done, state_path)
                print(f'    {i+1:,}/{len(funcs):,} ok={ok:,} fail={fail:,} '
                      f'{(i+1)/max(time.time()-t0,0.01):.1f} fn/s', flush=True)
        # Reaching here means every function in this window was attempted, so
        # the window need never be rebuilt. Recorded only on the clean path: a
        # RLIMIT_AS abort kills the process outright and the marker is simply
        # absent, which is the conservative outcome.
        done[wkey] = {'functions': len(funcs)}
        save_state(done, state_path)
        grand_ok += ok
        grand_fail += fail
      finally:
        os.unlink(blob)
    print(f'\n  decompiled {grand_ok:,}, {grand_fail:,} failed')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
