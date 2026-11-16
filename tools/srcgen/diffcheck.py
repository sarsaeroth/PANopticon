#!/usr/bin/env python3
"""Does the rebuilt tree behave like the binary it came from?

Everything up to here established that decompiled Vanguard code can be made to
compile, link and load. None of it showed the result computes anything, and a
source tree that builds but does not agree with the original is a plausible
artifact rather than a recovered program -- exactly the distinction this project
keeps having to enforce on itself.

So: take functions the tree rebuilt with NO undefined symbols (self-contained --
no stubs, no sibling calls, nothing faked), and run each one twice.

    original    the real function, in the real PE, executed by angr
    rebuilt     our compiled C, called natively through the .so

Same arguments, drawn at random, many times. Compare the returned value.

A match means the decompiled C recovered that function's behaviour, on real
Vanguard code, checkable by anyone with the binary. A mismatch is a decompiler
defect with a reproducer attached. Both are worth more than a compile rate.

    diffcheck.py <pe> <libvgtray.so> <tu-dir> --funcs list.txt
"""
import argparse
import ctypes
import logging
import multiprocessing
import random
import re
import sys
import os
import time


def _call_child(lib_path, name, n, vectors, q):
    lib = ctypes.CDLL(lib_path)
    fn = getattr(lib, name)
    fn.restype = ctypes.c_uint64
    fn.argtypes = [ctypes.c_uint64] * n
    results = []
    for v in vectors:
        results.append(fn(*v) & 0xFFFFFFFFFFFFFFFF)
    q.put(results)


def normalise(v, base, size, img_at):
    """Map a pointer into the image onto its offset, whichever copy it points at.

    A function returning `&g_1403e3c50` returns 0x1403e3c50 in the original and
    an address inside our mapped __vg_image in the rebuild. Those are the same
    answer expressed in two address spaces, and comparing them raw reports a
    disagreement that is really an artefact of the harness -- it did, for 4 of
    the first 47. Reduce both to an image offset before comparing."""
    if base <= v and v < base + size:
        return ('img', v - base)
    if img_at <= v and v < img_at + size:
        return ('img', v - img_at)
    return ('val', v)


for n in ('angr', 'cle', 'pyvex', 'claripy'):
    logging.getLogger(n).setLevel(logging.CRITICAL)
import angr
import claripy

SIG = re.compile(r'^[A-Za-z_][\w \*]*?\bsub_([0-9a-fA-F]+)\s*\(([^)]*)\)', re.M)


def arity(tu_path):
    """(address, [is_pointer per argument]) or (None, None).

    Pointer arguments used to disqualify a function outright. They no longer
    need to: the tree maps the whole image, so a pointer argument can be given a
    real address into it -- `base + off` for the original, `__vg_image + off`
    for the rebuild. That covers 1,417 functions whose pointer parameters were
    only recovered once the declaration pattern was fixed to match `char *v1;`.
    """
    src = open(tu_path, errors='replace').read()
    m = SIG.search(src)
    if not m:
        return None, None
    args = m.group(2).strip()
    if args in ('', 'void'):
        return int(m.group(1), 16), []
    if 'struct' in args:
        return None, None          # aggregates need a layout we do not have
    kinds = []
    for x in args.split(','):
        if x.strip():
            kinds.append('*' in x)
    return int(m.group(1), 16), kinds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pe')
    ap.add_argument('lib')
    ap.add_argument('tudir')
    ap.add_argument('--funcs', required=True)
    ap.add_argument('--trials', type=int, default=12)
    ap.add_argument('--limit', type=int, default=120)
    ap.add_argument('--small-int', type=float, default=0.0,
                    help='fraction of integer arguments drawn from a small range')
    ap.add_argument('--budget', type=float, default=2.0,
                    help='seconds of symbolic execution allowed per trial')
    ap.add_argument('--max-active', type=int, default=4,
                    help='state fork limit before giving up on a trial')
    ap.add_argument('--int-as-ptr', type=float, default=0.0,
                    help='fraction of INTEGER-typed arguments also drawn as image '
                         'addresses. angr recovers many pointer arguments as long long, '
                         'so a plain integer there is often the wrong kind of value.')
    a = ap.parse_args()

    proj = angr.Project(a.pe, auto_load_libs=False)
    img_base = proj.loader.main_object.min_addr
    img_size = proj.loader.main_object.max_addr - img_base + 1
    # Load in the parent so the image address is known before forking; a forked
    # child inherits the mapping at the same address.
    lib = ctypes.CDLL(a.lib)
    # __vg_image is a pointer now: the image relocates itself to its preferred
    # base in a constructor, so this is usually equal to img_base and the two
    # address spaces coincide.
    img_at = ctypes.cast(ctypes.c_void_p.in_dll(lib, '__vg_image'), ctypes.c_void_p).value
    if img_at != img_base:
        print(f'  WARNING image at 0x{img_at:x}, not its preferred 0x{img_base:x} -- '
              'stored pointers in it are invalid')
    names = []
    for l in open(a.funcs):
        if l.strip():
            names.append(l.strip())
    names = names[:a.limit]
    random.seed(17)

    agree = 0
    disagree = 0
    skipped = 0
    noorig = 0
    discriminating = 0
    hung = 0
    crashed = 0
    bad = []
    for name in names:
        tu = os.path.join(a.tudir, name + '.c')
        if not os.path.exists(tu):
            skipped += 1
            continue
        addr, kinds = arity(tu)
        if addr is None or kinds is None or not (1 <= len(kinds) and len(kinds) <= 4):
            skipped += 1
            continue
        n = len(kinds)
        try:
            fn = getattr(lib, name)
        except AttributeError:
            skipped += 1
            continue

        # argument vectors in two address spaces: pointer arguments (and, with
        # --int-as-ptr, some integers) are image offsets handed to each side in
        # its own space -- base + off to the original, __vg_image + off to the
        # rebuild. Integers are 32-bit draws, or with --small-int sometimes
        # small indices/counts, the domain such functions are called with.
        ovec = []
        rvec = []
        for _ in range(a.trials):
            o = []
            r = []
            for is_ptr in kinds:
                if is_ptr or random.random() < a.int_as_ptr:
                    off = random.randrange(0, max(1, img_size - 4096)) & ~7
                    o.append(img_base + off)
                    r.append(img_at + off)
                else:
                    if random.random() < a.small_int:
                        v = random.choice([random.randrange(0, 256), random.randrange(0, 4096),
                                           random.getrandbits(32)])
                    else:
                        v = random.getrandbits(32)
                    o.append(v)
                    r.append(v)
            ovec.append(o)
            rvec.append(r)

        # run the real function in the real image under angr; bounded by steps,
        # live-state count and wall-clock budget. Exceeding any bound is 'no
        # result', never agreement.
        wants = []
        for v in ovec:
            want = None
            t0 = time.time()
            try:
                call_args = []
                for x in v:
                    call_args.append(claripy.BVV(x, 64))
                st = proj.factory.call_state(addr, *call_args,
                                             add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                                                          angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS})
                sm = proj.factory.simulation_manager(st)
                over_bound = False
                for _ in range(4000):
                    if not sm.active or sm.deadended:
                        break
                    if len(sm.active) > a.max_active or time.time() - t0 > a.budget:
                        over_bound = True
                        break
                    sm.step()
                if not over_bound and sm.deadended:
                    end_state = sm.deadended[0]
                    want = end_state.solver.eval(end_state.regs.rax) & 0xFFFFFFFFFFFFFFFF
            except Exception:
                want = None
            wants.append(want)

        keep = []
        seen = set()
        for i in range(min(len(ovec), len(rvec), len(wants))):
            if wants[i] is not None:
                keep.append((ovec[i], rvec[i], wants[i]))
                seen.add(wants[i])
        ran = len(keep)
        status = 'no result'
        if ran:
            # call the rebuilt function in a child process: a recovered loop
            # whose exit condition was lost never returns, and a fault must be
            # told apart from a hang -- they are different defects
            rebuilt_args = []
            for _, r, _ in keep:
                rebuilt_args.append(r)
            q = multiprocessing.Queue()
            child = multiprocessing.Process(target=_call_child,
                                            args=(a.lib, name, n, rebuilt_args, q))
            child.start()
            child.join(5.0)
            got = None
            if child.is_alive():
                child.terminate()
                child.join()
                how = 'hang'
            else:
                try:
                    got = q.get_nowait()
                    how = 'ok'
                except Exception:
                    how = 'crash'
            if how == 'hang':
                hung += 1
                status = 'rebuilt did not terminate'
            elif how == 'crash':
                crashed += 1
                status = 'rebuilt faulted'
            else:
                ok = True
                for i in range(min(len(got), len(keep))):
                    w = keep[i][2]
                    if normalise(got[i], img_base, img_size, img_at) != normalise(w, img_base, img_size, img_at):
                        ok = False
                        break
                if ok:
                    agree += 1
                    if len(seen) > 1:
                        discriminating += 1
                    status = 'agree'
                else:
                    disagree += 1
                    status = 'DISAGREE'
                    for i in range(min(len(got), len(keep))):
                        g = got[i]
                        o = keep[i][0]
                        w = keep[i][2]
                        if normalise(g, img_base, img_size, img_at) != normalise(w, img_base, img_size, img_at):
                            bad.append((name, o, w, g))
                            break
        print(f'    {name:20} arity {n}  compared {ran:2d}  '
              f'{status}', flush=True)
        if ran == 0:
            noorig += 1

    total = agree + disagree
    print(f'  candidates      {len(names)}')
    print(f'  skipped         {skipped} (aggregates, arity 0 or > 4, not exported)')
    print(f'  angr no result  {noorig} (original did not reach a return)')
    print(f'  rebuilt faulted {crashed} (recovered code ran and crashed)')
    print(f'  rebuilt hung    {hung} (recovered code did not terminate)')
    print(f'  COMPARED        {total}')
    if total:
        print(f'    agree         {agree}  ({100*agree/total:.1f}%)')
        print(f'      of which output varied with the input: {discriminating}'
              f'  <- the load-bearing ones')
        print(f'    disagree      {disagree}')
    for name, args, want, got in bad[:6]:
        print(f'      {name}{tuple(args)}  original {want:#x}  rebuilt {got:#x}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
