#!/usr/bin/env python3
"""End-to-end: build the twin through every stage, then run our tools backwards.

FORWARD -- construct a target whose answer we already know

    targets.c
      -> tigress          source-level obfuscation (optional, --tigress)
      -> gcc -S           compiler
      -> asmobf           constant synthesis + live-path overlap carriers
      -> as               assembler
      -> ld --wrap        link, then encrypt the function in the finished image
      -> packed binary    plaintext absent from the file, decrypted in place

BACKWARD -- the tools under test

    packed binary
      -> carve            recover plaintext from live memory
      -> carve2obj        resolve RIP-relative refs into a relinkable object
      -> angr             -> C
      -> ccprep + gcc     -> rebuilt object
      -> execute          -> compare against the clean build

Every stage is gated on BEHAVIOUR, not on bytes. An earlier version of this
script checked only that the carved bytes matched the packer's manifest, which
stayed true while the packed program itself computed garbage -- the packer of
the day copied code without applying relocations, so every RIP-relative operand
was dead. Byte-fidelity checks pass happily on two identical wrong answers. The
gates below each link the candidate against the clean build and compare
results over random inputs, so a stage can only pass by being correct.

    e2e.py --func t_arith [--argc 2] [--trials 2000]
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TARGETS = os.path.join(ROOT, 'tools/decomp/eval/corpus/targets.c')
PY = os.path.join(ROOT, 'tools/decomp/.venv/bin/python')

DRIVER = r'''#include <stdio.h>
#include <stdint.h>
unsigned long %(f)s(%(proto)s);
unsigned long ref_%(f)s(%(proto)s);
static uint64_t s = 0x243F6A8885A308D3ULL;
static uint64_t nx(void){ s^=s<<13; s^=s>>7; s^=s<<17; return s; }
int main(void){
    long bad = 0;
    for (long i = 0; i < %(trials)d; i++) {
        unsigned long %(decl)s;
        if (%(f)s(%(args)s) != ref_%(f)s(%(args)s)) bad++;
    }
    printf("%%ld/%%d mismatches\n", bad, %(trials)d);
    return bad != 0;
}
'''


def sh(*a, **kw):
    return subprocess.run(a, capture_output=True, text=True, **kw)


class Chain:
    def __init__(self, d, func, argc, trials):
        self.d = d
        self.func = func
        self.argc = argc
        self.trials = trials
        self.n = 0
        self.failed = None

    def P(self, name):
        return os.path.join(self.d, name)

    def stage(self, name, ok, detail=''):
        self.n += 1
        if ok:
            verdict = "ok  "
        else:
            verdict = "FAIL"
        line = f'  [{self.n}] {verdict} {name}'
        if detail:
            line += f'   {detail}'
        print(line)
        if not ok and self.failed is None:
            self.failed = name
        return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--func', default='t_arith')
    ap.add_argument('--argc', type=int, default=2)
    ap.add_argument('--trials', type=int, default=2000)
    ap.add_argument('--transforms', default='const,overlap')
    ap.add_argument('--tigress', default=None,
                    help='source-level recipe to run first, e.g. encodearith')
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--quiet', action='store_true')
    ap.add_argument('--data-window', type=int, default=512)
    ap.add_argument('--decomp-timeout', type=int, default=600)
    a = ap.parse_args()
    d = tempfile.mkdtemp(prefix='e2e_')
    c = Chain(d, a.func, a.argc, a.trials)
    P = c.P
    if a.tigress:
        tigress_label = a.tigress
    else:
        tigress_label = "-"
    print(f'end-to-end: {a.func}   '
          f'tigress={tigress_label}  asm={a.transforms}')

    # reference build: clean sources, symbol renamed so it can sit beside the candidate
    sh('gcc', '-O1', '-c', '-o', P('c0.o'), TARGETS)   # always the clean source
    # ref.o: the target renamed aside, so a candidate can be linked next to it.
    # Everything else is localised: the obfuscated image already defines the
    # sibling functions, and two global definitions of t_mul would not link.
    sh('objcopy', '--redefine-sym', f'{a.func}=ref_{a.func}',
       '--redefine-sym', 'main=clean_main', P('c0.o'), P('r1.o'))
    sh('objcopy', f'--keep-global-symbol=ref_{a.func}', P('r1.o'), P('ref.o'))
    # clean_r.o: target name intact -- roundtrip.py supplies its own comparison
    sh('objcopy', '--redefine-sym', 'main=clean_main', P('c0.o'), P('clean_r.o'))

    # ---- forward ---------------------------------------------------------
    # Source-level obfuscation is the first stage of the inferred chain. It is
    # a different kind of transform from asmobf: Tigress rewrites the program
    # before the compiler sees it, so its output is still legal C and the
    # optimiser gets to work on it. The asm stage rewrites what the compiler
    # emitted, which is why it can produce forms no C source could -- the two
    # together are what a real build chain looks like.
    src = TARGETS
    if a.tigress:
        src = P('t_obf_src.c')
        r = sh(os.path.join(ROOT, 'tools/obfchain/tigress_stage.sh'),
               a.tigress, TARGETS, src)
        if r.stdout.strip():
            tigress_detail = r.stdout.strip().splitlines()[-1][:70]
        else:
            tigress_detail = r.stderr.strip()[:70]
        if not c.stage(f'source-level obfuscation ({a.tigress})',
                       r.returncode == 0 and os.path.exists(src),
                       tigress_detail):
            return 1

    if not c.stage('compile to assembly',
                   sh('gcc', '-O1', '-S', '-o', P('t.s'), src).returncode == 0):
        return 1
    r = sh(PY, os.path.join(HERE, 'asmobf.py'), P('t.s'), '-o', P('t_obf.s'),
           '--manifest', P('sites.json'), '--transforms', a.transforms)
    if not c.stage('asm-level obfuscation', r.returncode == 0,
                   r.stdout.strip().split(': ')[-1]):
        return 1
    if not c.stage('assemble', sh('gcc', '-c', '-o', P('t_obf.o'), P('t_obf.s')).returncode == 0):
        return 1
    # Packing happens AFTER linking, on the finished image, and decrypts back
    # to the address the linker chose. That is what makes internal jumps and
    # switch tables survive -- nothing moves, so nothing needs fixing up.
    r = sh(PY, os.path.join(HERE, 'pklink.py'), a.func, '--argc', str(a.argc),
           '--emit-stub', P('stub.c'))
    if not c.stage('emit unpacking stub', r.returncode == 0, r.stderr.strip()[:70]):
        return 1
    sh('gcc', '-w', '-c', '-o', P('stub.o'), P('stub.c'))
    # the corpus source carries its own main; the harness supplies one
    sh('objcopy', '--redefine-sym', 'main=__obf_main', P('t_obf.o'), P('img.o'))

    def build_packed(driver_c, exe, manifest):
        """Link normally with --wrap, then encrypt the function in the image."""
        if sh('gcc', '-w', '-o', exe, driver_c, P('img.o'), P('stub.o'),
              P('ref.o'), f'-Wl,--wrap={a.func}').returncode != 0:
            return None
        return sh(PY, os.path.join(HERE, 'pklink.py'), exe, a.func,
                  '--manifest', manifest)

    # one binary that self-checks against the clean build, packed the same way
    decl_parts = []
    arg_parts = []
    for i in range(a.argc):
        decl_parts.append(f'a{i} = nx()')
        arg_parts.append(f'a{i}')
    drv = P('cmpdrv.c')
    open(drv, 'w').write(DRIVER % {
        'f': a.func, 'trials': a.trials,
        'proto': ', '.join(['unsigned long'] * a.argc),
        'decl': ', '.join(decl_parts),
        'args': ', '.join(arg_parts)})
    r = build_packed(drv, P('cmp'), P('pack.json'))
    if r:
        pack_detail = r.stdout.strip().split(': ')[-1]
    else:
        pack_detail = 'link failed'
    if not c.stage('link and pack in place', r is not None and r.returncode == 0,
                   pack_detail):
        return 1
    man = json.load(open(P('pack.json')))
    plain = bytes.fromhex(man['plaintext_hex'])
    c.stage('plaintext absent from the file',
            open(P('cmp'), 'rb').read().count(plain) == 0,
            f'0 of the {len(plain)}-byte body' )

    out = sh(P('cmp'))
    m = re.search(r'^(\d+)/(\d+) mismatches$', out.stdout.strip(), re.M)
    c.stage('packed program is behaviourally correct',
            bool(m) and m.group(1) == '0' and m.group(2) == str(a.trials),
            out.stdout.strip() or f'did not run (rc={out.returncode})')

    # the same build again, this time reporting where the plaintext landed
    open(P('drv.c'), 'w').write(
        '#include <stdio.h>\n#include <unistd.h>\n'
        f'unsigned long {a.func}({", ".join(["unsigned long"]*a.argc)});\n'
        f'extern void *packed_addr_{a.func};\n'
        f'int main(void){{ {a.func}({", ".join(["1"]*a.argc)});'
        f' printf("ADDR %p\\n", packed_addr_{a.func}); fflush(stdout); sleep(30); return 0; }}\n')
    if not c.stage('build the carve target',
                   build_packed(P('drv.c'), P('packed'), P('pack.json')) is not None):
        return 1

    # ---- backward --------------------------------------------------------
    r = sh(PY, os.path.join(HERE, 'carve2obj.py'), P('packed'), P('pack.json'),
           '-o', P('carved.s'), '--data-window', str(a.data_window))
    if not c.stage('carve + resolve references', r.returncode == 0,
                   r.stdout.strip() or r.stderr.strip()[:70]):
        return 1
    if not c.stage('assemble recovered object',
                   sh('gcc', '-c', '-o', P('carved.o'), P('carved.s')).returncode == 0):
        return 1
    # recovered object vs clean build: link the candidate against the renamed
    # clean build and compare outputs -- the only kind of check that tells a
    # working stage from one that is merely self-consistent
    check_name = 'recovered object is behaviourally correct'
    check_drv = P(f'drv_{c.n}.c')
    open(check_drv, 'w').write(DRIVER % {
        'f': a.func, 'trials': a.trials,
        'proto': ', '.join(['unsigned long'] * a.argc),
        'decl': ', '.join(decl_parts),
        'args': ', '.join(arg_parts)})
    check_exe = P(f'cmp_{c.n}')
    check_r = sh('gcc', '-w', '-o', check_exe, check_drv, P('carved.o'), P('ref.o'))
    if check_r.returncode != 0:
        c.stage(check_name, False, 'link failed: ' + check_r.stderr.strip().splitlines()[-1][:70])
    else:
        check_r = sh(check_exe)
        check_m = re.search(r'^(\d+)/(\d+) mismatches$', check_r.stdout.strip(), re.M)
        if not check_m:
            c.stage(check_name, False, f'did not run (rc={check_r.returncode})')
        else:
            c.stage(check_name, check_m.group(1) == '0' and check_m.group(2) == str(a.trials),
                    check_r.stdout.strip())

    # Decompiling a VM interpreter can run for many minutes. Cap it: a refusal
    # is an honest outcome and belongs in the table, a hang does not.
    r = sh('timeout', str(a.decomp_timeout),
           PY, os.path.join(ROOT, 'tools/decomp/roundtrip.py'),
           P('carved.o'), P('clean_r.o'), a.func, '--argc', str(a.argc),
           '--trials', str(a.trials))
    if r.returncode == 124:
        c.stage('decompile -> recompile -> behaviour', False,
                f'timed out after {a.decomp_timeout}s')
        print()
        print(f'  RESULT: FAIL at: {c.failed}')
        if not a.keep:
            sh('rm', '-rf', d)
        return 1
    out = r.stdout
    m = re.search(r'(\d+)/(\d+) mismatches', out)
    ok = bool(m) and m.group(1) == '0' and m.group(2) == str(a.trials)
    if out.strip():
        last = None
        for l in out.splitlines():
            if l.strip():
                last = l.strip()
    else:
        last = r.stderr[:70]
    c.stage('decompile -> recompile -> behaviour', ok, last)

    print()
    if c.failed is None:
        print('  RESULT: end-to-end PASS')
    else:
        print(f'  RESULT: FAIL at: {c.failed}')
    if a.keep:
        print(f'  artifacts in {d}')
    else:
        sh('rm', '-rf', d)
    if c.failed is None:
        return 0
    return 1


if __name__ == '__main__':
    sys.exit(main())
