#!/usr/bin/env python3
"""Stage two: emit compilable translation units, a build system, and link.

Stage one (mktree.py) produced the declarations, the globals, and the image.
This turns the corpus into translation units that include them, builds every
one, and then closes the link by generating stubs for whatever is still
undefined -- which is how you find out what a decompiled program actually
depends on, rather than guessing.

The stubs are shape-correct and semantics-free. That is the honest state of the
artifact: it builds and links, and it does not run. Saying which of those we
have is the entire point of doing it this way.

    mkbuild.py <corpus-dir> <tree-dir> [-j N]
"""
import argparse
import os
import re
import subprocess
import sys
import collections

FUNC_DEF = re.compile(r'^[A-Za-z_][\w \*]*?\b(sub_[0-9a-fA-F]+)\s*\(', re.M)
RET_FIX = re.compile(r'(\n\s*)return;')
# `extern unsigned long g_0;` -- each unit declaring the shared globals its own
# way. The tree declares them once, in globals.h, so these must go.
EXT_G   = re.compile(r'^\s*extern\s+[^;=]*\bg_[0-9a-fA-F]+\s*(?:\[[^\]]*\])?\s*;\s*$', re.M)
# angr emits the jumpkind stubs with no terminating semicolon
SEMI    = re.compile(r'(__unsupported_jumpkind_\w+\(\))(\s*\n)')

# angr declares almost every function `(void)` and then reads the argument
# registers as uninitialised locals -- but it annotates each local with the
# register it came from, which is enough to put the parameters back.
# angr writes a comment where an expression should be when it cannot lift an
# instruction: `/* unsupported instruction */ = &v3 & 0xff...;`. Route it to a
# sink so the unit parses. The sink lives in outside.c, whose symbols the taint
# analysis already treats as fake, so every function containing one is excluded
# from behavioural claims automatically.
UNSUP = re.compile(r'/\*\s*unsupported instruction\s*\*/')

# angr leaks Python object reprs into the C it emits:
#
#   amd64g_dirtyhelper_CPUID_avx2(unsupported_<class 'pyvex.expr.GSPTR'>())
#   int <0x14001dd04[is_1]|Stack bp, 1 B>;
#
# The first is a pyvex expression whose lifter has no C rendering; the second is
# an angr stack-variable object printed where a declarator belongs. Neither is C,
# and both are the emitter giving up mid-sentence rather than a hard
# decompilation limit. 85 vgtray units contain one, 1,254 occurrences of the
# GSPTR form alone.
REPR_CALL = re.compile(r'unsupported_<[^>\n]*>\s*\(\s*\)')
REPR_EXPR = re.compile(r'unsupported_<[^>\n]*>')
REPR_DECL = re.compile(r'^[ \t]*[A-Za-z_][\w ]*<0x[^>\n]*>[^;\n]*;[ \t]*$', re.M)
# A third shape, with braces rather than angle brackets: `vvar_3{r72|8b}` is an
# angr variable object printed as an expression. 25 vgtray units.
REPR_BRACE = re.compile(r'\b[A-Za-z_]\w*\{[a-z0-9_]+\|[^}\n]*\}')

CONCAT_TOK = re.compile(r'(?<![\w_])CONCAT(?![\w_])')
BOUND = set(',;=?:')


# A local angr declares and never assigns takes whatever the stack held, so the
# recovered function's result depends on process layout: adding an unexecuted
# block to the test harness moved agreement from 81.4% to 77.6% and flipped 21
# functions. Initialising them makes the code deterministic. It does not make it
# correct -- the original reads whatever its caller left there too -- but a
# measurement that moves when unrelated code is added is not measuring the
# recovered code.
LOCAL_DECL = re.compile(
    r'^([ \t]+)([A-Za-z_][\w ]*?[\w])[ \t]+(\**)[ \t]*(\w+);([ \t]*//[^\n]*)?$', re.M)
NOT_A_LOCAL = ('return', 'goto', 'break', 'continue', 'else', 'typedef',
               'struct', 'union', 'enum', 'extern')


GOTO   = re.compile(r'\bgoto\s+(LABEL_[0-9a-fA-Fx]+)\s*;')
LABEL  = re.compile(r'^\s*(LABEL_[0-9a-fA-Fx]+)\s*:', re.M)


# `char *v1;  // rdx` puts the star on the NAME side. An earlier version of
# this pattern required TYPE<space>NAME and so never matched a pointer
# declaration -- which meant pointer-typed arguments were never recovered,
# stayed uninitialised locals, and were dereferenced. That was the single
# largest cause of the rebuilt code faulting.
DECL = re.compile(r'^([ \t]*)([A-Za-z_][\w ]*?)[ \t]+(\**)[ \t]*(\w+);[ \t]*//[ \t]*(\w+)[ \t]*$', re.M)
ARGREG = {}
for i, group in enumerate((('rcx', 'ecx', 'cx', 'cl'), ('rdx', 'edx', 'dx', 'dl'),
                           ('r8', 'r8d', 'r8w', 'r8b'), ('r9', 'r9d', 'r9w', 'r9b'))):
    for r in group:
        ARGREG[r] = i


# The Win32 libraries a usermode Vanguard component plausibly imports. Both
# scanned and linked -- see the note where they are used.
PE_LIBS = ['kernel32', 'user32', 'advapi32', 'msvcrt', 'ntdll', 'ole32', 'oleaut32',
           'shell32', 'shlwapi', 'ws2_32', 'iphlpapi', 'crypt32', 'wintrust',
           'setupapi', 'psapi', 'version', 'wtsapi32', 'userenv', 'secur32',
           'bcrypt', 'ncrypt', 'winhttp', 'wininet', 'dbghelp', 'gdi32', 'rpcrt4',
           'cfgmgr32', 'powrprof', 'pdh', 'netapi32', 'mswsock', 'winmm', 'imagehlp']

KEYWORDS = set(['auto', 'break', 'case', 'char', 'const', 'continue', 'default', 'do', 'double', 'else', 'enum', 'extern', 'float', 'for', 'goto', 'if', 'inline', 'int', 'long', 'register', 'restrict', 'return', 'short', 'signed', 'sizeof', 'static', 'struct', 'switch', 'typedef', 'union', 'unsigned', 'void', 'volatile', 'while', '_Bool', '_Complex', '_Imaginary', '_Alignas', '_Alignof', '_Atomic', '_Generic', '_Noreturn', '_Static_assert', '_Thread_local', 'asm', 'typeof', 'defined'])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('corpus')
    ap.add_argument('tree')
    ap.add_argument('-j', type=int, default=os.cpu_count())
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--target', choices=('elf', 'pe'), default='elf',
                    help='pe cross-compiles to a Windows DLL with mingw -- the same '
                         'format and calling convention as the original')
    a = ap.parse_args()
    T = a.tree
    # Wipe previous objects. Without this a unit that compiled in an earlier run
    # and fails now leaves its .o behind, and closure.py -- which reads obj/ --
    # analyses a build that no longer exists. It reported 6,582 compiled
    # functions against mkbuild's 6,475 for exactly this reason.
    import shutil
    shutil.rmtree(f'{T}/obj', ignore_errors=True)
    shutil.rmtree(f'{T}/tu', ignore_errors=True)
    os.makedirs(f'{T}/tu', exist_ok=True)
    os.makedirs(f'{T}/obj', exist_ok=True)

    # ---- helper declarations ---------------------------------------------
    externs = []
    for l in open(f'{T}/externs.txt'):
        if '\t' in l:
            externs.append(l.split('\t')[1].strip())
    # every identifier the prelude already declares -- read rather than listed:
    # the prelude declares each VEX jumpkind stub with its own return type, so a
    # hand-kept list drifts into a conflicting-declaration error in every unit
    prelude_src = open(f'{T}/include/vgprelude.h').read()
    PRELUDE_HAS = set(re.findall(r'\b([A-Za-z_]\w*)\s*\(', prelude_src)) | \
        set(re.findall(r'^\s*(?:typedef\s+)?[\w \*]+?\b(\w+)\s*;', prelude_src, re.M))
    with open(f'{T}/include/helpers.h', 'w') as fh:
        fh.write('/* Generated. Every symbol the corpus calls that nothing in it defines.\n'
                 " * Declared without a prototype on purpose: these are angr's VEX helpers\n"
                 ' * (AddV, ShlNV, CONCAT, PermV, ...) and Win32 imports, called at widths\n'
                 ' * the decompiler did not record. An unprototyped declaration accepts the\n'
                 ' * call as written instead of inventing a signature for it. */\n'
                 '#pragma once\n')
        for n in externs:
            # a global called through a function pointer shows up as a call;
            # globals.h already owns every g_<addr> name
            if (n not in PRELUDE_HAS and n not in KEYWORDS
                    and re.fullmatch(r'[A-Za-z_]\w*', n)
                    and not re.fullmatch(r'g_[0-9a-fA-F]+', n)):
                fh.write(f'long long {n}();\n')

    # ---- translation units ------------------------------------------------
    files = []
    for f in os.listdir(a.corpus):
        if f.endswith('.c'):
            files.append(f)
    files.sort()
    if a.limit:
        files = files[:a.limit]
    units = []
    recovered_params = 0
    dangling = 0
    concats = 0
    unsupported = 0
    leaked = 0
    inited = 0
    for fn in files:
        src = open(os.path.join(a.corpus, fn), errors='replace').read()
        m = FUNC_DEF.search(src)
        if not m:
            continue
        name = m.group(1)
        body = src
        # a bare `return;` in a non-void function is an emission bug, not ours
        body = RET_FIX.sub(r'\1return 0;', body)
        body = EXT_G.sub('', body)
        body = SEMI.sub(r'\1;\2', body)

        # parameters back from register annotations: a local tagged `// rcx`
        # that the body never assigns is the incoming first argument (Windows
        # x64). 935 of 967 otherwise-usable vgtray functions come back `(void)`,
        # so without this their output cannot depend on their input.
        np = 0
        sig = re.search(r'^([A-Za-z_][\w \*]*?\b' + re.escape(name) + r')\s*\(\s*(?:void)?\s*\)',
                        body, re.M)
        if sig:
            params = {}
            for indent, typ, stars, var, reg in DECL.findall(body):
                if reg not in ARGREG:
                    continue
                idx = ARGREG[reg]
                # assigned anywhere, or address-taken? then it is a real local
                if re.search(r'(?<![=!<>])\b' + var + r'\s*=(?!=)', body) or f'&{var}' in body:
                    continue
                params[idx] = ((typ.strip() + ' ' + stars).strip(), var)
            if params:
                np = max(params) + 1
                decl = []
                for i in range(np):
                    if i in params:
                        t, v = params[i]
                        decl.append(f'{t} {v}')
                    else:
                        decl.append(f'unsigned long long __unused_{i}')   # positional filler
                body = body[:sig.start()] + f'{sig.group(1)}({", ".join(decl)})' + body[sig.end():]
                # the promoted locals must not also be declared inside the body
                keep = set()
                for _, v in params.values():
                    keep.add(v)
                # re.sub callback: drop declarations of promoted locals
                body = DECL.sub(lambda dm: '' if dm.group(4) in keep else dm.group(0), body)
        if np > 0:
            recovered_params += 1

        body, nr1 = REPR_DECL.subn('', body)
        body, nr2 = REPR_CALL.subn('__vg_unsupported_slot', body)
        body, nr3 = REPR_EXPR.subn('__vg_unsupported_slot', body)
        body, nr4 = REPR_BRACE.subn('__vg_unsupported_slot', body)
        nr3 += nr4

        # initialise scalar locals, inside the function body only: angr emits
        # recovered aggregates as typedef'd structs above the function, and
        # initialising those members is not C
        ni = 0
        fm = re.search(r'^[A-Za-z_][\w \*]*?\b' + re.escape(name) + r'\s*\([^)]*\)\s*\{',
                       body, re.M)
        if fm:
            head = body[:fm.end()]
            rest = body[fm.end():]

            # re.subn callback: add `= 0` to scalar declarations
            def init_one(lm):
                indent, typ, stars, var, cmt = lm.groups()
                if typ.split()[0] in NOT_A_LOCAL:
                    return lm.group(0)
                scalar = (stars or 'int' in typ or 'long' in typ or 'char' in typ
                          or 'short' in typ or 'unsigned' in typ or 'float' in typ
                          or 'double' in typ)
                if not scalar:
                    return lm.group(0)                 # aggregate: leave alone
                star = ''
                if stars:
                    star = ' ' + stars
                comment = ''
                if cmt:
                    comment = cmt
                return f'{indent}{typ}{star} {var} = 0;{comment}'
            rest, ni = LOCAL_DECL.subn(init_one, rest)
            body = head + rest
        inited += ni

        body, nu = UNSUP.subn('__vg_unsupported_slot', body)
        if nr1 + nr2 + nr3:
            leaked += 1
            nu += 1                       # routes through the same tainted sink
        if nu:
            unsupported += 1
            body = 'extern long long __vg_unsupported_slot;\n' + body

        # `a CONCAT b` is not C: rewrite to an (undefined) __vg_concat(a, b) call.
        # Operand widths are not recoverable from the text, so the operation is
        # deliberately not implemented; the stub marks the function compromised.
        nc = 0
        while True:
            cm = CONCAT_TOK.search(body)
            if not cm:
                break
            # start of the expression ending just before CONCAT
            lo = 0
            depth = 0
            j = cm.start() - 1
            while j >= 0:
                c = body[j]
                if c in ')]':
                    depth += 1
                elif c in '([':
                    if depth == 0:
                        lo = j + 1
                        break
                    depth -= 1
                elif depth == 0 and (c in BOUND or c == '{' or c == '}'):
                    lo = j + 1
                    break
                j -= 1
            # end of the expression starting just after CONCAT
            hi = len(body)
            depth = 0
            j = cm.end()
            while j < len(body):
                c = body[j]
                if c in '([':
                    depth += 1
                elif c in ')]':
                    if depth == 0:
                        hi = j
                        break
                    depth -= 1
                elif depth == 0 and (c in BOUND or c == '{' or c == '}'):
                    hi = j
                    break
                elif depth == 0 and body.startswith('CONCAT', j) and CONCAT_TOK.match(body, j):
                    hi = j
                    break
                j += 1
            left = body[lo:cm.start()].strip()
            right = body[cm.end():hi].strip()
            if not left or not right:
                body = body.replace('CONCAT', '__vg_concat_bad', 1)
                break
            body = body[:lo] + f'__vg_concat({left}, {right})' + body[hi:]
            nc += 1
        if nc:
            concats += 1
            body = 'long long __vg_concat();\n' + body

        # give `goto LABEL_x` a target when the CFG never emitted one; the target
        # calls __vg_cfg_incomplete(), which nothing defines, so closure.py marks
        # the function compromised -- compile coverage up, trust unchanged
        nl = 0
        have = set(LABEL.findall(body))
        missing = []
        for g in dict.fromkeys(GOTO.findall(body)):
            if g not in have:
                missing.append(g)
        if missing:
            end = body.rstrip().rfind('}')
            if end >= 0:
                tail = ''
                for lab in missing:
                    tail += f'\n{lab}: __vg_cfg_incomplete();'
                tail += '\n'
                body = body[:end] + tail + body[end:]
                nl = len(missing)
        if nl:
            dangling += 1
            body = 'long long __vg_cfg_incomplete();\n' + body
        open(f'{T}/tu/{name}.c', 'w').write(
            f'#define VG_DEFINING_{name}\n'
            '#include "vgprelude.h"\n#include "decls.h"\n'
            '#include "globals.h"\n#include "helpers.h"\n\n' + body)
        units.append(name)

    # ---- build ------------------------------------------------------------
    # The PE target is not cosmetic. The recovered parameters come from the
    # Windows x64 convention (rcx, rdx, r8, r9); a mingw build passes them in
    # those registers, so the rebuilt function has the same interface as the one
    # it was recovered from, in the same container format.
    if a.target == 'pe':
        CC = 'x86_64-w64-mingw32-gcc'
    else:
        CC = 'gcc'
    CFLAGS = ['-c', '-w', '-O0', '-fpermissive', '-std=gnu11', '-Iinclude']
    if a.target == 'elf':
        CFLAGS.append('-fPIC')
    print(f'  {len(units):,} translation units')
    print(f'  params     {recovered_params:,} functions had arguments recovered from '
          f'register annotations (angr declared them (void))')
    print(f'  locals     {inited:,} uninitialised locals given a defined value '
          f'(they otherwise take whatever the stack held)')
    print(f'  py-repr    {leaked:,} functions had a Python object repr emitted into '
          f'their C (rewritten to a sink, marked compromised)')
    print(f'  unlifted   {unsupported:,} functions contain an instruction angr could '
          f'not lift (routed to a sink, marked compromised)')
    print(f'  concat     {concats:,} functions used the infix CONCAT '
          f'pseudo-operator (rewritten to a call, marked compromised)')
    print(f'  cfg gaps   {dangling:,} functions had a goto to a block the CFG never '
          f'emitted (marked compromised)')
    ok = []
    fail = collections.Counter()
    # thread-pool callback
    def compile_one(n):
        r = subprocess.run([CC] + CFLAGS + [f'tu/{n}.c', '-o', f'obj/{n}.o'],
                           capture_output=True, text=True, cwd=T)
        return n, r.returncode, r.stderr
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=a.j) as ex:
        for n, rc, err in ex.map(compile_one, units):
            if rc == 0:
                ok.append(n)
            else:
                # bucket by the first error message, with quoted names masked
                first_error = None
                for l in err.splitlines():
                    if ' error: ' in l:
                        first_error = l
                        break
                if first_error is not None:
                    bucket = re.sub(r'‘[^’]*’', '‘X’', first_error.split(' error: ')[-1])[:58]
                else:
                    bucket = '?'
                fail[bucket] += 1
    print(f'  compiled   {len(ok):,} / {len(units):,}  ({100*len(ok)/len(units):.1f}%)')
    print('  top compile failures:')
    for m, c in fail.most_common(6):
        print(f'     {c:5d}  {m}')

    # image.c is large; compile it once
    for extra in ('image', 'outside'):
        r = subprocess.run([CC] + CFLAGS + [f'src/{extra}.c',
                                               '-o', f'obj/__{extra}.o'],
                           capture_output=True, text=True, cwd=T)
        if r.returncode == 0:
            status = "compiled"
        else:
            status = "FAILED: " + r.stderr[:70]
        print(f'  {extra+".c":11}{status}')
        if r.returncode == 0:
            ok.append(f'__{extra}')

    # ---- link, discover what is missing, stub it, link again --------------
    objs = []
    for n in ok:
        objs.append(f'{T}/obj/{n}.o')
    stem = os.path.basename(os.path.normpath(T))
    if a.target == 'pe':
        so = f'{T}/lib{stem}.dll'
    else:
        so = f'{T}/lib{stem}.so'
    # What is still missing, computed from the objects rather than scraped from
    # the linker's message: ld truncates its error list, so parsing it reports a
    # handful of names and hides the rest of the dependency set.
    if a.target == 'pe':
        NM = 'x86_64-w64-mingw32-nm'
    else:
        NM = 'nm'

    def undefined_symbols(objects):
        und = set()
        defd = set()
        for i in range(0, len(objects), 400):
            out = subprocess.run([NM, '--no-sort'] + objects[i:i + 400],
                                 capture_output=True, text=True).stdout
            for line in out.splitlines():
                p_ = line.split()
                if len(p_) == 2 and p_[0] == 'U':
                    und.add(p_[1])
                elif len(p_) == 3 and p_[1] in 'TtDdBbRrWwVvGg':
                    defd.add(p_[2])
        return sorted(und - defd)

    # Do not stub what the platform already supplies. Stubbing a libc symbol
    # shadows the real one, and stubbing a linker-internal like
    # _GLOBAL_OFFSET_TABLE_ collides with crti.o.
    LINKER_OWNED = {'_GLOBAL_OFFSET_TABLE_', '__gmon_start__', '_ITM_registerTMCloneTable',
                    '_ITM_deregisterTMCloneTable', '__cxa_finalize', '_DYNAMIC', '_edata',
                    '_end', '__bss_start', '__dso_handle'}
    # Everything the platform already provides. For the PE target this is the
    # Win32 import libraries, which is a real gain rather than bookkeeping: a
    # call to GetLastError or EnterCriticalSection links to the actual Windows
    # API instead of a stub, so it is no longer a hole in the recovered program.
    libc = set()
    if a.target == 'pe':
        # Scan exactly the libraries we link, so the set we decline to stub and
        # the set the linker can actually resolve are the same set. Scanning more
        # than we link produces an unresolved symbol at link time; linking more
        # than we scan produces a stub shadowing a real API.
        for lib in PE_LIBS:
            path = f'/usr/x86_64-w64-mingw32/lib/lib{lib}.a'
            if not os.path.exists(path):
                continue
            out = subprocess.run([NM, '--defined-only', path],
                                 capture_output=True, text=True).stdout
            for line in out.splitlines():
                f = line.split()
                if len(f) == 3 and f[1] in 'TtDdBbRrWwIi':
                    libc.add(f[2])
    else:
        for lib in ('/lib/x86_64-linux-gnu/libc.so.6', '/lib/x86_64-linux-gnu/libm.so.6'):
            if os.path.exists(lib):
                for line in subprocess.run(['nm', '-D', '--defined-only', lib],
                                           capture_output=True, text=True).stdout.splitlines():
                    f = line.split()
                    if len(f) == 3:
                        libc.add(f[2].split('@')[0])

    und = []
    for x in undefined_symbols(objs):
        if x not in LINKER_OWNED and x not in libc:
            und.append(x)
    platform_supplied = len(undefined_symbols(objs)) - len(und)
    if a.target == "pe":
        supplier = "the Win32 import libraries"
    else:
        supplier = "libc"
    print(f'  undefined  {len(und):,} symbols the decompiled program still needs '
          f'({platform_supplied} more come from '
          f'{supplier})')
    if und:
        with open(f'{T}/src/stubs.c', 'w') as fh:
            fh.write("/* Generated from the objects' own undefined symbols: everything the\n"
                     ' * decompiled program depends on and does not contain. Shape-correct\n'
                     ' * and semantics-free -- enough to close the link, and to enumerate\n'
                     ' * the real dependency surface, which is the useful part. */\n')
            for sym in und:
                if re.fullmatch(r'[A-Za-z_]\w*', sym):
                    fh.write(f'long long {sym}() {{ return 0; }}\n')
        subprocess.run([CC] + CFLAGS + ['src/stubs.c', '-o', 'obj/__stubs.o'],
                       capture_output=True, cwd=T)
        objs.append(f'{T}/obj/__stubs.o')
        ok.append('__stubs')
    # link. --no-undefined is the whole point: a -shared link tolerates
    # unresolved symbols by default, so it would "succeed" on a library that can
    # never load. The object list goes in a response file: 23,886 paths is about
    # 1.4 MB of command line, at the execve limit, where the vgc link failed
    # with no message at all.
    if a.target == 'pe':
        libs = []
        for x in PE_LIBS:
            libs.append(f'-l{x}')
    else:
        libs = []
    rsp = os.path.join(T, 'objs.rsp')
    with open(rsp, 'w') as fh:
        fh.write('\n'.join(list(objs)))
    r = subprocess.run([CC, '-shared', '-Wl,--no-undefined',
                        '-o', so, f'@{rsp}'] + libs,
                       capture_output=True, text=True)
    if r.returncode != 0 and not r.stderr.strip():
        print('  link produced no diagnostic (killed?)')
    if r.returncode == 0:
        sz = os.path.getsize(so)
        if a.target == 'pe':
            cmd = (f"x86_64-w64-mingw32-objdump -p {so} | "
                   "grep -oE 'sub_[0-9a-f]+' | sort -u | wc -l")
        else:
            cmd = f"nm -D --defined-only {so} | grep -c ' T '"
        nsym = subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()
        print(f'  LINKED     {so}  {sz:,} bytes, {nsym} exported functions')
    else:
        print('  link FAILED:')
        print('   ', r.stderr.strip()[:400])
    open(f'{T}/undefined.txt', 'w').write('\n'.join(und))

    # A build system, so the tree stands on its own. Units that do not compile
    # are listed explicitly rather than globbed: which ones fail is a property
    # of the corpus worth recording, not something to rediscover each build.
    obj_names = []
    for n in ok:
        obj_names.append(f'obj/{n}.o')
    with open(f'{T}/Makefile', 'w') as fh:
        fh.write('# Generated by tools/srcgen/mkbuild.py\n'
                 f'# {len(ok)-2:,} of {len(units):,} decompiled functions compile.\n'
                 f'# {len(und):,} symbols are supplied by generated stubs.\n\n'
                 f'CC      ?= {CC}\n'
                 'CFLAGS  := ' + ' '.join(CFLAGS[1:]) + '\n'
                 'LDFLAGS := -shared -Wl,--no-undefined\n'
                 f'TARGET  := {os.path.basename(so)}\n\n'
                 'OBJS := ' + ' \\\n\t'.join(obj_names) + '\n\n'
                 '.PHONY: all clean\n'
                 'all: $(TARGET)\n\n'
                 '$(TARGET): $(OBJS)\n\t$(CC) $(LDFLAGS) -o $@ $(OBJS)\n\n'
                 'obj/%.o: tu/%.c\n\t@mkdir -p obj\n\t$(CC) $(CFLAGS) -c $< -o $@\n\n'
                 'obj/__image.o: src/image.c\n\t@mkdir -p obj\n\t$(CC) $(CFLAGS) -c $< -o $@\n'
                 'obj/__outside.o: src/outside.c\n\t@mkdir -p obj\n\t$(CC) $(CFLAGS) -c $< -o $@\n'
                 'obj/__stubs.o: src/stubs.c\n\t@mkdir -p obj\n\t$(CC) $(CFLAGS) -c $< -o $@\n\n'
                 'clean:\n\trm -rf obj $(TARGET)\n')
    print(f'  wrote      {T}/Makefile')
    return 0


if __name__ == '__main__':
    sys.exit(main())
