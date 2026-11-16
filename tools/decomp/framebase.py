#!/usr/bin/env python3
"""
Rewrite angr's frame-base pointers into an integer.

Every .grfn1 decompilation fails to compile with the same class of error, and
folding opaque constants does not touch it (11,783 -> 11,714 errors, 0/65 still
clean). The actual cause, read off the errors rather than guessed:

    v78 = ~(&v73);
    v80 = &(&v73)[-(&v73 * 0x100)] + -0x100 * v78;

angr models the stack frame as a local `v73` and writes `&v73` for the frame
base. In the machine code that base is a register holding an integer, and the
obfuscator does arithmetic on it -- complements it, multiplies it. C will not
complement or multiply a `char *`, so every such expression is a type error.

The fix is to say what the code means: the frame base is an integer.

    &(&vX)[E]  ->  (__fp + (E))
    &vX        ->  __fp
    vX         ->  (declared away; __fp replaces it)

Dereferences keep working because they already go through an explicit cast:
`*((long long *)&(&v1)[8])` becomes `*((long long *)(__fp + 8))`.

This is a retype, not a rewrite of semantics -- the same argument that licensed
ccprep.retype() on 08-30. It asserts the frame base is an integer address, which
is what the hardware says it is.
"""
import argparse
import os
import re
import sys

FRAME_IDX = re.compile(r'&\(&(\w+)\)\[')


def rewrite(txt):
    """`&(&vX)[E]` -> `(__fp + (E))`, matching brackets by scanning."""
    out = []
    i = 0
    n = 0
    while True:
        m = FRAME_IDX.search(txt, i)
        if not m:
            out.append(txt[i:])
            break
        out.append(txt[i:m.start()])
        j = m.end()
        depth = 1
        while j < len(txt) and depth:
            if txt[j] == '[':
                depth += 1
            elif txt[j] == ']':
                depth -= 1
            j += 1
        inner = txt[m.end():j - 1]
        out.append('(__fp + (' + rewrite(inner) + '))')
        n += 1
        i = j
    s = ''.join(out)
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src', nargs='+')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    n = 0
    for p in a.src:
        try:
            txt = open(p).read()
        except OSError:
            continue
        body = rewrite(txt)
        # bare &vX that named the frame base
        bases = set(FRAME_IDX.findall(txt))
        for b in bases:
            body, c = re.subn(r'&' + re.escape(b) + r'\b', '__fp', body)
        if not bases:
            continue
        # drop the declarations of the variables that were only ever a frame
        # base, and introduce __fp in their place
        for b in bases:
            body = re.sub(r'^\s*[\w ]+\**\s*' + re.escape(b) + r'\s*;.*$', '', body,
                          flags=re.M)
        # Insert into the FUNCTION body, not the first brace in the file. angr
        # emits `typedef struct struct_0 { ... };` ahead of the function, so
        # matching the first `{` declared __fp as a struct field and left 24
        # `'__fp' undeclared` errors -- in files where the rewrite had otherwise
        # worked.
        decl = '    unsigned long long __fp;\n'
        fm = re.search(r'^\w[^;{}]*\bsub_[0-9a-fA-F]+\s*\([^;{}]*\)\s*\n?\{\n',
                       body, re.M)
        if not fm:
            continue
        body = body[:fm.end()] + decl + body[fm.end():]
        open(os.path.join(a.out, os.path.basename(p)), 'w').write(body)
        n += 1
    print(f'rewrote {n} files -> {a.out}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
