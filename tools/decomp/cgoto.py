#!/usr/bin/env python3
"""
Give the computed `goto` a representation C can hold.

angr emits the protector's indirect dispatch literally:

    goto 0xfffffffebfd76ca9 * ~(v40) + v40 * 0xfffffffebfd76caa;

which is not C -- `goto` takes a label. It is the last error standing in the
functions that otherwise now compile, and it cannot be typed away because it is
not a type problem.

Three options were available and two are worse:

  - `return (expr);` fakes a return where the machine code jumps, and the
    declared return type is `int`, so a 64-bit target would be truncated.
  - dropping the statement deletes the only record of where control goes.
  - calling a declared, undefined helper keeps the computation, keeps the site
    visible, and compiles.

The third is what the prelude already does for `__unsupported_jumpkind_*` --
"kept visible rather than silently elided" -- so this follows that idiom rather
than inventing another.

    goto E;   ->   __computed_goto((unsigned long long)(E));

This is a REPRESENTATION, not a recovery. The target is still an expression over
runtime values; what the rewrite buys is that the rest of the function becomes
checkable. Where the expression folds to something meaningful it is worth
reading: at 0x143551b48 the same shape reduced to `v8 + 0x14021eb48`.
"""
import argparse
import os
import re
import sys

GOTO = re.compile(r'\bgoto\s+([^;]+);')
LABEL_DEF = re.compile(r'^\s*([A-Za-z_]\w*)\s*:(?!:)', re.M)
PLAIN = re.compile(r'^[A-Za-z_]\w*$')


def apply(txt):
    """Rewrite computed gotos, leaving real ones alone.

    "Not a plain identifier" is the wrong test, and cost a pass: angr also emits
    `goto v116;` where v116 is a VARIABLE holding a computed target, which looks
    exactly like a label and produces `label 'v116' used but not defined`. The
    test that works is whether the name is actually defined as a label in this
    translation unit -- so `goto LABEL_0x140429125;` survives untouched and
    `goto v116;` does not.

    A goto to a label that is simply MISSING is a different defect (36% of
    functions carry one, per decomp-gap.md) and is not this tool's business;
    such a name is not a variable either, so it is left to fail visibly.
    """
    labels = set(LABEL_DEF.findall(txt))
    declared = set(re.findall(r'^\s+[\w ]+\**\s*([A-Za-z_]\w*)\s*;', txt, re.M))

    def sub(m):
        tgt = m.group(1).strip()
        if PLAIN.match(tgt) and tgt not in declared:
            return m.group(0)          # a real label, or a missing one
        return f'__computed_goto((unsigned long long)({tgt}));'

    return GOTO.subn(sub, txt)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src', nargs='+')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    f = n = 0
    for p in a.src:
        try:
            txt = open(p).read()
        except OSError:
            continue
        t, k = apply(txt)
        open(os.path.join(a.out, os.path.basename(p)), 'w').write(t)
        f += 1
        n += k
    print(f'{f} files: {n:,} computed gotos rewritten')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
