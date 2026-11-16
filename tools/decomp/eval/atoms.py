"""
Abstract subexpressions a simplifier cannot parse into fresh variables.

GAMBA's grammar is + - * & | ^ ~ << and nothing else; a right shift makes it
refuse the whole expression, which cost us 15.4% of the corpus. But `a0 >> 7` is
just a *value* as far as the surrounding algebra is concerned. Replacing it with
a fresh variable leaves pure linear MBA, which GAMBA simplifies happily, and the
atom is substituted back afterwards.

This is sound in one direction: the simplifier cannot exploit the atom's
internals, so a result is correct but possibly not maximally simplified. It also
generalises -- any unsupported operator becomes an atom, so this does not need
revisiting when the next one turns up.
"""
import re

# Precedence: tokens that bind TIGHTER than >> and so belong to its operands.
TIGHTER = set('+-*/%~')
TOKEN = re.compile(r'\s*(>>|<<|[A-Za-z_]\w*|0x[0-9a-fA-F]+|\d+|[()~&|^+\-*/%!]|\S)')


def abstract(expr, unsupported=('>>',)):
    """Return (rewritten_expr, {atom_name: original_text})."""
    mapping = {}
    n = 0

    # `&v0` is the ADDRESS of a stack local -- an opaque runtime value, not an
    # operator and not an unresolved temporary. It appears throughout real
    # decompiled code (vgk's prologue computes __security_cookie ^ rsp, which
    # renders as `47936899621426 ^ &v0`). Abstracting it lets the surrounding
    # arithmetic simplify normally.
    # re.sub callback: one atom per distinct address-of text
    def _addr_atom(m):
        nonlocal n
        text = m.group(0)
        name = None
        for k, v in mapping.items():
            if v == text:
                name = k
                break
        if name is None:
            name = f'p{n}'
            n += 1
            mapping[name] = text
        return name

    expr = re.sub(r'&\s*[A-Za-z_]\w*', _addr_atom, expr)
    changed = True
    while changed:
        changed = False

        # tokenize: (text, start, end) per token
        toks = []
        i = 0
        while i < len(expr):
            m = TOKEN.match(expr, i)
            if not m:
                break
            toks.append((m.group(1), m.start(1), m.end(1)))
            i = m.end()

        for k, (t, _, _) in enumerate(toks):
            if t not in unsupported:
                continue
            # token range of the `A op B` expression around operator toks[k]:
            # widen left and right to the nearest lower-precedence operator,
            # comma or unbalanced parenthesis
            lo = k - 1
            depth = 0
            while lo >= 0:
                tl = toks[lo][0]
                if tl == ')':
                    depth += 1
                elif tl == '(':
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0 and (tl in ('&', '|', '^', '>>', '<<') or tl == ','):
                    break
                lo -= 1
            lo += 1
            hi = k + 1
            depth = 0
            while hi < len(toks):
                th = toks[hi][0]
                if th == '(':
                    depth += 1
                elif th == ')':
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0 and (th in ('&', '|', '^', '>>', '<<') or th == ','):
                    break
                hi += 1
            hi = hi - 1

            text = expr[toks[lo][1]:toks[hi][2]]
            name = None
            for k2, v in mapping.items():
                if v == text:
                    name = k2
                    break
            if name is None:
                name = f's{n}'
                n += 1
                mapping[name] = text
            expr = expr[:toks[lo][1]] + name + expr[toks[hi][2]:]
            changed = True
            break
    return expr, mapping


def concretize(expr, mapping):
    """Substitute atoms back, parenthesised so precedence is preserved."""
    # longest names first, so `s1` does not match inside `s10`
    items = list(mapping.items())
    items.sort(key=lambda kv: -len(kv[0]))
    for name, text in items:
        expr = re.sub(rf'\b{name}\b', f'({text})', expr)
    return expr
