"""
Compositional simplification: simplify temporaries bottom-up.

Textual inlining is exponential. If v2 mentions v1 twice and v3 mentions v2
twice, substituting produces 2^n growth -- 8 source operations became a
7,306-character expression, and GAMBA fell over on it.

Simplifying each temporary *before* substituting it keeps every call small and
the growth linear. This is sound because each temporary is a single assignment:
replacing it with an equivalent expression cannot change the program's meaning.
"""
import os
import re
import resource
import subprocess
import sys

GAMBA = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))), 'vendor/gamba/src/simplify_general.py')
CONTROL = re.compile(r'\b(if|else|while|for|goto|switch|do)\b')

# GAMBA's memory grows superlinearly with expression size: 8 source operations
# peaked at 143 MB, 32 operations blew past 6 GB and was OOM-killed. Uncapped
# that reaches the WSL ceiling and Windows kills the whole VM. So the subprocess
# gets its own address-space limit and a size guard, and exceeding either is
# reported as "not simplified" rather than taken out on the machine.
MEM_LIMIT_BYTES = 2 * 1024 ** 3
MAX_INPUT_CHARS = 200_000


def _limit():
    resource.setrlimit(resource.RLIMIT_AS,
                       (MEM_LIMIT_BYTES, MEM_LIMIT_BYTES))


def gamba(expr, timeout=600):
    # Via stdin, not argv: expressions grow past ARG_MAX (~128 KB) and argv
    # fails with "Argument list too long". GAMBA reads stdin when given no
    # positional expression.
    if len(expr) > MAX_INPUT_CHARS:
        return None
    try:
        r = subprocess.run([sys.executable, GAMBA, '-b', '64'],
                           input=expr + '\n',
                           capture_output=True, text=True, timeout=timeout,
                           cwd=os.path.dirname(os.path.dirname(GAMBA)),
                           preexec_fn=_limit)
    except (subprocess.TimeoutExpired, MemoryError, OSError):
        return None
    if r.returncode != 0:
        return None
    for line in r.stdout.splitlines():
        if 'simplified to' in line:
            got = line.split('simplified to', 1)[1].strip()
            return got or None
    return None


def statements(c_text):
    """(assignments, return_expr) from a straight-line decompiled body."""
    body = c_text[c_text.index('{') + 1:c_text.rindex('}')]
    body = re.sub(r'//[^\n]*', '', body)
    if CONTROL.search(body):
        raise RuntimeError('control flow')
    assigns = []
    ret = None
    for stmt in body.split(';'):
        s = ' '.join(stmt.split())
        if not s:
            continue
        m = re.match(r'^return\s+(.*)$', s)
        if m:
            ret = m.group(1)
            continue
        m = re.match(r'^(?:[\w\s*]*?\b)?(v\d+)\s*=\s*(.*)$', s)
        if m:
            assigns.append((m.group(1), m.group(2)))
    if ret is None:
        raise RuntimeError('no return')
    return assigns, ret


def simplify_program(c_text, prep, atoms_abstract, atoms_concretize):
    """Simplify each assignment IN PLACE, keeping temporaries as variables.

    Substituting simplified temporaries into later statements is still
    exponential: GAMBA only took g_8 from 731 to 618 characters, so the pieces
    never get small enough for inlining to stay bounded, and the sweep's own
    process reached 8.4 GB on 32 operations.

    Leaving v1, v2, ... as free variables removes the blowup entirely -- each
    call sees one statement, and the result is a straight-line program rather
    than one enormous expression. That is also closer to readable source, which
    is what we actually want out of a decompiler.
    """
    assigns, ret = statements(c_text)
    prog = []
    stats = {'calls': 0, 'max_in': 0, 'max_out': 0, 'unsimplified': 0}

    for name, val in assigns + [(None, ret)]:
        e = prep(val)
        ae, am = atoms_abstract(e)
        stats['max_in'] = max(stats['max_in'], len(ae))
        out = gamba(ae)
        stats['calls'] += 1
        if out is None:
            simplified = e
            stats['unsimplified'] += 1
        else:
            simplified = atoms_concretize(out, am)
        stats['max_out'] = max(stats['max_out'], len(simplified))
        prog.append((name, simplified))
    return prog, stats


def evaluate(prog, env):
    """Run the straight-line program. Linear in its length, unlike inlining.

    Failures name the offending statement: a bare SyntaxError from a program of
    895 statements says nothing, and cost two 385-second runs to localise.
    """
    M = (1 << 64) - 1
    local = dict(env)
    local['__builtins__'] = {}
    for i, (name, expr) in enumerate(prog):
        try:
            v = eval(expr, local) & M
        except Exception as ex:
            raise RuntimeError(
                f'stmt {i} ({name or "<return>"}): {type(ex).__name__}: {ex}'
                f' || {expr[:160]}') from None
        if name is None:
            return v
        local[name] = v
    raise RuntimeError('program has no return')


def save_program(prog, path):
    """Persist the recovered program so debugging costs nothing to repeat."""
    with open(path, 'w') as f:
        for name, expr in prog:
            f.write(f'{name or "return"} = {expr}\n')
