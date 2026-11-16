# From a pile of decompiled functions to a source tree that builds

`targets/vanguard/docs/decomp-output/` holds 612,285 decompiled Vanguard functions. That is not
source code, and the gap is not "decompile harder" — it is everything a program
has that a function does not:

| missing | in the vgtray corpus |
|---|---|
| declarations | 59,369 calls to siblings, no prototype in scope |
| data | 20,030 references to globals named by absolute address |
| imports | Win32 calls the decompiler names but never declares |
| lifter helpers | `AddV`, `ShlNV`, `CONCAT`, `PermV`, `__ROR__`, … |
| a build system | nothing says how any of it fits together |

These tools generate all five and build the result.

    mktree.py   <corpus> <pe>   -o <tree>          declarations, globals, the image
    mkbuild.py  <corpus> <tree> -j N [--target pe] units, compile, link, Makefile
    closure.py  <tree>                             which functions are entirely recovered
    diffcheck.py <pe> <lib> <tu>                   does it compute what the binary does
    build_all.sh                                   every binary at once

## Putting the parameters back

angr declares almost every function `(void)` and then reads the argument
registers as uninitialised locals — but it annotates each local with the register
it came from:

    int sub_140001820(void) {
        long long v1;  // rcx
        long long v2;  // rdx
        ...
        sub_140001820(v1, v2, v3, v4);     // passes four values it never set

Under the Windows x64 convention, a local tagged `// rcx` that the body never
assigns *is* the incoming first argument. `mkbuild.py` promotes them:
**6,473 of 10,102 vgtray functions** get their arguments back, and the set usable
for behavioural comparison goes from 19 to 298.

## Repairing output that is not C

Three of the largest compile failures are not decompilation failures — they are
the emitter producing text C cannot parse:

| | vgtray functions | |
|---|---|---|
| `goto LABEL_0x…` with no such label | 891 | branch to a block the CFG never emitted |
| `a CONCAT b` | 319 | bit concatenation as an infix pseudo-operator |
| `/* unsupported instruction */ = x;` | 571 | a comment where an expression belongs |

Each is repaired into valid C, and **none is given semantics**: the synthesised
label calls `__vg_cfg_incomplete()`, `__vg_concat` is left undefined (operand
widths are not recoverable — `hi CONCAT lo` differs for 32-bit and 8-bit halves),
and the unlifted-instruction sink lives in `outside.c` among values that were
never in the binary. All three route through the generated stubs, and
`closure.py` marks any function whose source mentions one as compromised.

Coverage rises; trust does not.

## Closing CFG gaps without inflating the numbers

The biggest single compile failure is `label 'LABEL_0x…' used but not defined` —
angr recovers a branch to a block it never emits. Synthesising the missing label
fixes 891 vgtray functions, and that is exactly the sort of fix that turns a
coverage number into fiction.

So each synthesised target calls `__vg_cfg_incomplete()`, and `closure.py` marks
any function whose source mentions it as compromised:

    compiles      5,937 (58.8%)  ->  6,426 (63.6%)
    trustworthy     967          ->    967

489 more functions build; none of them became eligible for a behavioural claim.
On `vgk`, where `.grfn1` is control-flow-flattened and unrecovered branch targets
are far more common, the same change moves compile coverage from 33.5% to 55.2%.

**The first version of the guard did not hold.** The marker was supposed to
survive as an undefined symbol. For three functions it did not — a synthesised
`goto` sat behind `((v4 ^ 164) & 156) < 0`, which gcc proves false and folds
away, deleting the marker with it. Those functions came back "trustworthy" while
their source still referenced a block we never recovered. The check now reads the
source, because trust is a property of the recovered code, not of what a
particular compiler managed to eliminate.

**A second measurement bug, found the same way.** `closure.py` reads `obj/`, and
`mkbuild.py` did not clear it between runs, so a unit that compiled in an earlier
build and fails now left its object behind — the analysis described a build that
no longer existed, reporting 6,582 compiled functions against mkbuild's 6,475.
`obj/` and `tu/` are now wiped at the start of every build.

## Emitting the format it read

`--target pe` cross-compiles with mingw:

    PE32+ executable for MS Windows (DLL), x86-64, 19 sections
    11,660,056 bytes, 7,623 recovered functions exported
    imports KERNEL32.dll, msvcrt.dll, USER32.dll, WS2_32.dll

Not cosmetic: the recovered parameters come from the Win64 convention, and a
mingw build passes them in exactly those registers, so the rebuilt function has
the same interface as the original in the same container format. It also removes
63 stubs — `GetLastError`, `EnterCriticalSection`, `WSACreateEvent` and others
link to the real Windows API instead of something we invented.

## Coverage

A binary's plaintext code is spread across several corpora — the original
`.text` where it survives, plus the protector's own sections — so a tree is
built from all of that binary's corpora at once (`build_all.sh`).

All figures from one clean rebuild. Bracketed values are what the same corpora
gave before parameter recovery, CFG-gap closing and the non-C repairs.

| binary | functions | compile | linked artifact | image |
|---|---|---|---|---|
| vgtray.exe | 10,102 | 6,478 (64.1%) *(58.5%)* | 11.0 MB, 8,246 exported | at 0x140000000 |
| vgk.sys | 17,999 | 10,224 (56.8%) *(33.5%)* | 75.8 MB, 11,973 exported | at preferred base |
| vgc.exe | 36,076 | 23,990 (66.5%) *(37.3%)* | 101.4 MB, 26,961 exported | at preferred base |
| vgm.exe | 43,394 | 28,347 (65.3%) *(35.4%)* | 38.4 MB, 31,270 exported | at preferred base |
| **total** | **107,571** | **69,039 (64.2%)** *(37.9%)* | all four `dlopen()` | |

Parameters recovered for **47,967** functions angr had declared `(void)`.

The gain is largest on `vgk` and `vgc`, whose code is the control-flow-flattened
`.grfn1` material — exactly where angr leaves the most branch targets unrecovered.

`vgk` compiles at roughly half `vgtray`'s rate, which is the expected shape:
`vgtray` is ordinary compiler output, while most of `vgk`'s code comes from
`.grfn1` and `.riot1` — MBA-expanded, control-flow-flattened, and much harder to
recover.

Both link with `--no-undefined` and `dlopen()`. **Every section of the real
driver is mapped byte-for-byte:**

    .text _ENTROPY .rdata .data .pdata .NT .edata INIT
    .stub0 .riot2 .rsrc .grfn1 .riot0 .riot1 .reloc     16/16 sections OK

`vgc` and `vgm` cover only the protector's own plaintext sections — `.grfn1`,
`.riot0`, `.riot1`. Their original `.text`, `.rdata`, `.data` and `.pdata` are
encrypted at rest, so no amount of static work reaches the program itself; that
needs a carve.

## Result on vgtray.exe

`vgtray.exe` is the right first target: same codebase and toolchain as `vgc`
and `vgm`, but it ships with **no protector sections at all**, so it is real
Vanguard code that is merely compiled, not obfuscated.

    10,102 decompiled functions
     5,910 compile                                   (58.5%)
     1,634 globals resolved inside the mapped image
     1,761 symbols supplied by generated stubs
       ->  libvgtray.so, 10,565,264 bytes, 7,671 exported functions
       ->  links with --no-undefined, and dlopen()s

`make` rebuilds it from the emitted tree with no generator in the loop.

## Why the binary is part of the source

Decompiled code names globals by absolute address — `g_140004000` — and also
indexes *between* them, walking the image with `(&g_140000000)[i]`. Those
addresses only mean anything relative to each other, so declaring them as loose
variables compiles and is then wrong.

The image is therefore emitted as one VA-mapped array initialised from the PE's
own section contents, and every `g_<addr>` names a byte inside it. Pointer
arithmetic between globals then means what it meant in the original. The loaded
library reports `__vg_image[0..3] = 4d 5a 90 00` — the real MZ header, at the
right offset.

## What the corpus cannot do, and why it matters

Three failures here are properties of decompiled output, not of this tooling:

**Recovered types do not compose.** angr names aggregates per function and
numbers them per function, so `struct_0` is a different type in every file — in
this corpus one is `{long long; pad[4]; unsigned}` and another is
`{pad[832]; int}`. No cross-file declaration can name either.

**The corpus disagrees with itself about its own globals.** `g_0` is declared
`unsigned long` in 1,376 files and `unsigned long long` in 187 others. Same
name, one program; they cannot all be right. The tree owns the name instead.

**Some output is not C.** `__unsupported_jumpkind_Ijk_InvalICache()` is emitted
with no terminating semicolon.

## Which functions are entirely recovered code?

`closure.py` propagates taint along the call graph. A function is compromised if
it — or anything it can reach — touches a generated stub, a global defined empty
because its address fell outside the image, a function that never compiled, or a
repaired construct (a synthesised label, `__vg_concat`, an unlifted-instruction
sink). It is also excluded if its address is demonstrably *interior* — see below.

    vgtray   895 / 6,478   13.8%     (interior addresses excluded)
    vgk    1,133 / 10,224  11.1%     (cannot exclude: .pdata encrypted)
    vgc    2,975 / 23,990  12.4%     (cannot exclude: .pdata encrypted)
    vgm    3,203 / 28,347  11.3%     (cannot exclude: .pdata encrypted)

Only `vgtray` can have interior addresses filtered out, because it is the only
binary that ships `.pdata` in the clear. The other three counts carry an
unquantified interior fraction.

## Telling a function from an address inside one

Two signals, and the test is a conjunction because each is wrong alone:

* **absent from `.pdata`** — too aggressive by itself. x64 requires an entry only
  for *non-leaf* functions. Filtering on absence alone removed 625 units from
  vgtray's trusted set, of which 99.7% made no calls and only 10.1% showed the
  register signal — less than the 23.0% baseline among confirmed entries. They
  were leaf functions.
* **reads a callee-saved register it never writes** (`rbx/rbp/rsi/rdi/r12-r15`) —
  no caller sets those, so a real entry cannot. Too weak alone: 23.0% of
  *confirmed* `.pdata` entries trip it, because angr often misses the prologue
  that saved the register.

Requiring both keeps leaf functions and still excludes interior addresses.

## Does it compute what the binary computes?

`diffcheck.py` runs the original inside the real PE via angr and the rebuilt
function natively, same arguments, and compares. On `vgtray`, over 219
trustworthy candidates:

    compared 117   agree 60 (51.3%)   of which output varied with input: 5
                   disagree 57
    did not terminate 118              angr reached no return 63

The agreement rate is *lower* than before parameter recovery (65.3%) because the
test got stronger, not because the code got worse: functions now actually receive
inputs, so incorrect recovery has somewhere to show itself.

**Pointers must be normalised or the check lies.** A function returning
`&g_1403e3c50` returns `0x1403e3c50` in the original and an address inside our
mapped image in the rebuild — the same answer in two address spaces. Comparing
raw reported four disagreements that were pure harness artefact; reducing both
to an image offset moved agreement from 50.0% to 65.3%.

**35% of runnable recovered functions never return.** A loop that lost its exit
condition is an infinite loop, and it fails expensively — the first checker hung
ten minutes on one, looking exactly like slow symbolic execution. Native calls
run in a child process with a timeout.

**Five discriminating agreements** is still the number to grow. It is 2.5x what
it was before parameter recovery, and it is five functions, not a program.

## What this is not

It **builds, links, and loads. It mostly does not run.**

The stubs are shape-correct and semantics-free — they close the link and
enumerate the dependency surface, and they compute nothing. 62% of the functions
across the four binaries are absent, and only 12 have been behaviourally
compared at all. The behavioural claim above covers twelve functions, not a program.

What it does establish: the pipeline from decompiled corpus to linked artifact
is complete and reproducible, and the remaining distance to a working program is
now a specific list of defects rather than an unknown.
