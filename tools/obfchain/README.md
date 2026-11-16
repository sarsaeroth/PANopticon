# The build chain, and the loop that closes around it

Vanguard's binaries are not what its compiler emitted. Between the C and the
shipped `.sys` there is at least one stage we do not have: a post-compilation
pass that synthesises constants at runtime, splices overlapping instructions
into live code paths, and encrypts `.text` so nothing is readable at rest.
We inferred that stage from the artefacts it leaves. We cannot read it.

That is a problem for every tool we point at Vanguard, because none of them can
be checked. A decompiler that returns plausible C and a decompiler that returns
correct C look identical when there is no source to compare against. A carve
that recovers the real image and one that recovers convincing garbage produce
the same kind of output. Every measurement we take against the real target is
unfalsifiable.

So we build a target that is wrong in the same ways and whose answers we know.

    targets.c ──tigress──> obf C ──gcc -S──> asm ──asmobf──> obf asm ──as──> .o
                                                                            │
                                                        ld --wrap ──────────┘
                                                             │
                                                        pklink (encrypt in place)
                                                             │
        ┌────────────────────────────────────────────────────┘
        │
        └──carve──> bytes ──carve2obj──> .o ──angr──> C ──ccprep+gcc──> .o ──run

The forward path builds something with Vanguard's properties. The backward path
is our actual toolchain, run against it. Because we compiled the input, every
stage has a ground truth, and a tool can be caught being wrong.

## The pieces

| | |
|---|---|
| `asmobf.py` | post-compilation obfuscator: constants routed through `.data` so they cannot be locally folded, and `jmp +2` carriers spliced into live paths where the CFG must walk them |
| `tigress_stage.sh` | source-level obfuscation: the first stage of the chain, run before the compiler sees the program |
| `pklink.py` | post-link packer: encrypts a function in the finished image and emits the `--wrap` stub that decrypts it, in place, on first call |
| `packer.py` | the earlier relocating model — lifts a function out of an object and unpacks it elsewhere. Superseded (see below), kept because its failures are the argument for the current design |
| `carve2obj.py` | rebuilds a relinkable object from carved memory: resolves every RIP-relative reference against the live process and re-emits real relocations |
| `carve_check.py` | scores a carve against the packer's manifest |
| `e2e.py` | runs the whole loop and gates every stage on behaviour |

## Running it

    tools/decomp/.venv/bin/python tools/obfchain/e2e.py --func t_arith --argc 2

## Why every gate is behavioural

The first version of `e2e.py` checked that carved bytes matched the packer's
recorded sha256. That check passed for a chain that was completely broken: the
packer was copying code without applying relocations, so every RIP-relative
operand in the unpacked function still held its object-file displacement and
the program computed garbage. Both sides of the comparison were wrong in the
same way, so the comparison held.

Byte-identity is not correctness. Each stage here instead links its candidate
beside the clean build under a renamed symbol and compares results over
thousands of random inputs, so a stage can only pass by being right. The same
script also once reported PASS on `2000/2000 mismatches`, because `"0/2000"` is
a substring of `"2000/2000"` — the failure was in the checker, not the chain.

This is the project's recurring lesson and it keeps arriving in new clothes: a
check that cannot fail is worse than no check, because it is trusted.

## Why the packer decrypts in place

The first design lifted a function out of an object file and decrypted it into a
fresh anonymous page. That works for small self-contained functions and then
fails three ways, each of which took a crash to find:

* RIP-relative operands still held **object-file displacements**, so the
  unpacked code read its own instruction stream. It did not crash. It returned
  numbers, and the byte-level carve check passed.
* A PC32 fixup reaches ±2GB. An **import in libc** is nowhere near an anonymous
  mapping, so calls to imports needed a thunk table — which is exactly why real
  packed binaries carry an import table that does not match the PE header's.
* A **switch table**'s entries are assembly-time offsets from the table to
  labels inside the function. Nothing relocates them, because nothing has to.
  Move the function and every entry points at where it used to be. Tigress's
  virtualiser emits precisely this, and the unpacked code jumped into the zeroed
  original body.

A real packer has none of these problems, because a real packer does not move
code. It runs after the linker, encrypts bytes that already have every
relocation applied, and decrypts them back to the address they were linked for.
`pklink.py` does that, and all three classes of problem disappear at once.

Getting this wrong first was worth it: the failures are a compact account of why
packed binaries are shaped the way they are, and they were only visible because
every stage is checked against a known answer.

## What the twin models, and what it does not

Modelled: source-level obfuscation, a post-compilation assembly stage, constant
synthesis through memory, overlapping instructions on live paths, encryption at
rest, and lazy in-place decryption at the linked address.

Not modelled: PE structure and custom sections, kernel mode, and scale — these functions are tens of bytes where vgk's blocks
run to thousands of instructions. Results here bound our tools' behaviour on
small, well-formed x86-64; they do not yet transfer to vgk by themselves.
