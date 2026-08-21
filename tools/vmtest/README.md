# vmtest — a virtualised program with known ground truth

Built for the Phase 0 question in `docs/build-order.md`: **does taint answer
devirtualisation questions better than the cheap alternatives?** That is only
checkable against a target whose answers we already know, which is why the first
one is written rather than found.

All three variants compute the same value, `result=0x59d4c3ff`, so a wrong
devirtualisation produces a wrong number rather than a plausible-looking one.

## Ground truth

| | |
|---|---|
| virtual PC | `vpc` in `run()` — the value indexing `prog[]` |
| bytecode | `prog[]`, the argument to `run()`; this is what gets tainted |
| virtual registers | `vreg[8]` |
| handlers | `OP_HALT/LDI/MOV/ADD/MUL/XOR/JNZ/DEC/OUT/NOP` |
| payload | `r0=7, r1=5, r2=10; do { r0 = r0*r1 ^ r2; out r0; r2-- } while (r2)` |

## Variants

| binary | dispatch | vPC representation |
|---|---|---|
| `vm_switch` | `switch`, compiled to a jump table | plain register (`%rbx`) |
| `vm_indirect` | computed goto | plain register (`%rbx`) |
| `vm_hard` | jump table, inlined and stripped | obfuscated in memory, decoded per fetch |

## Baseline: what structural analysis alone already finds

Measured, before any taint has been run. This matters because it sets the bar
taint has to clear, and it turned out to be higher than expected.

**The dispatcher is found trivially, in every variant.** Counting inbound jump
targets inside `run()`, the dispatch hub dominates:

| binary | hub in-degree | next highest |
|---|---:|---:|
| `vm_switch` | 9 | 2 |
| `vm_indirect` | 9 | 3 |
| `vm_hard` | 10 | 2 |

That is PLAN.md's `vmp_dispatcher_detect` heuristic working with no dataflow at
all, and it is robust to obfuscating the vPC. **Taint should not be credited
for finding the dispatcher.**

**The vPC is also found structurally — in the easy variants.** In `vm_switch`
and `vm_indirect` it is `%rbx`, identifiable by a mechanical rule: the register
that indexes the memory operand feeding the dispatch, is bounds-checked against
the length, and is advanced by different constants in different handlers.

```
movzbl 0x0(%rbp,%rbx,1),%eax     ; op = prog[vpc]
movslq (%r12,%rax,4),%rax
notrack jmp *%rax                 ; dispatch
```

**`vm_hard` is where that rule breaks.** The counter is held obfuscated in a
stack slot and decoded on every fetch, so there is no induction variable to
find:

```
mov    -0x2c(%rsp),%eax
xor    $0x5bf03a91,%eax
lea    -0x1234(%rax),%edx
cmpb   $0x9,(%rdi,%rdx,1)          ; bounds check on the decoded value
```

A weaker structural signal survives — "a value XOR'd with a constant and then
used as an index" is still a pattern — and a real protector would bury even that
under mixed boolean-arithmetic. But the simple rule fails here, which is the
point: the comparison is only meaningful against a target that defeats the
cheap method.

## Second target: Tigress

`payload.c` is the same computation written plainly, virtualised by Tigress 3.0
(`--Transform=Virtualize --Functions=compute`). It produces the same
`0x59d4c3ff`, so the whole set cross-checks: if the hand-written bytecode did
not mean what we thought, the numbers would disagree.

Tigress's VM is structurally **more realistic** than the hand-rolled one, which
is why it is worth having:

| | hand-rolled `vm_*` | Tigress |
|---|---|---|
| vPC | integer index into an array | `unsigned char *` **pointer**, `++`-advanced |
| machine | register (`vreg[8]`) | **stack** (`STA_0`, `STA_1`) — as VMProtect is |
| bounds | `vpc < len` check | `while (1)`, no bound |

Ground truth from the generated source: vPC is `_1_compute_$pc[0]`, stack
pointer `_1_compute_$sp[0]`, locals `_1_compute_$locals[16]`, handlers named by
operation.

Two practical notes. Tigress 3.0's CIL frontend cannot parse modern glibc
headers — it trips over `__attribute__((__malloc__(fclose,1)))` in `stdio.h` —
so `payload.c` declares `printf` by hand and includes nothing. And the binaries
were checked for constant folding: `compute()` takes no input and returns a
constant, so GCC could legitimately have evaluated the whole interpreter at
compile time and produced a right answer that proves nothing. It did not —
there is no `0x59d4c3ff` immediate in the binary and `compute()` retains 115
instructions with a live `notrack jmp *%rsi`.

### The baseline holds against Tigress too

| target | hub in-degree | next | vPC found structurally? |
|---|---:|---:|---|
| `vm_switch` | 9 | 2 | yes — `%rbx` |
| `vm_indirect` | 9 | 3 | yes — `%rbx` |
| `vm_hard` | 10 | 2 | **no** — obfuscated in a stack slot |
| `payload_virt` (Tigress) | 13 | 4 | yes — `%rdx`, advanced by `$0x1` ×8 and `$0x5` ×4 |

So against *undefended* virtualisation — including a real obfuscator's default
output — structural analysis finds the dispatcher and the vPC. The
"incremented by different constants in different handlers" signature survives
the switch from an index to a pointer.

**This is the central Phase 0 finding so far, and it is unfavourable to the
premise.** Taint has to beat this, not merely reproduce it.

Caveat worth keeping: this is Tigress 3.0 `Virtualize` at defaults, with no
hardening options applied, and real VMProtect adds MBA-obfuscated handlers,
encrypted bytecode and a rotating vPC. `vm_hard` is currently the only target
where the structural rule actually fails.

## What taint has to demonstrate

Given the baseline above, finding the dispatcher proves nothing. To justify the
substrate move, taint should:

1. **Identify the vPC in `vm_hard`**, where the structural rule fails.
2. **Cluster handlers by the virtual registers they read and write** — a
   dataflow question with no structural analogue, and the one that scales to
   real targets.
3. Do both without being told the answer.

## Caveat on the baseline

The structural results above were obtained by reading disassembly *knowing the
answer*. The rules used are mechanical and would automate, but an unaided
heuristic run blind is not the same thing. Treat the baseline as "what a
competent structural tool would plausibly achieve", not as a measured tool
result — and if taint is close to it, build the automated version before
concluding either way.

## Build

```
make            # vm_switch, vm_indirect, vm_hard
./vm_hard       # result=0x59d4c3ff
```

Easy variants are `-O1 -fno-inline -g` deliberately, to stay legible. `vm_hard`
is `-O2`, inlined and stripped, so the vPC codec does not appear as a
conveniently-named call.
