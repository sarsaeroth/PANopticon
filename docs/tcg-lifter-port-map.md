---
date: 2026-08-21
status: working notes
issue: pan-ty7.7
---

# Porting the TCG→LLVM lifter: what actually changed

`panda/llvm/tcg-llvm.cpp` is 1,628 lines against QEMU 2.9's TCG and LLVM 14.
Target is QEMU 10.2 and LLVM 21. This is the map; without it the job looks like
"rewrite 1,600 lines", and it is not.

## Opcode set: 112 of 134 need no thought

Comparing `tcg/tcg-opc.h` between the trees:

| | count | what to do |
|---|---|---|
| identical name | 14 | nothing — `br`, `call`, `mb`, `exit_tb`, `goto_tb`, `set_label`, `insn_start`, `discard`, the cross-width `ext*_i32_i64` family, `brcond2_i32`, `setcond2_i32` |
| **type-unified** | 98 | drop the `_i32`/`_i64` suffix, read the width from `TCGOP_TYPE(op)` |
| no direct equivalent | 22 | see below |

The type unification is the single largest change. QEMU 10.x collapsed
`add_i32`/`add_i64` into one `add` carrying its type as a parameter, so the
lifter's switch — currently keyed on suffixed opcodes — becomes a switch on the
unified opcode plus a width lookup. Mechanical, but it touches every arm.

## The 22, and why most of them are free

| 2.9 | 10.2 | seen by the lifter? |
|---|---|---|
| `ext8s_*`, `ext16s_*`, `ext32s_i64` | `sextract` with (0, 8/16/32) | **no** |
| `ext8u_*`, `ext16u_*`, `ext32u_i64` | `extract` | **no** |
| `movi_*` | `mov` from a `tcg_constant_*` temp | **no** |
| `div_*` | `divs` | yes, rename |
| `div2_*` | `divs2` | yes, rename |
| `rem_*` | `rems` | yes, rename |
| `add2_*` | `addco` + `addci` (carry chain) | yes, restructure |
| `sub2_*` | `subbo` + `subbi` | yes, restructure |

`tcg_gen_ext8s_i32` is now a frontend helper that emits `sextract_i32(ret, arg,
0, 8)`, and `tcg_gen_movi_i32` emits `mov` from `tcg_constant_i32`. Neither
opcode reaches the op stream, so twelve of the twenty-two need no lifter code at
all. Three are renames. Only the two carry-chain pairs need real thought, and
they are a narrowing rather than a widening: `add2` split into an
output-carry/input-carry pair.

## Structural changes that are not opcodes

**Op iteration.** 2.9 walks an index array:

```c
for (int i = s->gen_op_buf[0].next; i != 0; i = op->next) {
    op   = &s->gen_op_buf[i];
    args = &s->gen_opparam_buf[op->args];
```

10.2 uses an intrusive list with inline arguments — `QTAILQ_FOREACH(op, &s->ops,
link)` and `op->args[]` as a flexible array member. `gen_opparam_buf` is gone.

**Constants.** `TEMP_CONST` did not exist in 2.9; constants arrived through
`movi`. The lifter's `getValue`/`setValue` work off temp indices and must now
recognise a constant temp and materialise an LLVM constant instead of loading
from a slot. This is the change most likely to produce silently wrong lifted IR
rather than a compile error, so it wants a test that reads back constants.

**New opcodes with no 2.9 ancestor** that can appear in a normal x86 block:
`goto_ptr`, `qemu_ld`/`qemu_st` (replacing the `_i32`/`_i64` pair) plus
`qemu_ld2`/`qemu_st2` for 128-bit, `plugin_cb` and `plugin_mem_cb`, the carry
ops, `negsetcond`, `extract2`. The vector family (`*_vec`, ~40 opcodes) does not
appear unless the target emits it; x86 TCG does for SSE, so they need at least a
diagnostic rather than silent mis-lifting.

## LLVM 14 → 21

Separate axis, and the reason `pan-ty7.6` stopped being deferred:

- **Opaque pointers.** `PointerType::getUnqual(T)` still exists but pointee
  types are gone; every `CreateLoad`/`CreateGEP`/`CreateStore` that inferred its
  type from a typed pointer must be given the type explicitly. The lifter's
  `getPtrForValue`, `getEnvOffsetPtr` and `createLoad` are all in this path.
- **ORC.** The lifter uses `orc::MaterializationResponsibility` and a custom
  layer; ORC's API moved repeatedly between 14 and 21.
- `StructType::getTypeByName(*m_context, name)` and the legacy
  `FunctionPassManager` (`m_functionPassManager->run`) — the legacy PM is gone
  in favour of the new pass manager.

LLVM is not installed system-wide here. `vendor/llvm-21` is an unpacked
`llvm-21-dev` (no root required: `apt-get download` + `dpkg-deb -x`), and
`llvm-config` in it reports the relocated prefix correctly.

## Measured coverage: 42 opcodes, not 128

The opcode list says 128. What an x86 guest actually emits, measured by walking
the real op stream (`panda/plugins/llvmstat`, `generate_llvm` on, TCG still
executing):

| workload | blocks | ops | distinct opcodes | max ops/block | const-temp refs |
|---|---|---|---|---|---|
| `tools/svmtest` | 3,500 | 101,828 | 41 | 158 | 752 |
| SeaBIOS boot | 6,100 | 182,889 | 42 | 291 | 1,321 |

Both runs are dominated by a short head: `extract`, `add`, `insn_start`, `mov`,
`exit_tb`, `st8`, `discard`, `brcond`, `set_label`, `ld`, `qemu_st`, `goto_tb`,
`qemu_ld` account for the overwhelming majority. The tail is single-digit
counts of `andc`, `clz`, `rotl`, `muls2`, `extract2`.

Three things this settles that the opcode list could not:

- **Type unification is real and pervasive.** Nearly every arithmetic opcode
  reports both `i32` and `i64` in the same run, so reading `TCGOP_TYPE` is not
  an edge case to handle later; it is the common path.
- **`TEMP_CONST` is load-bearing** -- 752 and 1,321 references. Constants
  really do arrive as temps now, and a lifter that ignores the kind would
  silently mis-lift roughly one operand in eighty.
- **Vector ops do occur**: `st_vec` at `v128` appeared in the SVM run. Rare,
  but present, so the switch needs a hard failure on unhandled vector opcodes
  rather than a default that drops them.

`RESULT PASS` still holds on `tools/svmtest` with lifting enabled, so the
traversal does not perturb execution.

## Order of attack

1. Op iteration and the type-unified switch — gets the file compiling against
   10.2's TCG with LLVM stubbed.
2. Constants (`TEMP_CONST`), because wrong here is silent.
3. LLVM 21 API.
4. New opcodes, with a hard failure on anything unrecognised rather than a
   default that silently drops an operation.
