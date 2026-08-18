---
date: 2026-08-17
target: full corpus (vgc.exe.old / 1.18.2 / 1.18.5)
status: strong-evidence
---

# What protects vgk.sys

Static-only determination, no execution, from `tools/pe_triage.py` and
`tools/pe_disasm.py`. Conclusion: **the body is not bytecode-virtualized.** It is
MBA-obfuscated native x86-64. This contradicts the working assumption in
`vanguard/vault/index.md` ("VMProtected (body)") and changes what Phase 2 and
Track B should build.

## Image layout (2026-08-04, 68.5 MB)

| Section | vsize | flags | H | Role |
|---|---:|---|---:|---|
| `.text` | 995,429 | r-x | 7.39 | anti-analysis module (see below) |
| `.grfn1` | 62,576,664 | r-x | 6.07 | the protected body — 91% of the image |
| `.riot1` | 6,688,768 | r-x | 6.45 | loader/runtime; **holds the entry point** |
| `.riot0` | 499,712 | rw- | 5.88 | descriptor table target |
| `.stub0` | 258,804 | r-x | 6.70 | structured records, does not decode as code |
| `.riot2` | 1,264 | r-- | 0.00 | all zero |
| `_ENTROPY` | 64 | r-x | 0.00 | all zero — a named marker |

No `.vmp*`, `.themida`, `.enigma`, or other stock-protector section names. The
naming is bespoke.

## The entry stub is clean

`AddressOfEntryPoint` is `0x3dea13c`, inside `.riot1` — not `.text`. It is
compact, unobfuscated native code:

```
push rbx/rcx/rdx/r8/r9 ; sub rsp,0x20
lea  rbx, [rip - 0x8e]          ; descriptor sits immediately before the stub
mov  r8, rbx ; call 0x143de1e27 ; add rsp,0x20 ; pop ...
test eax, eax        ; je  done
cmp  eax, 0xd4494e49 ; je  done  ; sentinel status value
movsxd rax, [rbx+0x28]          ; +0x28 = signed delta to a table in .riot0
lea  rax, [rax + rbx]
mov  rax, [rax + 0x10]
mov  ebx, [rbx+0x5c]            ; +0x5c = offset added to the resolved pointer
add  rax, rbx
jmp  rax                        ; transfer to the real entry
```

A stock VMProtect or Themida entry is itself obfuscated. This one is not, which
is why the packer is identifiable at all.

## `.text` is a dedicated anti-analysis module

The first routine in `.text` is the canonical emulation-detection probe:

```
mov eax,1 ; cpuid ; rdtsc      ; t0
mov eax,1 ; cpuid ; rdtsc      ; t1  -> both returned via out-params
```

Timing a serializing instruction that traps under a hypervisor. This is exactly
the technique documented in Daax/iPower/ajkhoury/drew, "How anti-cheats detect
system emulation" — which PLAN.md §6.1 calls "the adversary's threat model
against PANopticon, written down." It is the first thing in the section.

The second routine manually builds an `iretq` frame (`push 0`, `push rdi`,
`pushfq`, `push 0x10`, `push r12`) to re-enter at a `rdtsc` — trap-flag and
interrupt-path instrumentation.

**Consequence for T1/T2:** these are concrete, addressed transparency targets in
the current shipping build, available for testing before the harness exists.

## `.grfn1` is native code, not a VM

Sampled 8 x 64 KB spread across the section, both builds:

| | 2026-05-14 | 2026-08-04 |
|---|---:|---:|
| instructions decoded | 65,799 | 81,831 |
| `mov` / `and` / `not` | 20,754 / 12,310 / 11,956 | 25,124 / 17,695 / 16,418 |
| `imul` | 6,162 | 7,014 |
| direct `jmp` / indirect | 147 / 20 | 143 / 22 |
| unique `jmp` targets | 147 (of 147) | 143 (of 143) |
| top-5 target share | 3.4% | 3.5% |

Three things follow:

1. **No dispatcher.** Every direct jump goes to a distinct address. Both a
   bytecode VM and control-flow flattening produce a hot dispatcher that jumps
   converge on; the top-5 share would approach 100%, not 3.5%.
2. **Branch density is 0.2%** (165 of 81,831). Ordinary compiled code runs
   10-15%. These are very large straight-line blocks chained by single jumps.
3. **The mnemonic profile is MBA.** `and` + `not` + `imul` at this density,
   with `movabs` 64-bit immediates and `cmovne`, is Mixed Boolean-Arithmetic
   expression rewriting — encoding simple arithmetic as boolean-arithmetic
   identities. `call`, `push`, and `pop` do not appear in the top 12 at all.

## Determination

**Mutation-style obfuscation with MBA rewriting, not virtualization.**

The leading hypothesis is VMProtect in *mutation* mode rather than
*virtualization* mode — VMP 3.x mutation produces exactly this shape — applied by
or alongside Riot's own tooling, given the bespoke section names. The distinction
that matters is not the vendor: **there is no bytecode and no handler table to
recover, so devirtualization is not the task.**

Confidence: high on "no VM dispatcher in the sampled regions", moderate on the
vendor attribution. Caveat: sampling covers <1% of `.grfn1` by linear sweep from
arbitrary offsets, which can desync; one Aug chunk failed to decode. The result
is consistent across two builds three months apart.

## What this changes

- **PLAN.md Phase 2** specifies `vmp_dispatcher_detect`, `vmp_handler_cluster`,
  and `vm_pc_recover`. All three look for a dispatcher this target does not
  appear to have. They should be re-scoped or deferred.
- **Track B** (vault) is framed as devirtualization R&D against VMProtect-3.
  The actual problem is MBA simplification over enormous basic blocks.
- PLAN.md already names the right prior work, but files it as *downstream* of
  handler recovery: Blazytko's MBA work, Xyntia (Bardin/CEA), mba-blast, SiMBA,
  and the hackyboiz LLVM-IR approach. It is the primary problem, not downstream.
- Re-run this determination per build. `vgc.exe` and `vgm.exe` also carry
  `.grfn1` and have not been characterized yet.


---

# Corpus-wide result

`tools/vm_probe.py` run over every executable section of all 16 images, both
builds plus the `.old` files. The discriminator for a bytecode VM is a dispatcher:
indirect jumps through a scaled-index table (`tbl`) that control flow converges on
(`top5%` high, `uniq` well below 1.0).

**`tbl` is 0 in every executable section of every image in the corpus.** No
handler-table dispatch anywhere. In every obfuscated section `uniq` is 1.00 —
perfect scatter, the exact opposite of a dispatcher.

## Four regimes

**1. Unprotected native.** `vgtray.exe`, `vgtray.exe.old`, `log-uploader.exe`,
`installer.exe`, `uninstall.exe`. Branch density 17-21%, MBA 5-6%, no `.grfn1`.
Ordinary compiled code — analyzable in Ghidra today, no unpacking required.

**2. MBA-mutated native code.** `.grfn1` and `.riot1` in `vgk.sys`, `vgc.exe`,
`vgc.exe.old`; `.riot1` in `vgm.exe`. Branch density 0.3-0.9%, MBA 46-52%,
`uniq` 1.00, `tbl` 0. Native x86-64 with boolean-arithmetic rewriting, chained in
very long straight-line blocks.

**3. Encrypted at rest (H = 8.00 exactly).** `vgc.exe` `.text` (all three
builds), `vgm.exe` `.text` (both), `vgm.exe` `.grfn1` (both, 1.5 MB -> 14.9 MB),
`vgrl.dll` `.stub1` (H 7.76). Decrypted at runtime; contents are not statically
visible.

**4. Not file-backed.** `vgrl.dll` `.text` and `.stub0` have `SizeOfRawData` = 0 —
allocated, empty on disk, filled at runtime.

## Answering "is any of it VM-protected, was any of it"

**No, in everything we can see.** Across both builds and the `.old` binaries there
is no dispatcher, no handler table, and no bytecode region.

**`vgc.exe.old` is the oldest artifact held and shows the identical regime** —
`.grfn1` at 46.1% MBA with `uniq` 1.00, `.text` encrypted at H = 8.00. So the
answer to "was it ever" is also no, *within the corpus*.

Two limits on that claim, stated precisely:

- **Scope.** The corpus spans roughly three builds, all 2026 (`vgc.exe.old`,
  1.18.2, 1.18.5). Older Vanguard is not held. Public reporting that Vanguard uses
  VMProtect may well describe builds predating anything here, and the vault's
  literature survey was written on that assumption.
- **The encrypted regions are opaque.** For `vgc.exe` and `vgm.exe`, `.text` is
  ciphertext at rest; a VM could exist inside and only materialize at runtime. For
  those two, "no VM" is established for `.grfn1`/`.riot1` only.

**`vgk.sys` is the strong case.** Its `.text` is not encrypted (H 6.89 / 7.39) and
every executable section decodes. The whole image is statically visible, and none
of it is virtualized. The headline target is MBA-mutated, not VM-protected.

## Consequence

Confirms and widens the Phase 2 / Track B finding above: no `vmp_dispatcher_detect`
or `vm_pc_recover` target exists anywhere in this corpus. It also identifies the
one genuinely dynamic requirement — regimes 3 and 4 decrypt at runtime, which is
what a record/replay substrate is actually needed for. That is a T1 justification
grounded in the target rather than in the plan.


---

# Correction (2026-08-17): sections are mixed, and `.text` is packed payload

An earlier reading of this page said `vgk.sys` is "fully statically visible" and
treated `.text` as a single homogeneous thing. Windowed entropy (4 KB windows
sampled across each section) shows both claims were wrong.

## `.riot1` is a shared protector runtime, not application code

The first 32 bytes of `.riot1` are **byte-identical** across `vgk.sys`,
`vgc.exe`, and `vgm.exe`:

```
4883ec28 4989c8 31c0 4883f820 741e c604 0400 48ffc0 ebf1 89c1 80e107 41b101
```

and all three are ~6.7 MB (6,688,768 / 6,725,632 / 6,709,248). The same
statically-linked protector runtime is embedded in a kernel driver and two
usermode executables. `.riot1` holds the entry point in all three. It is the
packer, not the packed program.

## Aggregate entropy hid that sections are internally mixed

| image | section | window min | window max | spread | reading |
|---|---|---:|---:|---:|---|
| vgc.exe | `.text` | 7.951 | 7.964 | **0.013** | uniformly encrypted end to end |
| vgc.exe | `.rdata` | 2.921 | 7.957 | 5.036 | mostly encrypted |
| vgc.exe | `.grfn1` | 5.410 | 7.963 | 2.553 | **mixed**: encrypted blobs + MBA code |
| vgk.sys | `.text` | 1.765 | 7.957 | **6.192** | **mixed**: plaintext code + encrypted regions |
| vgk.sys | `.rdata` | 1.999 | 7.876 | 5.877 | mixed |
| vgk.sys | `.grfn1` | 5.619 | 6.427 | **0.808** | uniformly MBA native code |

## What this changes

1. **`.text` in `vgc.exe`/`vgm.exe` is the packed payload.** Flat 7.95-7.96
   across the whole section is ciphertext, not code. And it is not `.text` alone —
   `.rdata`, `.data`, and `.pdata` are all at H = 8.00 aggregate. The *entire
   original PE* is encrypted at rest and decrypted in place at runtime. What was
   characterized as "MBA-mutated native code" in `.grfn1`/`.riot1` for these two
   binaries is therefore largely the **protector's own runtime**. The application
   code has never been observed.

2. **`vgk.sys` is not fully visible either.** Its `.text` spans 1.765 to 7.957 —
   plaintext routines (the `cpuid`/`rdtsc` probe) sit alongside encrypted regions.
   The 8% "decode failure" that `vm_probe.py` reported for these sections was
   those encrypted chunks; the sampler characterized the decodable remainder and
   the aggregate label flattened the distinction.

3. **The one claim that survives intact:** `vgk.sys` `.grfn1` — 62.6 MB, 91% of
   the image — has a window spread of 0.808 and no encrypted regions. It is
   uniformly MBA-obfuscated native x86-64, and the no-dispatcher result holds
   there. "The driver body is mutated, not virtualized" stands. "The whole image
   is visible" does not.

## Consequence for targeting

This *strengthens* the case that Vanguard needs dynamic analysis to see in full,
and leaves the case that it is the wrong PANopticon target untouched. The
unresolved content is encrypted payload requiring **unpacking** — a debugger or
snapshot at the right moment. It does not require TPM emulation, VMX, or a
Hyper-V hypercall surface. The import evidence is unchanged: nothing in the
corpus imports `tbs.dll` or calls `Tbsi_*`, and `vgk.sys` links only BCrypt
hash/verify plus `KeQueryPerformanceCounter`.

`vm_probe.py` should report windowed entropy per section rather than one
aggregate, so mixed sections cannot be mislabelled this way again.
