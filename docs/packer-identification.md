---
date: 2026-08-17
target: vgk.sys (1.18.2 / 1.18.5)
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
