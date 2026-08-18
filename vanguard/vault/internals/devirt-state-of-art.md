---
tags: [internals, devirt, literature, reading-list]
status: stub
---

# Devirtualization — state of the art (reading list)

Annotated literature + tool inventory for VM-protected binary lifting, with
explicit **frontier** flags marking where current-gen VMP3 + kernel-mode work
breaks new ground vs reproducing solved problems.

## Foundational tools

| Tool | Author | Status | Coverage | Frontier? |
|------|--------|--------|----------|-----------|
| **VTIL** | can1357 | Maintained | IR purpose-built for devirt; SSA+arithmetic | foundation |
| **NoVMP** | can1357 | Abandoned | VMProtect 2.x → 3.0; uses VTIL | works on old VMP only — extending to current VMP3 is novel |
| **vmpattack** | various | Stale | Older approach, useful for ideas | reference only |
| **Themidie** | various | Stale | Themida focus | adjacent |
| **Triton** | quarkslab | Active | DBA framework: symbolic / concolic / taint / SMT | hand devirt workhorse |
| **maat** | trailofbits | Active | Newer DBA, cleaner API than Triton | modern alternative |
| **angr** | UCSB | Active | Symbolic execution + CFG recovery | path enumeration |
| **miasm** | Cisco | Active | RE framework with IR lifting + symbolic | underused, has nice IR |

## MBA simplification (VMP's expression mixer is MBA-heavy)

| Tool/Paper | Year | Note |
|------------|------|------|
| mba-blast | 2021 | Term rewriting + identity database |
| SiMBA | 2022 | Improved MBA simplification |
| MBA-Solver | 2024 | SMT-driven MBA reduction |

## Devirt papers — frontier annotations

> **Canonical reference now lives at [[literature-survey-2026-05]]** (~75 cited
> sources covering both academic and community work). The table below is a
> condensed quick-reference; defer to the survey for full citations and frontier
> reasoning.
>
> **Citation correction:** the entries "VATOR (2024)", "Loophole (2023)", and
> "SAGA (2022)" in earlier drafts of this page were confabulated and have been
> removed. The verified 2024–2026 equivalents are below.

| Paper / talk | Year | Target | Approach | Frontier? |
|-------|------|--------|----------|-----------|
| Rolles, "Unpacking Virtualization Obfuscators" | 2009 (WOOT) | VMP 2 era | Manual handler analysis | foundation |
| Coogan et al., "Deobfuscation of Virtualization-Obfuscated Software" | 2011 (CCS) | Tigress / VMP-class | Equation-of-motion trace simplification | reference |
| **VMHunt** (Xu, Ming, Fu, Wu) | 2018 (CCS) | Partially-virtualized binaries | VM-context-boundary detection + targeted symbolic exec | classic; misclassifies modern VMP3 boundaries |
| **Salwan, Bardin, Potet** — symbolic deobfuscation via Triton + LLVM | 2018 (DIMVA) | VMP 3.x pure functions | Concretize non-symbolic, simplify, recompile | works on small single-path; basis of public Salwan repo |
| **NoVMP** (Bölük / can1357) | 2020 (github) | VMP x64 3.0–3.6 | VTIL static lifting + pattern-matched handlers | author abandoned; community forks don't modernize meaningfully |
| **Kochberger / Schrittwieser SoK** | 2021 (ARES) | VMP / Themida / Tigress | Systematization-of-knowledge across commercial obfuscators | **best academic-landscape entry point** |
| Tickling VMProtect with LLVM (fvrmatteo, secret.club) | 2021 (blog) | VMP 3.x | Lift handlers as LLVM IR helpers; LLVM passes optimize | major inspiration for current LLVM-based work |
| **Chosen-Instruction Attack Against Commercial Code Virtualization** | 2022 (NDSS) | VMP/Themida/CV/Enigma | Construct chosen inputs, observe virtualized output, extract mappings | extracted 1,915 mappings across 4 obfuscators |
| Defeating VMProtect's Latest Tricks (cyber.wtf) | 2023-02 (blog) | VMP 3.6+ on SystemBC | Heaven's Gate bypass, KUSER_SHARED_DATA tricks, syscall interception | **most-cited recent practical 3.x analysis** |
| **Unterbrink (Cisco Talos), "Architecture Analysis of VMProtect 3.8"** | 2024 (Recon Montréal) | VMP 3.8 (latest public release) | Symbolic execution + binary instrumentation; Dynamic Data Resolver | **most recent serious treatment of current VMP version** |
| Mergen / "Lifting Binaries, Part 0" (NaC-L) | 2025-01 (blog) | VMP 3.8 + Themida | LLVM-IR generic lifter; "devirt is just flattening" | active research, single author |
| LLVM-based VMProtect Devirtualization (hackyboiz) | 2025-09/12 (blog) | VMP 3.x | Per-handler C++ helper functions emit LLVM IR; LLVM optimizer simplifies | Korean RE community; novel handler-helper pattern |
| **Pushan: Trace-Free Deobfuscation of Virtualization-Obfuscated Binaries** | 2026-03 (arXiv 2603.18355) | Tigress + VMP + Themida | VPC-sensitive constraint-free symbolic emulation; full CFG recovery; decompiles to C; LLM-assisted post-decomp simplification | **closest to a true 2026 SOTA**; LLM enters as post-processor only |

## Frontier sub-areas (where novel work lives)

1. **Current-gen VMP3 (2023+)**: handler diversification, anti-Triton tricks
   (constraint-blowup patterns), opaque MBA mixers added since 3.x. NoVMP fails.
2. **Kernel-mode VMP**: ABI conventions (Ke*/Mm*/Ps*), DriverEntry vs steady-state
   context, async kernel callback noise during analysis. ~Zero academic coverage.
3. **Anti-cheat-specific layering**: Vanguard adds custom logic on top of VMP3
   (its own VM detection, integrity-check schemes, root-of-trust checks). Mapping
   *where* VMP3 ends and anti-cheat-custom begins is itself research.
4. **Agentic-AI-assisted classification**: see [[agentic-handler-classification]]

## Reading order (when starting)

See [[literature-survey-2026-05#Recommended reading order|the survey's reading
order]] for the canonical version. Quick start:

1. **Kochberger / Schrittwieser SoK 2021** (ARES) — academic landscape baseline
2. **Unterbrink, "Architecture Analysis of VMProtect 3.8"** Recon Montréal 2024 (slides + YouTube) — current production VMP
3. **Pushan** (arXiv 2603.18355, 2026) — closest to 2026 SOTA; LLM-assisted post-decomp simplification on real VMP malware sample
4. **Tim Blazytko, "Writing Disassemblers for VM-based Obfuscators"** (synthesis.to + r2con 2021) — the standard tutorial for handler enumeration via symbolic execution
5. **NoVMP source** (`github.com/can1357/NoVMP`) + the **VTIL spec** — foundation
6. **Triton** tutorials — concolic + SMT workflows
7. **gMBA paper** (ACL 2025) — Transformer-based MBA simplification, the LLM angle for the MBA layer of VMP
8. eversinc33 part II + secret.club's "Tickling VMProtect with LLVM" — practical write-ups

## Open questions / TBD

- Exact VMP3 version Vanguard uses (fingerprint after first unpack)
- Whether NoVMP's VTIL output schema is reusable as-is or needs extension for
  kernel-mode ABI
- Best DBA framework choice (Triton vs maat) for our specific dispatch loop shape

## Related

- [[vmp3-handler-zoo-vgk-sys]] — populated as we observe handlers
- [[agentic-handler-classification]] — methodology
- (panda-as-devirt-substrate — page dropped, framework TBD) — runtime substrate
