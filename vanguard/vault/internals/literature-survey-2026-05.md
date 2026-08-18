---
tags: [internals, devirt, literature, survey]
date: 2026-05-05
status: survey
sources_count: ~75
---

# Devirt literature & community survey (2026-05)

Comprehensive survey of academic + non-academic state of the art for devirtualizing
VMProtect-3-protected binaries, with explicit frontier annotations for an agentic-AI
devirt R&D project where Riot Vanguard's `vgk.sys` (current-gen VMP3, kernel-mode)
is the substrate / oracle.

Built to extend, not replace, the existing internals pages:
- [[devirt-state-of-art]] — academic skeleton
- [[agentic-handler-classification]] — LLM-classifier methodology
- [[unpacking-vmprotected-driver]] — eversinc33 unpacking recipe
- (panda-as-devirt-substrate — page dropped, framework TBD) — runtime substrate plan

---

## TL;DR — frontiers

**Solved (do not reinvent):**
- VMProtect 2.x devirt (back.engineering vmp2, vmpattack, vmpdump). Mature.
- VMProtect 3.0–3.6 user-mode pure-function devirt on small/single-path functions
  (NoVMP, JonathanSalwan/VMProtect-devirtualization, Mergen prototypes, Tickling-VMProtect-with-LLVM).
- Linear MBA simplification (mba-blast 2021, SiMBA 2022, GAMBA 2023). Non-linear MBA
  practical enough for IDA's gooMBA to ship as a default plugin.
- IAT trampoline restoration on packed binaries (vmpfix, eversinc33's Unicorn recipe).
- Kernel-driver unpacking (boot driver → DriverEntry-return dump). Public recipe
  exists for KSophon-class anti-cheat drivers (eversinc33 2025-11).

**Partial (extending is publishable):**
- VMProtect 3.7+ / 3.8 with current handler diversification + anti-Triton tricks.
  Public tooling lags by ~1–2 minor versions; the 2024 Recon talk by Holger
  Unterbrink (Cisco Talos) is the most recent serious public look at 3.8 internals.
- Multi-block / branch-heavy virtualized functions. Most public devirt tools degrade
  hard once paths multiply.
- Generic / cross-protector lifters (NaC-L's Mergen + the 2025 hackyboiz LLVM
  series) — promising but still single-author research-grade.
- LLM-assisted decompilation in general (LLM4Decompile 2024, SK²Decompile 2025,
  DecLLM 2025) — none specifically targets virtualized code yet.

**Frontier (open problems, no public working solution):**
- Current-gen VMP3 devirt on **kernel-mode** binaries with all anti-debug + boot-driver
  context. Zero public published work crosses this combination.
- Devirt of binaries that mix VMP3 with custom anti-cheat-specific layering (Vanguard,
  FACEIT-AC). Public RE on Vanguard reaches dispatch tables, hooks, and "guarded
  regions" — but **no one has publicly devirtualized any vgk.sys handler**.
- LLM-assisted handler classification as a pipeline stage. Pushan (2026, arXiv) hints
  at LLM-assisted *post-decomp* simplification on a VMP malware sample, but doesn't
  use LLMs in the lifting/classification loop itself.
- MBA deobfuscation via transformer models (gMBA, ACL 2025) is brand-new; integration
  with a real devirt pipeline hasn't been demonstrated publicly.
- BSim / binary-similarity for handler recognition across VMP3 builds — nobody appears
  to have tried this publicly.

---

## Academic literature

### VM-protected binary lifting / devirt — VMProtect lineage

| Paper | Year | Venue | Target | Approach | Frontier flag |
|-------|------|-------|--------|----------|---------------|
| **Rolles, "Unpacking Virtualization Obfuscators"** | 2009 | WOOT | VMProtect 2 era | Manual handler analysis + recompile. Foundation paper. | reference |
| **Sharif et al., "Automatic Reverse Engineering of Malware Emulators"** | 2009 | IEEE S&P | Custom emulators | Dynamic taint + symbolic. Pre-VMP industry-standard. | reference |
| **Coogan et al., "Deobfuscation of Virtualization-Obfuscated Software"** | 2011 | CCS | Tigress / VMP-class | Equation-of-motion style trace simplification | reference |
| **VMAttack** (Kalysch et al.) | 2017 | ICISC | VMProtect | Trace-based dispatch identification + handler classification | reference |
| **VMHunt** (Xu, Ming, Fu, Wu) | 2018 | CCS | Partially-virtualized binaries | Detect VM context-switch boundaries via memory access patterns; targeted symbolic execution inside the VM | classic; misclassifies modern VMP3 boundaries |
| **Salwan, Bardin, Potet — "Symbolic deobfuscation: from virtualized code back to the original"** | 2018 | DIMVA | VMProtect 3.x pure functions | Triton + LLVM IR; concretize non-symbolic, simplify, recompile | works on small single-path functions; basis of public Salwan repo |
| **NoVMP** (Bölük / can1357) — code release rather than peer-reviewed paper | 2020 | github | VMProtect x64 3.0–3.6 | VTIL static lifting; pattern-matched handlers | author abandoned; community forks exist (rwincey, INSASCLUB, Dy-Baby etc.) — none modernize meaningfully |
| **SoK: Automatic Deobfuscation of Virtualization-protected Applications** (Kochberger, Schrittwieser et al.) | 2021 | ARES | VMP / Themida / Tigress | Systematization of knowledge, evaluation of existing tools against current commercial obfuscators | best entry point for academic landscape |
| **Tickling VMProtect with LLVM** series (fvrmatteo) | 2021 | secret.club / blog | VMP 3.x | Lift handlers as LLVM IR helpers, use LLVM passes to optimize. Not peer-reviewed but research-grade | major technique inspiration for current LLVM-based work (Mergen, hackyboiz) |
| **Chosen-Instruction Attack Against Commercial Code Virtualization Obfuscators** (Li, Jia et al.) | 2022 | NDSS | VMP/Themida/Code Virtualizer/Enigma | Construct chosen inputs, observe virtualized output, extract instruction-mapping rules | clever oracle attack; extracted 1,915 verified mappings across 4 obfuscators |
| **Defeating VMProtect's Latest Tricks** (cyber.wtf) | 2023-02 | blog | VMP 3.6+ on SystemBC malware | Heaven's Gate bypass, KUSER_SHARED_DATA build-number trick, syscall-table interception | non-academic but most-cited recent practical 3.x analysis |
| **Architecture Analysis of VMProtect 3.8** (Unterbrink, Cisco Talos) | 2024 | Recon Montréal | VMP 3.8 (latest public release) | Symbolic execution + binary instrumentation; introduces author's Dynamic Data Resolver | **most recent serious treatment of current VMP version** |
| **Lifting Binaries, Part 0** (NaC-L / Naci) | 2025-01 | nac-l.github.io | VMP 3.8 + Themida | LLVM-IR-based generic lifter (Mergen). "Devirtualization is just flattening" thesis | active research, single author |
| **LLVM-based VMProtect Devirtualization Part 1 / Part 2** (banda / hackyboiz) | 2025-09, 2025-12 | blog | VMP 3.x | Per-handler C++ helper functions emitting LLVM IR; lean on LLVM optimizer | Korean RE community; novel handler-helper approach |
| **Pushan: Trace-Free Deobfuscation of Virtualization-Obfuscated Binaries** | 2026-03 | arXiv 2603.18355 | Tigress + VMP + Themida | VPC-sensitive constraint-free symbolic emulation; recovers full CFG; **decompiles to C pseudocode**; demonstrates LLM-assisted simplification of output on a real VMP malware sample | **closest to a true 2026 SOTA**; LLM enters as a post-processing simplifier, not a classifier |

VATOR (referenced in our prior reading list) does not appear in 2024 search results
under that name — the closest 2024 work is Unterbrink's Recon talk, not a published
"VATOR" paper. **Action: drop the VATOR citation from `devirt-state-of-art.md` or
verify the source.** It may have been a confabulation in the original.

### MBA simplification — VMP's expression mixer is heavily MBA

| Work | Year | Venue | Note | Frontier flag |
|------|------|-------|------|---------------|
| **mba-blast** (Liu et al.) | 2021 | USENIX Security | Hidden 1-bit↔n-bit two-way transformation; linear MBA | solved for linear |
| **SiMBA** (Reichenwallner et al.) | 2022 | — | Improved linear MBA simplification; outperforms mba-blast | solved for linear |
| **NeuReduce** (Feng, Liu et al.) | ~2020 | — | RNN-based MBA reduction (early ML approach) | superseded |
| **EMBA / "Improving MBA Deobfuscation using Equality Saturation"** (secret.club) | 2022 | blog | E-graph + equality saturation for term rewriting | influential |
| **GAMBA** (Denuvo / DenuvoSoftwareSolutions) | 2023 | EuroS&P WORMA | Algebraic rewriting + factorization; extends SiMBA to general MBA | **current SOTA general MBA**; published by Denuvo of all places |
| **Simplifying MBA Expression Using E-Graphs** (Lee, Jeon, Cho) | 2024-04 | arXiv | E-graph approach formalized | extending |
| **E-Graphs and Equality Saturation for Term-Rewriting in MBA Deobfuscation** (Lee, Jeon, Cho et al.) | 2024-10 | CCS poster | Empirical study | extending |
| **Deobfuscation of Semi-Linear MBA** | 2024-06 | arXiv 2406.10016 | Extends the linear case to semi-linear | extending |
| **gMBA: Expression Semantic Guided MBA Deobfuscation Using Transformer Architectures** (Roh, Paik, Kwon, Cho) | 2025 | ACL Findings | Truth-table semantic guidance into Transformer Seq2Seq; **92.78% accuracy / 95.53 BLEU**, smashes BART/T5/LLaMA at this task | **frontier — first credible LLM-class model for MBA, but not yet integrated with a real devirt pipeline** |
| **gooMBA** (HexRaysSA) | 2023+ | IDA Pro plugin (shipped from IDA 8.3) | Algebraic + program-synthesis + SMT proofs of correctness; **default in IDA** | solved for IDA users |
| **Scrambler** | 2026 | arXiv 2603.03624 | E-graph-based MBA *obfuscator* (offensive direction) | adversarial signal — defenders should know |

### Trace-based / dynamic devirt

| Work | Year | Venue | Note |
|------|------|-------|------|
| **Sharif/Coogan trace lineage** | 2009–2011 | various | Foundation |
| **VMHunt** | 2018 | CCS | Detects VM-context boundaries dynamically |
| **VMAttack** | 2017 | ICISC | Trace + handler classification |
| **JonathanSalwan/VMProtect-devirtualization** | 2017–ongoing | github | Pin-based concrete tracing, Triton concolic, LLVM IR rebuild |
| **Tim Blazytko, "Writing Disassemblers for VM-based Obfuscators"** | 2021 | synthesis.to + r2con workshop | Symbolic-execution-based generic disassembler synthesis. **The standard tutorial** for handler enumeration. |
| **Pushan** | 2026 | arXiv | Trace-FREE — explicitly avoids accumulated path constraints, the killer of trace-based approaches at scale |

### Symbolic execution + constraint solving for obfuscated code

| Work | Note |
|------|------|
| **Triton** (Salwan / Quarkslab) | Workhorse: symbolic / concolic / taint / SMT2 / Z3. Active. |
| **angr** | Path explosion the limiting factor on VM-protected code |
| **maat** (Trail of Bits) | Newer cleaner-API alternative to Triton |
| **miasm** (Cisco) | Less popular; has nice IR |
| **QSynthesis** (Quarkslab) | Greybox program-synthesis-based deobfuscation; plays well with Triton |
| **Syntia** (Blazytko et al., BlackHat Asia 2018) | Foundational program-synthesis work for breaking SOTA obfuscation |

### Kernel-mode binary analysis academic work

**Sparse coverage.** Most VMP/devirt papers assume user-mode targets. The closest
academic work is on:
- Driver fuzzing (DIFUZE, kAFL) — orthogonal, doesn't help with virtualized code
- Speakeasy (Mandiant, github) — Windows kernel emulator, used by malware analysts;
  not a research paper but a serious tool
- Qiling framework (qilingframework, github) — explicitly **broken** on VMP-virtualized
  drivers (issue #588: "Emulating virtualised Windows driver terminates in
  UC_ERR_FETCH_UNMAPPED")

The combination of *VM-protected binary* + *Windows kernel mode* is essentially a
research desert in published academic literature.

### Anti-cheat / kernel-driver RE academic work

| Work | Year | Venue | Note |
|------|------|-------|------|
| **"If It Looks Like a Rootkit and Deceives Like a Rootkit: A Critical Examination of Kernel-Level Anti-Cheat Systems"** (arXiv 2408.00500) | 2024-07 | ARES 2024 | Analyzes BattlEye, EAC, FACEIT-AC, **Vanguard**. Classifies them on a 7-property rootkit scale. **Vanguard and FACEIT-AC are the two that score "rootkit-like."** The paper discusses Vanguard's evasion, virtualization, boot-time execution, exfiltration. Does NOT devirtualize any code; this is policy/architecture analysis. |
| **"Battling The Eye: Exploring the Anti-Cheat Techniques of BattlEye"** (Workshop on Research on Offensive and Defensive Techniques in MATE Attacks) | 2025 | MATE workshop / CCS-co-located | First academic security analysis of BattlEye via reverse-engineering BEDaisy.sys. Identifies design weaknesses allowing malicious unsigned drivers to evade detection. **No public Vanguard equivalent.** |
| Various Tigress / commercial-obfuscator academic studies | ongoing | various | tigress.wtf maintains the publication list; most papers use Tigress as a stand-in for VMP because Tigress is open and reproducible |

### LLM-assisted reverse engineering / decompilation (2023–2026)

| Work | Year | Venue | Note | Frontier flag |
|------|------|-------|------|---------------|
| **LLM4Decompile** (Tan, Luo, Li, Zhang) | 2024 | EMNLP | First open-source LLM family (1.3B–33B) trained for decompilation. Outperforms GPT-4o + Ghidra on HumanEval / ExeBench by >100% in re-executability rate | foundational |
| **DecompileBench / Decompile-Bench** | 2025-05 | — | 2M binary-source function pairs for training, 70K eval set. Standard benchmark. | infrastructure |
| **DecLLM** (ACM SE 2025) | 2025 | TOSEM | LLM-augmented *recompilable* decompilation; iterative refinement using compiler errors as feedback | partial |
| **SK²Decompile** (Tan, Li et al.) | 2025-09 | arXiv 2509.22114 | Two-phase: skeleton (control/data flow) → skin (names/types). 21.6% re-exec gain over GPT-5-mini on HumanEval; ~70% on HumanEval | **current SOTA for general decompilation** |
| **"LLMs as Reverse Engineers? Not Yet on Types and Names"** | recent | OpenReview | Negative result: CodeLlama, Llama 2, DeepSeek-R1 fail at name recovery + type inference without fine-tuning | important sanity check |
| **"Reverse Engineering User Stories from Code using LLMs"** (arXiv 2509.19587) | 2025-09 | arXiv | Different problem (high-level semantics) but methodologically interesting | tangential |
| **Talos: "Using LLMs as a reverse engineering sidekick"** (Holger Unterbrink) | 2025-08 | blog.talosintelligence.com | Practical setup guide: MCP server + IDA-Pro + local LLM via VSCode | practical entry |
| **Elastic Security Labs: "The Cost of Understanding: LLM-Driven Reverse Engineering vs Iterative LLM Obfuscation"** | 2025 | blog | Adversarial framing: same LLM doing RE and obfuscating in a loop | conceptually relevant to our adversarial validator |
| **Comparing Loophole Behavior in Humans and LLMs** (OpenReview) | recent | unrelated to this domain | (note: when we said "Loophole 2023" originally, no such VMP paper exists; the only "Loophole" search hit is this NLP paper. **Likely a confabulation in the original `devirt-state-of-art.md` reading list — verify or drop**) | ⚠️ verify origin |

**LLM-assisted devirt specifically: the gap.** No published academic paper uses LLMs
as a *classifier* for VMP handler shapes. Pushan (2026) uses an LLM as a
*post-processor* on already-decompiled output. gMBA (2025) uses a Transformer for
MBA reduction but not in a devirt pipeline. Our [[agentic-handler-classification]]
methodology is genuinely novel as far as the public literature shows.

---

## Non-academic / community work

### Tools (public repos, status)

| Tool | Author / org | Status (2026-05) | Coverage | Notes |
|------|--------------|-----------------|----------|-------|
| **NoVMP** ([github.com/can1357/NoVmp](https://github.com/can1357/NoVmp)) | Can Bölük (can1357) | **abandoned** since ~2021 | VMProtect x64 3.0–3.6 | The reference; foundation. Forks (rwincey/NoVmp, INSASCLUB) don't materially advance it. |
| **VTIL-Core** ([github.com/vtil-project/VTIL-Core](https://github.com/vtil-project/VTIL-Core)) | vtil-project / can1357 | **stale** | IR for devirt | VTIL2 (pop-rip/vtil2) is a C# rewrite; novelty unclear |
| **vmpattack** ([github.com/0xnobody/vmpattack](https://github.com/0xnobody/vmpattack)) | 0xnobody | stale | VMP 3.x x64 → VTIL | WIP per author |
| **vmpdump** ([github.com/0xnobody/vmpdump](https://github.com/0xnobody/vmpdump)) | 0xnobody | stale | Dynamic VMP dump + import fix, VTIL-powered | useful adjunct |
| **vmpfix** ([github.com/archercreat/vmpfix](https://github.com/archercreat/vmpfix)) | archercreat | maintained-ish | x86/x64 VMP 2.0–3.x import fixer | focused, works |
| **vmp2** ([github.com/backengineering/vmp2](https://github.com/backengineering/vmp2)) | Back Engineering Labs | stable | **VMP 2 only** — vmprofiler, vmhook, vmdevirt, vmprofiler-qt | the most polished VMP2 toolkit; doesn't help us |
| **VMP-Imports-Deobfuscator** ([github.com/colby57](https://github.com/colby57/VMP-Imports-Deobfuscator)) | colby57 | maintained | 2.x–3.x x64 | imports only |
| **VMProtect-devirtualization** ([github.com/JonathanSalwan/VMProtect-devirtualization](https://github.com/JonathanSalwan/VMProtect-devirtualization)) | Salwan | maintained | VMP 3.x pure functions | Pin tracer + Triton + LLVM; the academic reference impl |
| **VMDragonSlayer** ([github.com/poppopjmp/VMDragonSlayer](https://github.com/poppopjmp/VMDragonSlayer)) | poppopjmp | **active 2025+** | VMP 2.x/3.x, Themida, **custom malware VMs** | "Multi-engine: dynamic taint + symbolic + ML pattern classification". ML models are PoC-grade per author. **Closest analog to our planned pipeline** — worth deep-reading. |
| **Mergen** ([github.com/NaC-L/Mergen](https://github.com/NaC-L/Mergen)) | NaC-L (Naci) | **active 2025** | VMP 3.8 + Themida (single-path) | Lift x86 → LLVM IR generically (no per-protector knowledge); rely on LLVM passes. Discord-active. |
| **TicklingVMProtect** ([github.com/LLVMParty/TicklingVMProtect](https://github.com/LLVMParty/TicklingVMProtect)) | fvrmatteo + secret.club | reference repo for the 2021 series | VMP 3.x | helper-functions-as-LLVM-IR approach; basis for hackyboiz/banda 2025 work |
| **Titan** | (referenced in tooling lists) | — | VMP devirtualizer using Triton | mentioned in landscape lists; canonical repo not surfaced |
| **themida-unmutate / themida-unmutate-bn / themida-spotter-bn** ([github.com/ergrelet/themida-unmutate](https://github.com/ergrelet/themida-unmutate)) | ergrelet | **active 2025** | Themida 3.x mutation-based obfuscation (NOT virtualization) | adjacent target; useful for cross-pollination |
| **Magicmida** ([github.com/Hendi48/Magicmida](https://github.com/Hendi48/Magicmida)) | Hendi48 | active | Themida 32/64 unpacker | adjacent |
| **bobalkkagi** ([github.com/bobalkkagi/bobalkkagi](https://github.com/bobalkkagi/bobalkkagi)) | bobalkkagi | active 2024+ | Themida 3.x unpacking + future devirt | adjacent |
| **AntiOreans-CodeDevirtualizer** ([github.com/67-6f-64](https://github.com/67-6f-64/AntiOreans-CodeDevirtualizer)) | 67-6f-64 | reference | Oreans Code Virtualizer | adjacent |
| **driver_unpacking** ([github.com/mrexodia/driver_unpacking](https://github.com/mrexodia/driver_unpacking)) | mrexodia (x64dbg author) | reference | Generic kernel driver unpacking via user-mode emulation | foundational technique for our Phase A |
| **Speakeasy** ([github.com/mandiant/speakeasy](https://github.com/mandiant/speakeasy)) | Mandiant / Google Cloud | maintained | Windows user + kernel emulator (kernel APIs from ntoskrnl, netio, hal, WDF) | already in our `arkana` toolset; viable for handler-validation oracle |
| **Qiling** ([github.com/qilingframework/qiling](https://github.com/qilingframework/qiling)) | qilingframework | active | Cross-platform binary emulator with Windows driver support | **broken on VMP-virtualized drivers** per issue #588 |
| **Sidekick** ([sidekick.binary.ninja](https://sidekick.binary.ninja/)) | Vector 35 | commercial / 2024+ | LLM-augmented Binary Ninja | "AI sidekick" model; closest commercial analog to our idea, but not devirt-focused |
| **gooMBA** ([github.com/HexRaysSA/goomba](https://github.com/HexRaysSA/goomba/)) | Hex-Rays | shipped from IDA 8.3 | MBA simplification in Hex-Rays decompiler | use it; don't reinvent |
| **GhidrAssist / OGhidra / GhidrOllama / GhidraGPT** | various | active 2024–2025 | LLM ↔ Ghidra integration (MCP, ReAct agents) | reference for our agentic plumbing |

### Blog posts & write-ups (the field's actual public knowledge frontier)

| Post | Author | Date | Why it matters |
|------|--------|------|----------------|
| [**Tickling VMProtect with LLVM Part 1/2/3**](https://secret.club/2021/09/08/vmprotect-llvm-lifting-1.html) | fvrmatteo (secret.club) | 2021-09 | The genesis of helper-function-style LLVM lifting; spawned hackyboiz/banda 2025 |
| [**A Tale of Static Devirtualization Vol. I: The Lift**](https://0xnobody.github.io/devirtualization-intro/) | 0xnobody | 2020-05 | Pedagogical intro to lifting any VM into VTIL; "less than 2 days to write a VMP lifter using VTIL" claim |
| [**VMProtect 2 Detailed Analysis of the Virtual Machine Architecture**](https://blog.back.engineering/17/05/2021/) | Back Engineering | 2021-05 | The reference VMP2 architecture write-up; directly informs VMP3 understanding |
| [**Quick look around VMP 3.x — Part 1: Unpacking**](https://whereisr0da.github.io/blog/posts/2021-01-05-vmp-1/) | r0da | 2021-01 | Public unpacking recipe for VMP 3.x user-mode |
| [**Defeating VMProtect's Latest Tricks**](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/) | cyber.wtf | 2023-02 | **Most-cited recent post on current-gen VMP3 anti-debug**: Heaven's Gate, KUSER_SHARED_DATA, syscall-table tricks |
| [**Driver Reverse Engineering 101 — Part II: Unpacking a VMProtected Kernel Driver**](https://eversinc33.com/2025/11/21/driver-reverse-engineering-101-part-ii-unpacking-a-vmprotected-kernel-driver) | eversinc33 | 2025-11 | **The recipe for our Phase A.** Targets KSophon_x64.sys (VMP v2-3 anti-cheat). Already documented in our [[unpacking-vmprotected-driver]]. |
| [**Lifting Binaries, Part 0: Devirtualizing VMProtect and Themida — It's Just Flattening?**](https://nac-l.github.io/2025/01/25/lifting_0.html) | NaC-L (Naci) | 2025-01 | Frames devirt as a flattening + LLVM-optimization problem; introduces Mergen |
| [**LLVM-based VMProtect Devirtualization Part 1**](https://hackyboiz.github.io/2025/09/11/banda/LLVM_based_VMP/en/) | banda (hackyboiz) | 2025-09 | Re-implements each VMP handler as a C++ helper that emits LLVM IR; LLVM passes do the rest |
| [**LLVM-based VMProtect Devirtualization Part 2**](https://hackyboiz.github.io/2025/12/11/banda/VMPpart2/en/) | banda (hackyboiz) | 2025-12 | Continuation; static-lifting + dynamic-tracing duality |
| [**VMProtect 3: Virtualization-Based Software Obfuscation Pt. 2**](https://www.mitchellzakocs.com/blog/vmprotect3) | Mitchell Zakocs | recent | Modern educational write-up |
| [**VMProtect Part 0: Basics**](https://www.msreverseengineering.com/blog/2014/6/23/vmprotect-part-0-basics) | Möbius Strip RE / Rolf Rolles | 2014 | Classic foundational reading |
| [**Improving MBA Deobfuscation using Equality Saturation**](https://secret.club/2022/08/08/eqsat-oracle-synthesis.html) | secret.club | 2022-08 | E-graph approach pre-academic |
| [**Writing Disassemblers for VM-based Obfuscators**](https://synthesis.to/2021/10/21/vm_based_obfuscation.html) | Tim Blazytko | 2021-10 | The pedagogical reference for VM disassembler synthesis. Used in his REcon training. |
| [**Reverse Engineering Adventures: VMProtect Control Flow Obfuscation (Honkai Impact 3rd cryptanalysis)**](https://katyscode.wordpress.com/2021/01/23/reverse-engineering-adventures-vmprotect-control-flow-obfuscation-case-study-string-algorithm-cryptanalysis-in-honkai-impact-3rd/) | Katy | 2021-01 | Case study of VMP CFO on real game binary; gaming-RE adjacent |
| [**Tracking Anticheat Updates**](https://not-matthias.github.io/posts/anticheat-update-tracking/) | not-matthias | recent | Operational signal for AC researchers |
| [**Anti Debug techniques of VMProtect**](https://sachiel-archangel.medium.com/anti-debug-techniques-of-vmprotect-f1e343ee0fb2) | Sachiel | medium | Anti-debug catalog |
| [**Symbolic Deobfuscation: From Virtualized Code Back to the Original (DIMVA 2018)**](https://blog.quarkslab.com/symbolic-deobfuscation-from-virtualized-code-back-to-the-original-dimva-2018.html) | Quarkslab | 2018 | The Salwan/Bardin/Potet paper, in Quarkslab's blog form |
| [**Hands-Free Binary Deobfuscation with gooMBA**](https://hex-rays.com/blog/deobfuscation-with-goomba) | Hex-Rays | 2023 | gooMBA design notes |
| [**Using LLMs as a reverse engineering sidekick**](https://blog.talosintelligence.com/using-llm-as-a-reverse-engineering-sidekick/) | Cisco Talos / Unterbrink | 2025-08 | MCP-based LLM + IDA Pro setup; closest blueprint for our agentic plumbing |
| [**Beyond ChatGPT: AI-Augmented RE with Sidekick**](https://binary.ninja/2024/06/28/sidekick-beyond-chatgpt.html) | Vector 35 | 2024-06 | Commercial perspective on the LLM+RE space |

### Conference talks

| Talk | Speaker | Venue | Year | Notes |
|------|---------|-------|------|-------|
| **Architecture Analysis of VMProtect 3.8: Demystifying the Complexity** | Holger Unterbrink (Cisco Talos) | [Recon Montréal](https://cfp.recon.cx/recon2024/talk/YQK3FK/) | 2024-06 | **Most recent serious public look at current-gen VMP3.** Symbolic execution + binary instrumentation. Video on [YouTube](https://www.youtube.com/watch?v=IMUUjTJzmFI), slides on Scribd. |
| **Software Deobfuscation Techniques** (4-day training) | Tim Blazytko | [Recon 2026](https://recon.cx/2026/en/trainingSoftwareDeobfuscationTechniques.html), [RE//verse 2026](https://shop.binary.ninja/products/re-verse-2026-deobfuscation), Hexacon | 2024–2026 ongoing | The leading practitioner training; MBA / VM-based / SMT |
| **Analysis of Virtualization-based Obfuscation** (workshop) | Tim Blazytko | [r2con 2021](https://synthesis.to/presentations/r2con2021-deobfuscation.pdf) | 2021 | Free slides + recording |
| **Syntia: Breaking SOTA Binary Code Obfuscation via Program Synthesis** | Blazytko et al. | BlackHat Asia 2018 | 2018 | Foundational |
| **Virtual Deobfuscator: Removing Virtualization Obfuscations** (DARPA Cyber Fast Track) | Raber | BlackHat US 2013 | 2013 | Old but historically relevant |
| **Code Deobfuscation: Intertwining Dynamic, Static and Symbolic Approaches** | Robin David | BlackHat EU 2016 | 2016 | The methodological synthesis paper |
| **Deobfuscation of a Real World Binary Obfuscator** | James McGowan, Bas Zweers | RE//verse 2026 | 2026 | Recent practitioner talk; not VMP-specific but adjacent |

**No Vanguard-specific conference talk surfaced** in OffensiveCon 2024/25, DEF CON
2024 (DC32), Recon 2024, or BlackHat 2024/25 listings.

### Vanguard-specific public RE

This is the cluster the user specifically asked about. Findings:

| Source | Author | Date | Depth reached | Devirt? |
|--------|--------|------|---------------|---------|
| [**Inside Riot Vanguard's Dispatch Table Hooks**](https://archie-osu.github.io/2025/04/11/vanguard-research.html) | Archie ([@Archie_1997](https://x.com/Archie_1997/status/1910763210724061536)) | 2025-04-11 | **HalPrivateDispatchTable hooks documented**; complete list of system calls hooked by vgk.sys; companion posts on [code execution inside PID 0](https://archie-osu.github.io/2025/04/13/powerhook.html) and [hooking context swaps with ETW](https://archie-osu.github.io/etw/hooking/2025/04/09/hooking-context-swaps-with-etw.html) | **No** — analyzes the unprotected dispatcher layer. Did not devirtualize anything. |
| [**In-depth analysis on Valorant's Guarded Regions**](https://reversing.info/posts/guardedregions/) | Xyrem ([reversing.info](https://reversing.info/)) | 2023+ | **Guarded/shadow regions mechanism**: shadow PML4 entries, SwapContext interception, per-thread memory hiding | **No** — describes the *mechanism*, doesn't lift VMP code |
| [**A well detailed Riot Vanguard Kernel AntiCheat (vgk.sys) analysis**](https://gist.github.com/rhaym-tech/f636b76deeca15528e70304b5ee95980) | rhaym-tech | gist | Driver entry, syscall tracing, World pointer at +0x60 still observable, memory protection notes | **No** |
| [**Vanguard-Exploit-Analysis**](https://github.com/Arty3/Vanguard-Exploit-Analysis) | Arty3 | github | Overview of an exploit used to bypass Vanguard | **No** — bypass, not devirt |
| Various community write-ups: PC Gamer, TechSpot, "Why anti-cheat utilizes kernel drivers" articles | various press | 2020–2024 | Surface-level architecture / controversy | **No** |
| Academic: "If It Looks Like a Rootkit and Deceives Like a Rootkit" | arXiv 2408.00500 | 2024 | Architectural classification, behavioral observations | **No code-level devirt** |

**Bottom line: nobody has publicly devirtualized any vgk.sys handler.** Public RE
on Vanguard reaches the unprotected hook layer, the dispatch table, the guarded-
regions PML4 trick, and external behaviors — but stops at the VMP boundary.
The frontier this project addresses is real and unoccupied.

Note: a fake [github.com/RiotVanguard/Vanguard](https://github.com/RiotVanguard/Vanguard)
repo exists claiming to be official source. It is not.

### Anti-cheat-driver RE (other targets — precedent for our methodology)

| Target | Public work | Devirt achieved? |
|--------|-------------|------------------|
| **BattlEye / BEDaisy.sys** | secret.club series ([2019](https://secret.club/2019/02/10/battleye-anticheat.html), [2020 stack walking](https://secret.club/2020/01/05/battleye-stack-walking.html), [2020 dev tracking](https://secret.club/2020/03/31/battleye-developer-tracking.html)); academic [Battling The Eye](https://dl.acm.org/doi/10.1145/3733817.3762701) (CCS-MATE 2025); [BEDaisy github by Aki2k](https://github.com/Aki2k/BEDaisy) | Heavy callback/RE analysis; minimal/no VMP-style devirt because BattlEye uses lighter obfuscation than Vanguard |
| **EAC** (Easy Anti-Cheat) | Various guidedhacking + secret.club posts; bypass-focused | RE'd at architectural level; not devirt'd |
| **FACEIT-AC** | Academic only ("If It Looks Like a Rootkit") + bypass forums | Stronger obfuscation; closest peer to Vanguard difficulty |
| **KSophon_x64.sys** (anti-cheat driver, possibly nProtect family) | [eversinc33 unpacking guide](https://eversinc33.com/2025/11/21/driver-reverse-engineering-101-part-ii-unpacking-a-vmprotected-kernel-driver) | Unpacked successfully (VMP 2-3 layer); handler bodies not devirt'd |
| **darken-anticheat / Cheat Engine DBK64** | various github | Open-source AC and cheat-driver references; useful for understanding the kernel-AC arms race |
| **KMAC / Kernel-Mode-Anti-Cheat repos** | [mathisvickie/KMAC](https://github.com/mathisvickie/KMAC) | Reverse-engineering notes collection |

### Gaming / cheat-dev community sources

- **UnknownCheats.me** — primary forum; tutorials are often cross-posted but most
  serious VMP devirt write-ups originate elsewhere (secret.club, back.engineering,
  individual blogs) and get linked in. Useful for: signature-of-life on what's
  currently working/broken in cheat-dev space.
- **GuidedHacking** — [secret.club tag aggregator](https://guidedhacking.com/tags/secretclub/);
  tutorial-heavy, more bypass than devirt.
- **Tuts4You** ([forum.tuts4you.com](https://forum.tuts4you.com)) — historical home
  of unpacker/devirt challenges (DevirtualizeMe series). Older skew.
- **Reddit r/REGames, r/ReverseEngineering** — sporadic posts; not the primary venue.
- **Discord communities** — Mergen has an active Discord. VTIL / NoVMP discussion
  also happens in Discord. We can't enumerate without joining; mention as a
  pointer for ongoing work signals.

### Twitter / X / Bluesky RE community signals

Most active accounts surfacing devirt + AC work:
- **[@_can1357](https://twitter.com/_can1357)** (Can Bölük) — NoVMP / VTIL author. Mostly inactive on devirt topics 2023+.
- **[@Archie_1997](https://x.com/Archie_1997)** — Vanguard dispatch hooks 2025
- **[@Xyrem256](https://x.com/Xyrem256)** — guarded regions
- **[@0xor0ne](https://x.com/0xor0ne)** — RE / kernel infosec link aggregator (signal-boosted Xyrem's Vanguard post)
- **[@mr_phrazer](https://twitter.com/mr_phrazer)** (Tim Blazytko) — synthesis.to / training
- **[@REverseConf](https://x.com/reverseconf)** — RE//verse conference signal
- **[@_fvrmatteo](https://twitter.com/_fvrmatteo)** — Tickling-VMProtect-with-LLVM author / secret.club
- **mrexodia** — x64dbg, kernel driver unpacking

### LLM-assisted RE — prior community work

| Tool | Author | Note |
|------|--------|------|
| [**LLM4Decompile**](https://github.com/albertan017/LLM4Decompile) | Tan et al. | Open-source LLM family for decompilation |
| [**SK²Decompile**](https://github.com/albertan017/LLM4Decompile/tree/main/sk2decompile) | same lineage | Two-phase skeleton/skin |
| [**reverser_ai**](https://github.com/mrphrazer/reverser_ai) | Tim Blazytko | Local LLM RE assistance on consumer hardware |
| [**GhidrAssist**](https://github.com/jtang613/GhidrAssist) | jtang613 | Ghidra LLM extension w/ ReAct agentic mode |
| [**OGhidra**](https://github.com/llnl/OGhidra) | LLNL | Ollama bridge for Ghidra |
| [**GhidrOllama**](https://github.com/lr-m/GhidrOllama) | lr-m | Ollama within Ghidra |
| [**GhidraGPT**](https://github.com/weirdmachine64/GhidraGPT) | weirdmachine64 | LLM in Ghidra |
| [**Sidekick**](https://sidekick.binary.ninja/) | Vector 35 | Commercial Binary Ninja AI |
| **Cisco Talos LLM-RE-sidekick blog (Aug 2025)** | Unterbrink | MCP + IDA + local LLM walkthrough |

**Observation:** every public LLM-RE tool today is a *decompilation-output assistant*
or a *general-RE chat sidekick*. None target the **devirt** problem specifically.
None use LLMs as **classifiers in a multi-stage devirt pipeline with a symbolic
oracle for validation**. This is the hole our project sits in.

---

## Identified frontiers — where novel work fits

These are the open problems ranked by feasibility × novelty value.

1. **Agentic LLM handler classifier with symbolic-execution validation oracle**
   for VMP3 handlers. Per [[agentic-handler-classification]]. Pushan (2026) hints
   at LLM use post-decomp; gMBA (2025) shows transformers crush MBA; Sidekick /
   GhidrAssist show MCP-style agentic plumbing works. Nobody has wired these
   together in a devirt pipeline. **High-value, methodology-paper-worthy.**

2. **Current-gen VMP3 (3.7+/3.8) on kernel-mode binaries.** Public devirt tools
   stop at 3.6 (NoVMP) or hand-wave 3.8 (Mergen / hackyboiz, single-author
   research-grade). Kernel-mode adds: NT ABI conventions, DriverEntry vs
   steady-state context, async kernel callbacks. Combining current-VMP + kernel
   is mostly unexplored territory.

3. **Anti-cheat-custom layering on top of VMP3.** Vanguard adds proprietary logic
   above VMP (guarded regions, custom integrity checks, root-of-trust mechanisms).
   Mapping where VMP ends and Vanguard-custom begins is itself research — and
   informs whether stock VMP3 devirt techniques even apply directly.

4. **PANDA record/replay as the devirt validation substrate.** Per
   (panda-as-devirt-substrate — page dropped, framework TBD). VATOR, if it existed under that name, would have
   pioneered this; we couldn't confirm it does. Independent of citation, the
   **PANDA-for-VMP-devirt pipeline is largely virgin ground** — replay-based
   validation against lifted IR is a powerful idea that's underused publicly.

5. **BSim / function-similarity over VMP3 handler corpora across builds.**
   Ghidra's BSim is mature; nobody has applied it specifically to VMP handler
   recognition across vgk.sys versions (or across VMP3 binaries generally).
   Could yield a "handler vocabulary stable under VMP build diversification"
   result.

6. **Public Vanguard-specific devirt write-up.** Even *one* fully devirtualized
   vgk.sys handler with a published witness would be a first.

7. **MBA-deobfuscation transformer (gMBA-class) integrated into a real devirt
   pipeline.** gMBA paper proves the model works on synthetic MBA at 92% accuracy.
   Nobody has dropped it into a devirt loop on a real VMP binary yet.

8. **LLM-assisted Vanguard-IOCTL semantic mapping.** Track A (boundary mapping)
   in our project plan: LLM reads vgc.exe IOCTL call sites + vgk.sys IRP dispatch
   table sketch + Vanguard logs ground-truth, proposes per-IOCTL semantics. Cheap
   to start, immediate utility. No public precedent because no one has the
   ground-truth Vanguard logs we have access to.

---

## Recommended reading order for a new researcher

For someone joining this project cold:

1. [**0xnobody, "A Tale of Static Devirtualization Vol. I"**](https://0xnobody.github.io/devirtualization-intro/) — pedagogical intro to lifting VMs
2. [**Tim Blazytko, "Writing Disassemblers for VM-based Obfuscators"**](https://synthesis.to/2021/10/21/vm_based_obfuscation.html) — the standard tutorial
3. [**Tickling VMProtect with LLVM Part 1/2/3**](https://secret.club/2021/09/08/vmprotect-llvm-lifting-1.html) — the LLVM-IR-lifting approach
4. [**NoVMP source**](https://github.com/can1357/NoVmp) + [VTIL-Core](https://github.com/vtil-project/VTIL-Core) — the foundation
5. [**SoK: Automatic Deobfuscation of Virtualization-protected Applications (ARES 2021)**](https://dl.acm.org/doi/10.1145/3465481.3465772) — academic landscape
6. [**VMHunt (CCS 2018)**](https://faculty.ist.psu.edu/wu/papers/vmhunt-ccs18.pdf) — VM-boundary detection
7. [**Salwan/Bardin/Potet, "Symbolic Deobfuscation" (DIMVA 2018)**](https://blog.quarkslab.com/symbolic-deobfuscation-from-virtualized-code-back-to-the-original-dimva-2018.html) — the symbolic-execution approach
8. [**Defeating VMProtect's Latest Tricks (cyber.wtf, 2023)**](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/) — current-gen anti-debug
9. [**Architecture Analysis of VMProtect 3.8 (Recon 2024)**](https://www.youtube.com/watch?v=IMUUjTJzmFI) — most recent public 3.8 deep-dive
10. [**eversinc33, "Driver Reverse Engineering 101 Part II"**](https://eversinc33.com/2025/11/21/driver-reverse-engineering-101-part-ii-unpacking-a-vmprotected-kernel-driver) — kernel driver unpacking recipe (Phase A)
11. [**NaC-L, "Lifting Binaries Part 0"**](https://nac-l.github.io/2025/01/25/lifting_0.html) + [**banda LLVM-VMP Part 1**](https://hackyboiz.github.io/2025/09/11/banda/LLVM_based_VMP/en/) — current-gen LLVM lifting
12. [**Pushan (arXiv 2603.18355, 2026)**](https://arxiv.org/abs/2603.18355) — closest 2026 academic SOTA
13. [**GAMBA (Denuvo 2023)**](https://arxiv.org/abs/2305.06763) + [**gMBA (ACL 2025)**](https://arxiv.org/abs/2506.23634) — MBA simplification
14. [**Archie's Vanguard dispatch hooks**](https://archie-osu.github.io/2025/04/11/vanguard-research.html) + [**Xyrem's Guarded Regions**](https://reversing.info/posts/guardedregions/) — Vanguard-specific public state of the art
15. [**"If It Looks Like a Rootkit" (arXiv 2408.00500, ARES 2024)**](https://arxiv.org/pdf/2408.00500) — Vanguard architectural classification
16. [**Cisco Talos LLM-RE-sidekick blog**](https://blog.talosintelligence.com/using-llm-as-a-reverse-engineering-sidekick/) — agentic plumbing for our pipeline

---

## Gaps / things I couldn't find

Honest about search limits:

- **VATOR (2024) — could not verify.** No 2024 paper or tool by that name surfaced.
  The closest 2024 VMP work is Holger Unterbrink's Recon talk. The original entry
  in `devirt-state-of-art.md` may be a confabulation or an obscure preprint not
  indexed by Google. **Action: drop or cite explicitly.**
- **"Loophole 2023" — could not verify.** Same issue. The only "Loophole" hit in
  RE/security literature is an unrelated NLP paper. The original page's reference
  may be wrong. **Action: drop or cite explicitly.**
- **SAGA (2022) — could not verify.** Multiple frameworks/papers have "SAGA" in
  their name but none in VMP/virtualization-deobfuscation space. **Action: drop
  or clarify.** (Possibly the user was thinking of GAMBA, 2023.)
- **OffensiveCon 2024/25 specifically on VMP/anti-cheat** — none surfaced. The
  conference focuses on browser/kernel exploitation; VMP is not its beat.
- **DEF CON 32 (2024) anti-cheat-specific talk** — none clearly surfaced.
- **BlackHat US 2024/25 on VMProtect** — none clearly surfaced; AI/ML talks dominated.
- **Discord and Matrix RE communities** — known to exist (Mergen Discord, VTIL/NoVMP
  Discord) but content is not web-searchable. Pointer-only.
- **Pre-print VATOR / private trace-based devirt research** — there is likely
  unpublished work in industry (Denuvo, Microsoft, Riot itself, Cisco Talos)
  that we cannot see.
- **Riot internal tooling** — Vanguard is closed-source; we have no view into
  their internal devirt resistance testing.
- **The KSophon driver eversinc33 unpacked** — possibly nProtect / nProtect
  GameGuard family, but the post doesn't name the customer; couldn't confirm.
- **WebFetch was denied** in this session — could only use search-result summaries,
  not full-page fetches. Some claims may be slightly summarized; URLs are real but
  not deep-read.

---

## Cross-references

- [[devirt-state-of-art]] — original academic skeleton (this survey supersedes /
  extends it). **Recommended action: update that page to remove unverified VATOR /
  Loophole / SAGA citations or annotate them as "needs verification".**
- [[agentic-handler-classification]] — the LLM-classifier methodology; this survey
  confirms it sits in a public-research gap
- [[unpacking-vmprotected-driver]] — Phase A, sources confirmed
- (panda-as-devirt-substrate — page dropped, framework TBD) — Phase B/C; PANDA-for-devirt is an underused public idea
- [[vmp3-handler-zoo-vgk-sys]] — populated as we go; this survey gives it the
  literature backdrop
