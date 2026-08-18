# PANopticon — Project Scaffold

**Working title:** PANopticon: Deterministic Whole-System Analysis of Attestation-Aware Kernel Code via TCG-Level Platform Emulation

- **Status:** Scaffold / planning document
- **Owner:** Peter
- **Last update:** 2026-08-13

---

## 1. Contribution statement

The contribution is not a sandbox. It is a **recordable platform-security harness for QEMU/PANDA** that emulates enough of the modern Windows trust topology (TPM 2.0, Secure Boot, measured boot, Intel VMX, and the Hyper-V hypercall surface) to allow attestation-aware kernel code to load, initialize, and execute under deterministic record/replay.

The target category is **kernel-mode always-on attestation drivers**, not anti-cheat specifically. This category has converged across superficially different use cases — anti-cheat (Vanguard, EAC, BattlEye), EDR (Falcon, Defender, SentinelOne), commercial DRM (Denuvo's kernel components), enterprise DLP, and the weaponized hybrids (anti-cheat drivers being shipped as BYOVD tools by ransomware groups, e.g. CVE-2025-61155 / `GameDriverX64.sys` used by Interlock/Reynolds ransomware in early 2026). The harness analyzes all of them because the technical surface is the same.

Driver analysis is what the harness enables. The harness is the focus because the analyses are well-understood and well-documented (Daax, eversinc33, Xyrem, the secret.club corpus) — what doesn't exist is a substrate that lets me run those analyses against attestation-aware targets under deterministic replay. PANopticon sits at the previously-empty point in the design space: **recordable + attestation-aware**. The neighbors:

- KVM-backed VMI systems (DRAKVUF, HyperDbg) handle VBS-aware drivers but are not recordable.
- TCG-based record/replay systems (PANDA) are recordable but cannot satisfy attestation primitives that query the platform trust topology.
- Snapshot-fuzzing systems (wtf, Snapchange, SNAFUzz) sidestep the boot-time attestation problem by capturing post-attestation state, but they are not whole-system replayable.

This is a passion project, not dissertation work. The dissertation is largely done and unrelated. The project's success criterion is "did I learn something I wanted to learn and ship something other people can use." Publications, talks, and tool releases are bonuses — desirable but not constraints on the work plan.

### 1.1 Recordability is the entire delta

Worth stating plainly, because it's easy to lose and it partitions the whole project:

**Every neighbor system already has the platform surface.** Proxmox, VMware, plain KVM, HyperDbg, wtf, SNAFUzz — all of them provide TPM 2.0, Secure Boot, and (with varying reliability) VBS. Providing a TPM so Windows 11 will install is a solved, commoditized problem.

What none of them have is that surface *and* whole-execution determinism. Drop the recordability constraint and:

- T1 collapses to a config file (swtpm + OVMF 4m + pre-enrolled keys — Proxmox ships this)
- T2 collapses to "use KVM"
- T3 collapses to "run on real hardware"

The tiers exist only because the constraint is not dropped. Any time a tier's scope feels unclear, the disambiguating question is: *what does this need to look like for the guest's execution to remain byte-identical on replay?*

Concretely for T1: swtpm is a separate process communicating with QEMU over a socket. Under KVM nobody cares. Under rr2, every input crossing into the CPU must be journaled, and a socket response from an external process is exactly such an input. Managing TPM state as a snapshot-participating volume (Proxmox's model) is **not** the same as having it in the replay journal. T1's real content was never "get a TPM working" — it's "get the TPM's contribution to guest state into the recording."

---

## 2. The convergence thesis

The conceptual framing that anchors the broader project: **kernel-mode always-on attestation drivers have converged into a single functional category, and the technique transfer between the communities operating in that space is now triple, not bilateral.**

**Cheaters → malware techniques.** Hypervisor cheats (memN0ps's Illusion/Matrix as the public reference; Daax/iPower/ajkhoury/drew's emulation-detection work as the threat model), DKOM, manual mapping, syscall hooking via EFER, EPT-based hidden memory regions, DMA cheats through FPGA. Same toolkit as advanced malware authors, different target.

**Anti-cheats → EDR techniques.** Object callbacks, syscall instrumentation, kernel module enumeration, `.text`-section integrity checking, NMI-based stack walking. Dorner et al. (2024, "If It Looks Like a Rootkit and Deceives Like a Rootkit") quantifies this: FACEIT AC scores 5/5 on rootkit-likeness, Vanguard 4/5. The capability set is functionally identical to EDR products; the distinction is intent, not technique. The personnel transfer is real — Riot has explicitly hired malware-analysis and EDR backgrounds for the Vanguard team.

**Anti-cheat drivers → BYOVD weapons against EDRs.** The loop closes. CVE-2025-61155 (`GameDriverX64.sys`, HtAntiCheat family, October 2025): unprivileged-local IOCTL handler authenticates against a single hardcoded constant `0xFA123456`, lets any local process terminate arbitrary processes including EDRs. Interlock ransomware shipped "Hotta Killer" (a `polers.dll` that renames the driver to `UpdateCheckerX64.sys` and uses it to kill Fortinet EDR) in January 2026. Reynolds ransomware followed in February 2026. LaggyTMD's `nte-driver-analysis` documents successor drivers signed under new corporate vehicles retaining all five static-checkable primitives — still-shipping anti-cheat drivers that double as turnkey EDR-kill weapons.

What this means for PANopticon:

- The target corpus is the unified category, not "anti-cheat." EDR drivers, DRM drivers, BYOVD weaponized hybrids, and anti-cheat drivers all share enough technical surface that the same analysis pipeline handles them.
- The harness's transparency requirements are set by the union of detection techniques across all three communities, not just anti-cheat. Anti-cheats detect VMs via `rdtsc;cpuid;rdtsc` timing; EDRs detect anti-EDR tooling via driver-stomp signatures; ransomware-deployed BYOVD wants to evade EDR's hypothesis tests about its own driver provenance. The harness has to be transparent to all of these simultaneously.
- The adversary tooling explicitly mirrors the analyst tooling. HyperDbg (defensive: Karvandi et al., CCS 2022) and memN0ps's Illusion (offensive: secret.club, June 2025) are the same hypervisor primitive deployed for opposite purposes. DRAKVUF (defensive VMI) and VIC (Karkallis & Blasco, arXiv Feb 2025: offensive VMI for cheating) are the same thing. Whatever PANopticon builds will be repurposable by the other side, and what the other side builds is repurposable here.

This is the right framing for the whole project. Framing anti-cheat analysis as the deliverable was too narrow. The actual contribution is **a recordable analysis substrate for the kernel-mode attestation-driver category as a whole.**

---

## 3. Architecture

### 3.1 Layered view

```
┌─────────────────────────────────────────────────────────────┐
│  Stage 6: Agentic layer (MCP)                               │
│  - Replay-native tools: seek, query, bisect                 │
│  - Materialization: position → .dmp → WinDbg/Vol3/Ghidra    │
│  - Address normalization + session state + caching          │
├─────────────────────────────────────────────────────────────┤
│  Stage 5: Static analysis (Ghidra + GhidraMCP)              │
│  - Devirtualized binaries loaded post-handoff               │
│  - Claude Code drives annotation                            │
├─────────────────────────────────────────────────────────────┤
│  Stage 4: Memory forensics (Volatility3)                    │
│  - Periodic RAM dumps from replay                           │
│  - Kernel-context recovery: DRIVER_OBJECT, IRP, modules     │
├─────────────────────────────────────────────────────────────┤
│  Stage 3: Replay-time analysis (PANDA plugins)              │
│  - OSI / wintrospection                                     │
│  - vmp_dispatcher_detect, vmp_handler_cluster               │
│  - vm_pc_recover, pool_write_monitor, entropy_delta_dumper  │
│  - Taint, coverage, syscalls2                               │
├─────────────────────────────────────────────────────────────┤
│  Stage 2: Record (PANDA rr2)                                │
│  - Begin/end recording around trigger                       │
│  - Pre-trigger savevm snapshot for repeatability            │
├─────────────────────────────────────────────────────────────┤
│  Stage 1: Platform-security harness  ◄── THE CONTRIBUTION   │
│  - TPM 2.0 (swtpm w/ recordable integration)                │
│  - Secure Boot (OVMF, signed boot chain)                    │
│  - Measured boot (PCR extension chain)                      │
│  - TCG VT-x emulation (functional, recordable)              │
│  - Minimal Hyper-V hypercall surface for VBS init           │
├─────────────────────────────────────────────────────────────┤
│  Stage 0: PANDA / QEMU base                                 │
└─────────────────────────────────────────────────────────────┘
```

### 3.2 Tier structure of the harness contribution

The harness itself is internally tiered. Each tier is independently useful and provides a degraded-but-functional capability if higher tiers slip — so stopping at any tier leaves a working tool, not scaffolding.

| Tier | Component | Relative size | Capability gained |
|---|---|---|---|
| **T1** | TPM 2.0 + Secure Boot + measured boot, **journaled into rr2** | Small | Analysis of unprotected drivers under deterministic replay |
| **T2** | TCG-level Intel VMX (VT-x) emulation: VMCS, EPT, exit handlers used by Hyper-V; virtual IOMMU | Large | Guest hypervisors can initialize |
| **T3** | Hyper-V hypercall surface (TLFS) subset + enlightenments + MSR handling sufficient for VBS init and steady state | Large, poorly bounded | Full VBS-enforced drivers load and run |
| **T4** | DRTM (TXT/SKINIT) emulation | Open-ended | Drivers requiring real DRTM-rooted attestation |

Sizes are relative, not calendar estimates — T2 and T3 are each several times T1, and T3's bound depends on an empirical question I haven't answered yet (§9, Q2).

**The T2/T3 boundary is blurry, and T3 is the heavier side.** Evidence from Proxmox (§3.4): VBS failures there are not "VMX is missing" — VMX is real on KVM. They're missing enlightenments, MSR handling, IOMMU, and paravirtual surface. So functional VMX alone gets less of the way toward VBS-aware drivers than a clean tier split suggests. Don't plan as though finishing T2 means VBS-aware drivers mostly work.

T4 is honestly probably never reached; flag it as a known limit. T1 alone produces a working analysis stack against a large class of targets (most malware kernel components, older anti-cheats, EDR drivers that don't require VBS).

### 3.3 Agentic layer (MCP)

An MCP server over the replay session, so an LLM agent can drive the analysis loop: navigate the trace, dump state, analyze in WinDbg/Vol3/Ghidra, seek elsewhere, repeat.

#### Replay semantics ≠ live-debugging semantics

The key design decision: expose replay-native primitives, not a WinDbg emulation. Under rr2, execution is an immutable totally-ordered artifact and replay position is a coordinate. Consequences:

- **Breakpoints become queries.** "Break when RIP enters the dispatcher" is really "return all positions $p$ where $\text{RIP}(p) \in [a,b]$" — one scanning pass, cached forever. No trap, no continue.
- **Rollback is free.** A seek. Cost bounded by checkpoint density, not re-execution from zero.
- **Bisection works.** "When did this pool allocation first contain executable code?" is binary search over positions, $O(\log n)$ seeks. No live-debugging equivalent. Probably the single most valuable primitive to hand an agent, since "find the moment X became true" is most of what RE actually is.
- **Determinism means caching and reproducibility.** Same query at same position always returns the same answer, across sessions and agents. A recording + MCP server is a shippable artifact — someone else's agent gets a bit-identical environment.

Borrow WinDbg TTD's *vocabulary* (position notation, backward-step semantics) because agents have TTD in training data and it aliases well. Don't pretend there's a live target.

#### Crash-dump materialization

Rather than building adapters for WinDbg and Vol3 separately: at a chosen replay position, dump guest physical memory and synthesize a Windows kernel crash dump (`.dmp`) with correct headers — `_DUMP_HEADER64`, physical memory descriptor list, `KdDebuggerDataBlock` pointer, `DirectoryTableBase` from CR3.

WinDbg opens it natively in dump mode, giving symbol resolution against the pinned kernel build's PDBs plus `lm`, `!process`, `!drvobj`, `!devobj`, `!pool`, `!poolused`, `dt` against real types (`_EPROCESS`, `_DRIVER_OBJECT`, `_KPRCB`, VBS structures), and `!chkimg` for in-memory-vs-on-disk `.text` comparison (the exact driver-stomping check unKover implements). Vol3 reads the same file. Ghidra imports the carved module. **One materialization, three consumers.**

Division of labor:

| Tool | Owns |
|---|---|
| PANDA replay | Time navigation, execution/memory traces, taint, coverage |
| WinDbg (dump mode) | Kernel structure interpretation, symbols, `dt`/`!` extensions at a point in time |
| Volatility3 | Memory forensics, pool scanning, callback enumeration |
| Ghidra | Static code analysis of carved images, decompilation |
| MCP server | Coordination, address normalization, caching, session state |

Stepping is a replay operation, not a WinDbg operation. WinDbg never needs a live target.

#### Context economy

The failure mode nobody designs against and everybody hits. An agent has finite context; one uncapped `read_memory` destroys the session, and 10,000 single-steps burn the budget on turns while learning nothing.

Rules:

- **Hard output cap on every tool.** Return handles for drill-down, not full artifacts. `dump_create` returns a dump ID plus a summary (size, module list, notable regions), never bytes.
- **Summaries by default, detail on request.** `trace_find_execution` returns "1,847 hits across 12 call sites, top 5 by frequency: …" not 1,847 positions.
- **Prefer coarse intent-encoding tools** over fine tools the agent must compose. `find_first_execution_of_written_memory()` beats a thousand `step()` calls.
- **Analysis passes provide the exploration prior.** `pool_write_monitor`, `entropy_delta_dumper`, `vmp_dispatcher_detect` run once over the replay and give a ranked list of interesting positions. Without this, agents wander — no prior over which of $10^{12}$ instructions matter.

#### Address normalization

Four namespaces that all look like hex and all mean different things: guest virtual (per-ASID), guest physical, file offset in the on-disk PE, Ghidra image base. Canonical reference is `(replay_position, asid, virtual_address)`. One `addr_translate` tool converts among all four. Every tool that emits an address emits canonical form with module+offset annotation attached.

#### Tool surface (grouped — flat lists of 30 tools confuse agents)

- **Navigation:** `replay_open`, `replay_seek`, `replay_position`, `replay_bounds`, `replay_checkpoints`
- **Query (breakpoint replacement):** `trace_find_execution(addr_range | symbol)`, `trace_find_memory_access(range, r|w|x)`, `trace_find_first(predicate)` (bisection), `trace_calls(position_range)`
- **Point-in-time state:** `state_registers`, `state_read_memory` (capped), `state_disassemble` (capped), `state_backtrace`, `state_modules`
- **Materialization:** `dump_create(position, scope)`, `dump_windbg(dump_id, command)`, `dump_vol3(dump_id, plugin)`, `dump_to_ghidra(dump_id, module)`
- **Static:** `ghidra_decompile`, `ghidra_xrefs`, `ghidra_rename`, `ghidra_set_type` (existing GhidraMCP surface)
- **Passes:** `pass_run(name)`, `pass_results(name)`, `pass_interesting_positions()`
- **Working memory:** `note_add(position?, addr?, text)`, `note_list()` — agents lose their own findings across long sessions; give them a server-persisted scratchpad

#### Record-phase agency is a separate trust boundary

Everything above is replay-side and inert — nothing executes. Agent-driven *record* (start the service, send this IOCTL, click that button) means a live guest with live malware and an LLM deciding what to poke. Different risk posture, different isolation requirements. Defer; keep record-phase harnesses human-scripted initially.

### 3.4 Proxmox as reference config and diagnostic lab

Proxmox VE is not a hypervisor — it's a Debian-based management appliance over QEMU/KVM. It does not use libvirt; its own Perl stack (`qemu-server`) reads a flat config at `/etc/pve/qemu-server/<vmid>.conf` and generates a QEMU command line directly. It's useless as a substrate for PANopticon (KVM-based, no record/replay concept, owns the QEMU invocation and storage layer) but useful in two specific ways.

#### What Proxmox already does — copy this, don't rediscover it

Proxmox has had first-class vTPM since PVE 7.0-13 (September 2021).

| Capability | Config |
|---|---|
| vTPM (swtpm) | `qm set <vmid> -tpmstate0 <storage>:1,version=v2.0` — 4M managed volume, v1.2 and v2.0 both supported |
| Secure Boot | `qm set <vmid> -efidisk0 <storage>:1,format=<fmt>,efitype=4m,pre-enrolled-keys=1` |
| MS CA generation | `ms-cert=<2011\|2023\|2023k\|2023w>` — `2023k` = MS UEFI CA 2023 + Windows UEFI CA 2023 + MS Corp KEK 2K CA 2023 |
| Machine type | q35 + OVMF required; `efitype=2m` is legacy and cannot do Secure Boot |

**The extraction move:** `qm showcmd <vmid> --pretty` prints the exact `qemu-system-x86_64` invocation. For a working Win11 + TPM + Secure Boot VM, that output *is* the known-good flag set — `-chardev socket,id=chrtpm` / `-tpmdev emulator` / `-device tpm-crb` / OVMF `-drive if=pflash`, correctly ordered with the swtpm socket wired. Strip the Proxmox storage paths, port to PANDA, delete the Proxmox box. (`args:` in the VM config passes raw QEMU arguments through verbatim, which is how people bolt on `-cpu host,hv_passthrough,level=30` when the schema doesn't expose something.)

What Proxmox genuinely adds over raw QEMU is plumbing, not hypervisor capability: supervising the per-VM `swtpm` process, managing TPM state and OVMF vars as storage volumes (create/snapshot/backup/migrate), and doing it across a cluster.

#### What Proxmox does not do

- **Recordable TPM state.** State-as-a-volume gives snapshot participation, not journal participation. `swtpm` still runs as a separate process over a socket, and its state is synced to the volume at VM start/stop rather than atomically with a QEMU `savevm`. This is the T1 problem, untouched.
- **Reliable VBS/HVCI in guests.** Known sore spot even with real hardware VT-x underneath. Win11 24H2 guests with `cpu: host` commonly report VBS "Enabled but not running" in `msinfo32` despite group policy forcing it, while identical VMs work under VMware. Getting it up requires CPU flag surgery (`hv_passthrough`, `level=30`, sometimes `-waitpkg`, ignoring MSRs per the nested-virt docs) and often setting vIOMMU to VirtIO — which does let VBS start but causes very high CPU and an undriveable PCI device. Community consensus is that nested VBS on 12–14th gen Intel under KVM is hit-or-miss and bare metal is the reliable path.
- **DRTM / Secure Launch.** Has to be left disabled. Consistent with T4 being out of reach everywhere.
- **Physical TPM passthrough.** Deliberately not supported; sharing the host TPM is a bad idea since most are CPU-embedded.
- **Some storage backends.** TPM state on ZFS-over-iSCSI fails at start (`swtpm_setup --tpmstate`); the volume needs a backend swtpm can treat as a normal directory.

#### Two consequences for the plan

**1. vIOMMU is a missing requirement.** VBS wants an IOMMU for its DMA-protection platform security level, and on Proxmox it's often the difference between "enabled but not running" and actually starting. Nothing in T1/T2 currently accounts for emulating one. Add to T2 scope.

**2. The T2/T3 boundary is blurrier than the tier table implies.** The failure modes on Proxmox are *not* "VMX is missing" — VMX is real there. They're missing enlightenments, MSR handling, IOMMU, and Hyper-V paravirtual surface. That's all T3 work. So T2 (functional VMX in TCG) gets less of the way toward VBS-aware drivers than assumed, and more effort lands in T3.

**Diagnostic use:** this makes Proxmox a cheap lab for the T3 empirical question. Stand up a Windows guest with VBS half-working and instrument *why* it refuses to start — which hypercalls fail, which enlightenment bits are missing. Faster and cheaper than the Intel PT tracing approach in Phase 3, and requires none of PANopticon to exist first.

### 3.5 Out-of-scope decisions (explicit)

Scope boundaries called out up front so they're not silent assumptions:

- **DRTM-rooted attestation.** Drivers that demand a real TXT/SKINIT-rooted measurement chain cannot be fooled by T1–T3 alone. Structural limit, not engineering gap. Document it; don't fight it.
- **Performance fidelity.** The harness's VMX implementation is functional, not performant. VBS guest under PANDA will be slow. Record/replay decouples recording wall time from analysis depth, so this is fine.
- **Microarchitectural side channels.** gem5/ChampSim territory. Handed off to those tools for region-of-interest microarchitectural studies if it ever comes up.

---

## 4. Workstream breakdown

Phases are dependency-ordered, not calendar-ordered. Each phase ends with a capability or artifact worth stopping at. No estimates of months/quarters because passion-project timelines aren't predictable; the real constraint is interest plus weekends.

### Phase 0 — Foundation

**End state:** PANDA building, Windows guest booting, baseline round-trip on an unprotected driver.

- [ ] Build PANDA from source; reproduce the published FreeBSD record/replay example
- [ ] Build a Windows 10 22H2 QEMU guest, pin the build for offset stability
- [ ] Verify `osi` + `wintrospection` plugin offsets against the chosen guest build; patch if stale
- [ ] Write a minimal test driver (HEVD-style or trivial signed via test-signing) and an IOCTL harness
- [ ] Validate record → replay → plugin analysis round-trip
- [ ] Establish PDB symbol cache for the pinned kernel build

**Artifact:** Reproducible pipeline on a known driver; trace size and overhead numbers. Worth a blog post if anything noteworthy comes out of getting PANDA up and running in 2026.

### Phase 1 — T1 harness

**End state:** Measured boot recorded and replayable; Windows guest passes through Secure Boot under PANDA.

The platform config is a solved problem (see §3.4) — lift it from Proxmox rather than rediscovering it. The novel work is entirely in making TPM state part of the recording.

- [ ] Stand up a throwaway Proxmox box; create a Win11 VM with TPM 2.0 + 4m EFI disk + pre-enrolled keys; confirm health check passes and BitLocker seals
- [ ] `qm showcmd <vmid> --pretty` → harvest the known-good QEMU flag set; strip Proxmox storage paths; port to the PANDA invocation
- [ ] Verify Windows sees TPM 2.0 and Secure Boot enforces under PANDA/TCG (not KVM)
- [ ] Capture a record/replay session through full measured boot; verify PCR values match a real machine bit-for-bit
- [ ] **The actual T1 problem:** resolve swtpm-state recordability — journal swtpm socket responses as non-deterministic inputs, or reimplement TPM 2.0 as an in-QEMU device with recordable backing (§9, Q1)

**Artifact:** First credible writeup target. Recordable measured-boot is genuinely novel and a short post or REcon-style talk falls out naturally. Could also fit PPREW or a Hardwear.io short if interest aligns.

### Phase 2 — Analysis plugins

**End state:** VMProtect-specific analysis stack working against unprotected-but-virtualized targets.

Runs in parallel with Phase 1 — analysis primitives don't depend on harness tier.

- [ ] `pool_write_monitor` plugin: track allocations made by the target driver loader path; emit events on W→X transitions
- [ ] `entropy_delta_dumper` plugin: periodic per-region entropy snapshots; trigger memory dumps on entropy transitions
- [ ] `vmp_dispatcher_detect` plugin: identify VMProtect dispatch sites via dynamic CFG analysis. Identify $u^* = \arg\max_u |\{v : (u,v) \in E\}| \cdot \min_{(u,v)} w(u,v)$ — high fan-out plus uniform edge weight
- [ ] `vmp_handler_cluster` plugin: cluster basic blocks reached from the dispatch site by side-effect signature
- [ ] `vm_pc_recover` plugin: identify the virtual PC register by behavioral signature
- [ ] Trace schema (SQLite or JSON Lines) — `(replay_pos, vPC, native_PC, handler_class, side_effects)`

**Artifact:** Open-source plugin suite. Each plugin can ship and be written up independently. The full set against a real VMProtect-protected driver is a strong REcon talk; the underlying detection algorithm could fit at CheckMATE if the academic version is worth writing.

### Phase 3 — T2 harness: TCG VT-x

**End state:** A guest hypervisor (small teaching one first, real Hyper-V eventually) initializes under PANDA.

- [ ] Cheap first pass: stand up a Proxmox Win11 guest with VBS half-working and instrument why it fails (§3.4). Faster than PT tracing and needs nothing built.
- [ ] Empirically trace what VMX subset Hyper-V actually uses during initialization via Intel PT on real hardware
- [ ] Implement VMCS shadowing in TCG
- [ ] Implement VMLAUNCH / VMRESUME / VMEXIT state transitions
- [ ] Implement EPT walker (second-level address translation on top of TCG's existing software MMU)
- [ ] Implement the VM-exit reasons Hyper-V depends on (CR access, MSR access, EPT violation, CPUID, hypercall)
- [ ] Virtual IOMMU — VBS wants one for its DMA-protection platform security level; on Proxmox this is often the difference between "enabled but not running" and actually starting
- [ ] Test: HyperPlatform or SimpleVisor initializes under the harness
- [ ] Test: Hyper-V itself initializes

**Artifact:** This is where the project's most novel systems work lives. Even stopping here, the work would fit a venue like RAID, ACSAC, VEE, or EuroSec — or write it up as a long-form REcon talk. The empirical Hyper-V hypercall trace is itself an interesting standalone artifact.

### Phase 4 — T3 harness: Hyper-V hypercall surface

**End state:** Windows boots with `bcdedit /set hypervisorlaunchtype auto` under the harness; VBS reports as running; HVCI policy installed.

- [ ] Read Xyrem's HyperDeceit source carefully — substantial fraction of the work is already done (§9, Q2)
- [ ] Implement `HvCallGetVpRegisters`, `HvCallSetVpRegisters` for the VTL-relevant register set
- [ ] Implement the VP-assist page and SynIC machinery to the minimum extent needed
- [ ] Implement enough of the partition model that VTL0 and VTL1 are distinct partitions
- [ ] Plausible attestation responses for queries from secure kernel (not DRTM-rooted; that's T4)
- [ ] Test: `msinfo32` reports VBS as running; HVCI policy is enforced from VTL0's perspective

**Artifact:** Reach state for the project. VBS-enforced anti-cheat drivers analyzable end-to-end. Multiple writeup angles: the harness itself, the empirical hypercall surface characterization, end-to-end driver analyses on Stratum-C targets.

### Phase 5 — Driver studies

**End state:** Concrete writeups against real targets.

- [ ] Stratify the corpus by tier requirement:
  - **Stratum A (T1):** Unprotected commercial drivers, older anti-cheat (legacy EAC, BattlEye variants), commodity malware kernel components
  - **Stratum B (T1+T2):** VBS-aware but not VBS-enforcing drivers; most current EDR drivers; commercial DRM
  - **Stratum C (T3):** Current Vanguard, modern VBS-enforced anti-cheat
  - **Stratum D (T4, deferred):** DRTM-attesting drivers
- [ ] Pick 1–3 targets per available stratum and analyze end-to-end
- [ ] Strong candidate first targets: CVE-2025-61155-family drivers (HtAntiCheat / `GameDriverX64.sys` and successors) — analyzable simultaneously as anti-cheat artifact, vulnerable driver, and ransomware weapon
- [ ] Each end-to-end analysis is one writeup

**Artifact:** A portfolio of writeups, each independently valuable.

### Phase 6 — MCP agentic layer

**End state:** An LLM agent can drive a full analysis loop against a recording without human hand-holding.

Runs in parallel with Phases 2+ — the MCP layer only needs Phase 0's replay round-trip to start being useful, and it gets more useful as passes and harness tiers land.

- [ ] Replay session server: `replay_open` / `seek` / `position` / `bounds`, holding session state across MCP calls
- [ ] Checkpoint strategy — density vs. disk tradeoff determines seek latency; benchmark before committing
- [ ] Scanning-pass infrastructure for the query tools (`trace_find_execution`, `trace_find_memory_access`), with results cached per-recording
- [ ] `trace_find_first(predicate)` bisection primitive — highest-value single tool
- [ ] Crash-dump synthesizer: replay position → valid `_DUMP_HEADER64` + physical memory descriptors → `.dmp` that WinDbg and Vol3 both open
- [ ] WinDbg dump-mode bridge (`dump_windbg(dump_id, command)`) — likely via `cdb.exe` subprocess or pykd
- [ ] Vol3 bridge (`dump_vol3(dump_id, plugin)`)
- [ ] Ghidra bridge — carved-module import into a project; reuse existing GhidraMCP surface for decompile/xref/rename/set_type
- [ ] `addr_translate` across `(replay_pos, asid, va)` / GPA / file offset / Ghidra address
- [ ] Output caps and summary-with-handle discipline on every tool
- [ ] `pass_interesting_positions()` — the exploration prior, fed by Phase 2 plugins
- [ ] Agent scratchpad (`note_add` / `note_list`) persisted server-side

**Artifact:** The agentic loop is itself a demonstrable capability and a natural talk. "Time-travel debugging as an MCP surface" is a distinct contribution from the harness, and one the RE community would care about independent of the VBS work.

**Deferred:** record-phase agency (agent driving a live guest). Separate trust boundary; keep record harnesses human-scripted at first.

---

## 5. Risk register

| Risk | Probability | Impact | Mitigation |
|---|---|---|---|
| PANDA's `wintrospection` offsets stale for current Windows builds | High | Medium | Pin guest to a known-supported build; or contribute offsets upstream |
| swtpm state recordability harder than expected | Medium | Medium | Fallback: in-QEMU TPM device with native recordable backing |
| TCG VT-x emulation scope expands unboundedly | High | High | Empirical scope: only implement what Hyper-V actually invokes during boot; trace first, then implement |
| Hyper-V hypercall surface too large to implement | Medium | High | T1 + T2 alone is a working tool; T3 is the stretch goal |
| Vanguard refuses to load even with T3 due to DRTM | Medium | Medium | Document as T4 future work; Stratum C drivers without DRTM will still validate T3 |
| PANDA project maintenance lag — upstream slow to accept patches | High | Low | Maintain a project fork; upstream opportunistically |
| Legal/ToS framing for specific commercial anti-cheats | Low | Medium | Personal project, not employer work. DMCA 1201(f) interoperability and (j) security research exemptions cover this. Worth reading specific anti-cheat ToS before publishing analysis. |

---

## 6. Related work — workshops, non-academic venues, and personal-research blogs

The interesting work in this space is overwhelmingly *not* in venues like S&P or USENIX Security. The signal is in REcon, OffensiveCon, Hexacon, SSTIC, Hardwear.io, HITB, the CheckMATE workshop at CCS, and a tight cluster of well-known personal blogs. The blogs are *primary literature*, not gray literature — much of it predates the academic engagement by years.

### 6.1 Personal-research blogs (primary literature)

These are reference-quality sources. Treat as primary, not gray.

**Xyrem (reversing.info).** Two posts, both foundational. **Guarded Regions** dissects Vanguard's PML4-cloning shadow page table technique: Vanguard clones the game's PML4, writes its own entry into a free slot, and uses the cloned mapping to access guarded memory only from whitelisted threads. PoC: Yumekage. **HyperDeceit** (https://reversing.info/posts/hyperdeceit/) is a working implementation of substantial parts of the Hyper-V hypercall surface — Xyrem reverse-engineered the `HVCallEntry_t` structure from `hvix64.exe`/`hvax64.exe`, enumerated all 239 hypercalls, and built a library that intercepts hypercalls (and emulates them on hosts where Hyper-V isn't running) compatible with KPP and VBS if loaded before they initialize. **Treat HyperDeceit as a reference implementation for substantial parts of T3.** The reversed structures and the implemented emulation of `HvlpTryConfigureInterface`, `HvlpSetupBootProcessorEarlyHypercallPages`, `HvlpDetermineEnlightenments`, and the `HAL_INTEL_ENLIGHTENMENT_INFORMATION` structure are precisely the empirical reversing work T3 needs.

**eversinc33 (eversinc33.com).** Driver Reverse Engineering 101 Part I (static analysis) and Part II (VMP unpacking the KSophon anti-cheat driver). Companion project **unKover** (https://github.com/eversinc33/unKover) is an anti-rootkit *driver* that implements the canonical anti-cheat / EDR detection surface: NMI callbacks stack-walking every core for unbacked-memory pointers, APC stackwalks per system thread, system-thread start-address checks, `DriverEntry`-points-to-unbacked-memory enumeration, `.text` section in-mem vs on-disk comparison. Use as a *target* for PANopticon (to validate the analysis pipeline against a known-instrumented driver) and as a *spec* for what techniques the harness must be transparent to.

**Daax (revers.engineering).** The deepest single resource. Three references to cite:

1. The 2020 secret.club post **"How anti-cheats detect system emulation"** (with iPower, ajkhoury, drew) — the foundational reference for what anti-cheats actually probe for: `rdtsc;cpuid;rdtsc` timing, `vmread` for `#UD`, side-channel cache attacks, WoW64 descriptor table mishandling. This is the *adversary's threat model against PANopticon*, written down. Karkallis & Blasco's VIC paper (2025) validates that the findings still hold five years later.
2. February 2024 post on **alternatives to Windows Object Callbacks** — anti-cheats/EDRs lean heavily on the Object Callbacks API as their primary instrumentation primitive; Daax demonstrates achieving equivalent observability without registering the callbacks anti-cheats look for. Important for understanding the detection-evasion arms race.
3. 2025 post on **sentinel-based fault injection for code tracing**, with the historical framing (the technique is old — trap-flag single-stepping is from the 8086).

**memN0ps (memn0ps.github.io and secret.club, June 2025).** Two Rust hypervisors with full source:

- **Matrix** (Type-2, kernel driver): dual-EPT context switching, PatchGuard-compatible hidden inline hooks, hidden SSDT syscall hooks via EFER trapping, stealthy execution redirection via trampoline without modifying guest memory.
- **Illusion** (Type-1, UEFI bootkit): single-EPT-per-logical-processor, execute-only shadow pages combined with VMCALL and Monitor Trap Flag (MTF) single-stepping for instruction replay. Framed offensively but technically equivalent to defensive primitives.

The June 2025 secret.club post ("Hypervisors for Memory Introspection and Reverse Engineering") is the public writeup. memN0ps's about page also describes a **private Hyper-V hyperjacking framework (2023-2025)** that injects into Microsoft Hyper-V at boot via UEFI bootkit and hooks the VMEXIT handler — directly adversarial to the T2/T3 contribution and worth understanding.

**momo5502 / Maurice Heumann.** Two pieces: "Reverse Engineering Integrity Checks in Black Ops 3" (2022, on the Arxan-protected integrity stack — different protector family than VMProtect, important for diversifying the target corpus) and "Detecting Hypervisor-Assisted Hooking" (canonical reference on what gives away an EPT hook: TLB anomalies, MTF artifacts, CPUID timing). Heumann's work is the test suite for whether the harness's hooking primitives are actually transparent.

**ssno (ssno.cc).** Treyarch Anti-Cheat (TAC) reversing series for Call of Duty: Black Ops Cold War. Useful as a data point that **not every anti-cheat uses VMProtect** — TAC and several other AAA-game anti-cheats use Arxan, which has a different structure (integrity-check overlays, code self-modification) rather than VM-based virtualization. The analysis pipeline must handle both.

**LaggyTMD (`nte-driver-analysis`).** Most recent and most directly relevant to the convergence angle. Driver-by-driver verdict-style analysis of post-CVE-2025-61155 HtAntiCheat-family drivers, documenting that anti-static-analysis cosmetic changes (stack-string API names, dynamic `MmGetSystemRoutineAddress` resolution) do not address the underlying privilege-escalation primitives. This is the BYOVD-analysis style that bridges anti-cheat research and EDR-defense research.

**secret.club (collective).** Long-running, multi-author. Relevant tagged collections: `anti-cheats`, `hypervisors`, `easy-anti-cheat`, `battleye`, `vmprotect`. Members include Daax, iPower, vmcall, namazso, can1357 (VTIL, NoVmp), drew, ajkhoury, memN0ps.

**back.engineering (Daax + collective).** "AMD-V Hypervisor Development" series; the canonical reference for SVM-side hypervisor work. Less directly relevant for Intel-focused PANopticon but important for AMD platform coverage.

**adrianyy (`adrianyy/EACReversing`).** EasyAntiCheat reversing repository.

**Archie (archie-osu.github.io).** "Inside Riot Vanguard's Dispatch Table Hooks" (April 2025).

**Satoshi Tanda (tandasat.github.io).** CVE-2024-21305 writeup co-authored with Andrea Allievi (Microsoft Core OS engineer) — the most technical public reference on HVCI internals. `hvext.js` WinDbg extension. Tanda also teaches the OffensiveCon "Hypervisor Development for Security Analysis" training (last public class second half of 2026).

**Connor McGarr.** "Exploit Development: No Code Execution? No Problem! Living The Age of VBS, HVCI, and Kernel CFG." Canonical practical reference.

**hackyboiz (2025-09-11).** "LLVM based VMProtect Devirtualization" — SSA-LLVM-IR approach to devirtualization, demonstrating MBA simplification via LLVM passes (constant propagation + DCE).

**j00ru (Mateusz Jurczyk).** Windows Registry vulnerability series, OffensiveCon 2024. Tangential but useful context for the broader Windows kernel attack surface.

### 6.2 The HyperDbg lineage (academic + tool)

**HyperDbg** (Karvandi et al., CCS 2022) is the closest existing academic system to PANopticon and the most important comparison point. Custom KVM-free hypervisor on top of Intel VT-x + Intel PT, EPT-based hidden hooks, TLB-splitting for read/write breakpoints invisible to the guest, hardware-based instruction emulation, Intel TSX as a fast page-validity check. Open source, actively maintained, multiple builds.

Follow-ups:
- **"The Reversing Machine: Reconstructing Memory Assumptions"** (Karvandi et al., arXiv 2405.00298, 2024)
- **"hwdbg: Debugging Hardware Like Software"** (Karvandi et al., EuroSec 2025) — the EuroS&P-adjacent workshop

**HyperDbg vs. PANopticon comparison should be explicit in the evaluation.** Same problem class, different points on the Pareto frontier:

| | HyperDbg | PANopticon |
|---|---|---|
| Speed | Near-native (bare-metal hypervisor) | Slow (TCG emulation) |
| Recordability | None | Whole-system rr2 |
| VBS-aware drivers | Yes (real hardware) | Yes (T3 harness) |
| Plugin model | C++ hooks via custom API | PANDA plugins (C/C++/Python) |
| Whole-system replay | No | Yes |

This is the right framing for both — neither dominates the other; they're complementary tools for different analyses.

### 6.3 The VIC paper (the offensive twin)

**Karkallis & Blasco, "VIC: Evasive Video Game Cheating via Virtual Machine Introspection"** (arXiv 2502.12322, Feb 2025). Inverse-perspective paper validating the convergence thesis. Run games inside KVM, use LibVMI/KVMI from outside the VM to read/write game memory and inject mouse/keyboard events. Tested against Fortnite, TF2, BlackSquad. Discusses Xen `altp2m` (multiple EPTs) as a stealthier alternative. Cites and validates Daax et al.'s 2020 emulation-detection paper. Significance: PANopticon's analysis primitives are the same primitives an adversary would use to *implement* cheats. The work is dual-use by construction, and the published academic version of the adversary's perspective exists.

### 6.4 The CheckMATE workshop (ACM CCS)

The natural academic venue for anti-cheat / MATE-attack work. Full programs:

**CheckMATE 2024** (Salt Lake City, co-located with CCS 2024):
- Collins, Poulopoulos, Muench, Chothia: **"Anti-Cheat: Attacks and the Effectiveness of Client-Side Defences"** — 80-website market analysis, $12.8M–$73.2M annual revenue estimate, anti-cheat-defense survey across 11 games.
- Schwarzbeck, Novac, Philippsen: low-overhead LLVM dynamic watermarks.
- Schulze, Lindenmeier, Röckl, Freiling: **IlluminaTEE** — MATE attacks from within ARM TrustZone.
- Faingnaert et al.: **K-Hunt++** — improved dynamic crypto key extraction.

**CheckMATE 2025** (Taipei, co-located with CCS 2025):
- **"Battling The Eye: Exploring the Anti-Cheat Techniques of BattlEye"** — most recent academic anti-cheat work.
- Altamura, Bragastini, Campion, Dalla Preda: **"Assessing the Effectiveness of the Tigress Obfuscator Against MOPSA and BinaryNinja"**.
- Bellec, Menguy, Recoules, Bardin (CEA group): backward-bounded symbolic execution + lattice-based property for code understanding.
- Menguy, Attias, Bellec, Recoules, Bardin: **Xyntia** — bridging black-box deobfuscation and program synthesis.

Note: **Bardin's group at CEA** (Sébastien Bardin) is producing the most rigorous current published work on deobfuscation. Xyntia is a strong reference / competitor for the synthesis-based devirtualization approach that would sit downstream of PANopticon's handler-recovery output.

### 6.5 REcon (Montreal)

REcon is the natural primary venue for the per-target writeups.

**REcon 2024:**
- Holger Unterbrink (Cisco Talos): **"Architecture Analysis of VMProtect 3.8: Demystifying the Complexity"** — symbolic execution and DBI for devirtualization of current VMProtect. Extends Salwan's work.

**REcon 2025 speakers (full list of relevant ones):**
- Andrei Lutas (Bitdefender): **"HyperVinject: Making Virtual Machine Code Injections as Simple as Process Injections"** — VMI for code injection; methodologically adjacent.
- Holger Unterbrink: **"Attacking modern software protection with Dynamic Binary Instrumentation"** — follow-up to 2024.
- Nicolò Altamura & Tim Blazytko: **"Breaking Mixed Boolean-Arithmetic Obfuscation in Real-World Applications"** — MBA is the downstream problem after VMP handler recovery. Blazytko's prior work (Tigress, MBA-Blast) is canonical.
- Dr. Baptiste David (ERNW): **"WinpMem: Volatility's driver that lets malware volatilize"** — directly relevant to the Vol3 integration.
- John McIntosh: **"Offensive Security Tool Development with Ghidra"**.

**REcon 2025 trainings:**
- Corentin Bayet & Bruno Pujos (REverse Tactics): **"Bug Hunting in Hypervisors"** — Pwn2Own 2020/2022/2024 VM-escape researchers. Talks at EkoParty 2020, GreHack 2023/2024. Inverse perspective on what to implement.
- Yarden Shafir: Windows Internals for Reverse Engineers.

### 6.6 OffensiveCon (Berlin)

**OffensiveCon 2024:** j00ru Windows Registry exploitation; Walter Benjamin / UEFI talk; Android Binder; Samsung Galaxy A boot chain (Quarkslab).

**OffensiveCon 2025:**
- Bayet & Pujos (REverse Tactics): **"From Pwn2Own Vancouver 2024: VirtualBox VM Escape + Windows Kernel LPE"** — full host compromise from a controlled guest. Highest-quality public documentation of VirtualBox internals and one of the better Hyper-V-adjacent VM-escape writeups.
- Multiple Kernel Streaming / KTM Windows kernel attack surface talks.

**Tanda's training: "Hypervisor Development for Security Analysis"** — UEFI-based Intel VT-x thin hypervisor from scratch. Memn0ps cites this as an inspiration. Next public class: H2 2026.

### 6.7 Hexacon (Paris), SSTIC (Rennes), Hardwear.io, HITB

**Hexacon 2024 / 2025:** Heavy emphasis on Pwn2Own kernel and VirtualBox/Hyper-V escapes; multiple Korean teams. Hexacon 2024 included Pedro Pinto on Linux kernel KernelCTF (CVE-2024-41010 → use-after-free → pipe_buffer exploitation); Kernel Streaming bug pattern that won Pwn2Own Vancouver 2024.

**SSTIC 2024 / 2025 (French academic-adjacent):**
- Synacktiv: **"Analyzing the Windows kernel shadow stack mitigation"** (SSTIC 2025) — context for what new mitigations the harness has to satisfy when emulating recent Windows kernel builds.
- Quarkslab: **"Tame the (q)emu: debug firmware on custom emulated board"** (SSTIC 2024) — directly relevant to T1 work on firmware-side guest provisioning.
- Quarkslab has a long history at SSTIC; their `conf-presentations` repo is the best single index.

**Hardwear.io.** More hardware-focused; less directly relevant unless the gem5 microarchitectural side study happens. Webinar series includes Stephane Duverger on QEMU-based embedded kernel emulation for security assessment.

**HITB.** Solid track of Windows kernel and hypervisor work historically; check archives but not the highest-signal venue for this specific area.

### 6.8 Mid-tier academic venues

**RAID** (International Symposium on Research in Attacks, Intrusions, and Defenses). Historically receptive to whole-system analysis work. The DRAKVUF lineage published here. Relevant 2024 paper: Botacin, "What do malware analysts want from academia? A survey on the state-of-the-practice."

**ACSAC** (Annual Computer Security Applications Conference). Right venue for "I built this thing, here's the evaluation against real targets" papers. Spider (ACSAC 2013) is the canonical hardware-virtualization-for-instrumentation paper to cite.

**DIMVA, EuroS&P, EuroSec.** EuroSec 2025 published `hwdbg`. The EuroS&P / EuroSec axis is the right academic home for the systems-paper version of the harness.

**ASIA CCS, AsiaCCS workshops.** CheckMATE alternative if calendar clashes.

### 6.9 The BYOVD landscape (convergence-thesis evidence)

The most recent and directly relevant cluster, tying anti-cheat drivers into ransomware tooling.

- **CVE-2025-61155** (`GameDriverX64.sys`, HtAntiCheat family) — October 2025, hardcoded `0xFA123456` IOCTL auth, arbitrary process termination.
- **Interlock ransomware "Hotta Killer"** (Fortinet, January 2026) — `polers.dll` shipping the renamed anti-cheat driver as an EDR-kill tool.
- **Reynolds ransomware** (February 2026) — same driver family.
- **LaggyTMD's `nte-driver-analysis`** (Feb 2026) — public driver-by-driver verdict analysis of successor drivers with cosmetic anti-static-analysis changes but unchanged primitives.
- **EDRKillShifter** (Sophos, ESET) — earlier BYOVD-via-vulnerable-driver tool; the TfSysMon driver case.
- **Microsoft Vulnerable Driver Blocklist** (HVCI-integrated) — December 2024 update added TrueSight variants; this is the defensive infrastructure that PANopticon analysis would feed into.
- **HookChain** (M4v3r1ck, arXiv 2024) — IAT hooking + dynamic SSN resolution + indirect syscalls; EDR-evasion paper relevant for the EDR side of the convergence story.

### 6.10 Tools to compare against / build on

| Tool | Layer | Recordable | VBS-aware | Notes |
|---|---|---|---|---|
| PANDA | Emulator + plugins | ✓ | ✗ | Base; needs T1–T3 extensions |
| HyperDbg | Bare-metal hypervisor | ✗ | ✓ | Closest academic comparison |
| DRAKVUF | Xen VMI | ✗ | partial | Mature; Beierlieb et al. (Electronics 2025) benchmarked breakpoint techniques |
| wtf | KVM/Bochs snapshot | snapshot | ✓ post-attest | TOB Testing Handbook chapter Apr 2025 |
| SNAFUzz (FKIE-CAD) | Custom hypervisor + emulator | snapshot + det. emu | ✓ | Closest architectural analog; multiple CVEs |
| Snapchange (AWS) | KVM-backed | snapshot | ✗ Linux | Reference for KVM-vs-emu tradeoffs |
| Nyx / kAFL | Intel PT-based | snapshot | ✓ post-attest | Hardware-trace alternative |
| HyperDeceit (Xyrem) | Hyper-V hypercall hook | n/a | n/a | Reference impl of T3 surface |
| Illusion / Matrix (memN0ps) | Type-1/2 hypervisor (Rust) | ✗ | ✓ | Reference impl of EPT hooking |
| hyper-reV (noahware) | Hyper-V parasite | ✗ | ✓ | Alternative: parasitize real Hyper-V |
| VTIL (can1357) | IR | n/a | n/a | Candidate devirtualization IR |
| NoVmp (can1357) | VMP static devirtualizer | n/a | n/a | Direct VMP reference |
| Titan | VMP devirtualizer | n/a | n/a | LLVM-based reference |
| Xyntia (Bardin's group) | Black-box deobfuscation + synthesis | n/a | n/a | Downstream deobfuscation; CheckMATE 2025 |

### 6.11 Microarchitectural-adjacent (out of scope but cite)

**gem5** for region-of-interest microarchitectural studies. **ChampSim** for cache/BP-only studies. The arXiv 2501.03427 paper on TCG performance improvement is relevant if the T2/T3 implementation hits TCG IR bottlenecks.

---

## 7. Comparison to existing systems

| System | Recordable | VBS-aware | Kernel-mode | OS coverage | Notes |
|---|---|---|---|---|---|
| PANDA (as-is) | ✓ | ✗ | ✓ | Win/Lin/And | The base |
| DRAKVUF | ✗ | partial | ✓ | Win/Lin | Xen+VMI; VBS-incompatible |
| HyperDbg | ✗ | ✓ | ✓ | Win | Bare-metal Intel VT-x + PT; closest academic comparison |
| Illusion / Matrix (memN0ps) | ✗ | ✓ | ✓ | Win | Rust hypervisors; reference EPT-hooking impl |
| HyperDeceit (Xyrem) | ✗ | partial | ✓ | Win | Hypercall hook lib; reference T3 surface |
| wtf | snapshot only | ✓ (post-attest) | ✓ | Win | Snapshot fuzzing; not whole-system replay |
| SNAFUzz | snapshot+det. emu | ✓ | ✓ | Win 11 | Closest competitor; not boot-replay |
| Nyx / kAFL | snapshot only | ✓ (post-attest) | ✓ | Win/Lin | Intel PT-based |
| Snapchange | snapshot only | ✗ (Linux focus) | partial | Linux | KVM-backed |
| VIC (Karkallis & Blasco) | ✗ | ✓ | ✓ | (game guest) | Offensive twin: VMI for cheating |
| Proxmox VE / VMware / plain KVM | ✗ | partial (flaky nested) | n/a | Win/Lin | Not analysis tools; reference platform config only (§3.4) |
| **PANopticon (target)** | ✓ | ✓ | ✓ | Win | **Empty cell in this table** |

**The Recordable column is the only one that isn't commoditized.** Every row above has some form of the platform surface; the last row is the only one that also has whole-execution determinism. HyperDbg is the closest academic competitor on "transparent + VBS-aware" and differs on recordability and whole-system replay. The right framing is complementarity: HyperDbg for live interactive debugging of attestation-aware kernel code, PANopticon for deterministic record/replay analysis of the same. Neither dominates the other.

---

## 8. How to know if it's working

Not a formal evaluation plan; just checkpoints for whether each tier is actually doing its job.

### 8.1 Per-tier checkpoints

- **T1.** Boot a Windows guest under the harness through full measured boot. Capture PCR 0–7 values at OS handoff. Compare against PCR values from the same Windows install on real hardware with matching firmware. Bit-for-bit match is the goal; identifying the source of any divergence is the consolation prize.
- **T2.** Run a small open-source hypervisor (HyperPlatform or SimpleVisor) as a guest under the harness; verify it initializes. Run a CPUID-based hypervisor-presence test from the L2 guest. Then try Hyper-V itself and document what additional VMX features need to be added to make it boot.
- **T3.** Boot Windows with `bcdedit /set hypervisorlaunchtype auto` under the harness. `msinfo32` should report VBS as running. A kernel-mode test driver issuing `IsHypervisorPresent` and basic `HvCallGetVpRegisters` queries should get plausible answers.
- **T4.** Run a DRTM-attesting workload, document the failure mode, write up what would be needed. This tier is mostly here for honesty about what the harness doesn't do.

### 8.2 Per-target writeups

For each driver studied: did the analysis pipeline produce something a reader could learn from? That's the bar. Useful supporting numbers:

- Coverage — fraction of basic blocks in the target driver reached during recorded execution
- Time-to-unpacked-image — wall clock from record start to first memory dump containing the unpacked driver
- Dispatcher detection precision/recall against manual ground truth, if the driver is VMProtected
- Trace size per minute of recorded execution

These exist to make the writeups concrete, not to feed a formal evaluation table.

### 8.3 Comparison against neighbors

Where it makes sense and is interesting:

- vs. DRAKVUF on Stratum-A targets: does PANopticon's replay-based approach surface things live VMI misses? Plausibly yes for taint and coverage, since replay tolerates arbitrary overhead.
- vs. HyperDbg on Stratum-B/C targets: same target, both tools, what does each surface? Different points on the speed/recordability/transparency Pareto frontier; the comparison is the point.
- vs. wtf / SNAFUzz on Stratum-B/C: PANopticon does whole-boot replay; they iterate faster on a single region. Document the tradeoff.

---

## 9. Open questions

These are things I don't have answers to yet and should resolve early:

1. **swtpm state recordability.** The open question, narrowed by §3.4. Proxmox validates the *design pattern* (TPM state as a managed volume, not opaque process state) but not recordability — its state syncs to the volume at VM start/stop, not atomically with a QEMU `savevm`, and swtpm still answers over a socket as a separate process. Remaining options: (a) journal swtpm socket responses as non-deterministic inputs in rr2, which keeps swtpm external and is less work but adds a journal source; (b) reimplement TPM 2.0 as an in-QEMU device with recordable backing, which is more work but architecturally cleaner and removes the external process entirely. (b) is probably right for the writeup story.

2. **Hyper-V hypercall scope.** Empirically, how many hypercalls does VBS init actually invoke? Until I trace a real boot, I don't know if this is 20 hypercalls or 200. This number determines whether T3 is a 6-month or 18-month effort.

3. **PANDA upstream relationship.** Do I patch upstream, fork, or build on top? PANDA's maintenance velocity will determine this. SNAFUzz's choice to ship its own hypervisor rather than build on QEMU suggests the answer.

4. **VTIL vs. custom IR vs. PCode.** What's the right IR for devirtualization output? VTIL is purpose-built but has its own dependencies and idiosyncrasies. PCode integrates with Ghidra directly. Custom IR is most flexible but most work.

5. **Trace format.** SQLite is convenient for analysis. JSON Lines is easier to stream. For multi-billion-instruction replays, neither may scale; might need a custom binary format (Parquet? Arrow?).

6. **Symbol management.** Vol3 needs PDB-derived symbols for the exact kernel build. Managing this for a pinned guest is straightforward; managing it across the corpus is harder. Pre-build a symbol cache per guest image.

7. **Legal framing.** Personal project, not employer work, so this is personal due diligence rather than institutional coordination. DMCA 1201(f) (interoperability) and (j) (security research) exemptions cover this kind of work in the US. Worth reading specific anti-cheat ToS before publishing analyses naming particular products; some have provisions that don't matter for the work itself but might shape how the writeup is framed.

8. **Checkpoint density.** Seek latency is bounded by distance to nearest checkpoint. Too sparse and the agent waits; too dense and disk explodes. What's the actual curve for a Windows boot recording? Need to measure before picking.

9. **Crash-dump synthesis fidelity.** How much of `_DUMP_HEADER64` + the physical memory descriptor list does WinDbg actually validate before it'll open a dump? If it's lenient, this is easy. If it checksums something derived from a real bugcheck path, it's harder. Test early — the whole WinDbg/Vol3 integration story depends on this working.

10. **Ghidra project management under agentic load.** One program per memory dump gets unmanageable fast if the agent materializes dozens of positions. Overlay onto a single program? Version control per dump? Separate projects with a shared type archive? Unresolved and it'll bite.

11. **Tool granularity for the agent.** Too fine (single-step) burns context and turns; too coarse loses control. The right level is probably "tools that encode analyst intent" (`find_first_execution_of_written_memory`) rather than primitives the agent composes. But which intents? Probably discoverable only by watching an agent fail at real tasks.

---

## 10. Concrete near-term actions

If starting tomorrow:

**Week 1**
- Stand up PANDA build environment; reproduce the FreeBSD record/replay example
- Read SNAFUzz source carefully — closest existing system in spirit; understand where it diverges from PANopticon and why their choice to ship a custom hypervisor rather than build on QEMU
- Read Xyrem's HyperDeceit source — substantial fraction of T3 hypercall surface is already reverse-engineered there; sizes T3 effort honestly
- Read Tanda's `hvext.js` and the CVE-2024-21305 writeup; notes on Hyper-V's VBS init sequence
- Skim Collins et al. (CheckMATE 2024) and the BattlEye CheckMATE 2025 paper for context

**Weeks 2–4**
- Pinned Windows 10 22H2 guest under QEMU
- Verify and patch PANDA `wintrospection` offsets if needed
- Test driver + IOCTL harness; complete unprotected-driver round trip
- Start the pool-write-monitor plugin (independent of harness work, so can run in parallel)
- Throwaway Proxmox box: build a Win11 + TPM + Secure Boot VM, `qm showcmd --pretty`, harvest the flag set (§3.4). Cheap and removes a whole class of config discovery from Phase 1.

**Beyond**
- swtpm integration under TCG; then the actual T1 problem — getting TPM state into the rr2 journal
- Proxmox VBS diagnostic: stand up a half-working VBS guest, instrument why it fails, use that to size T3 before committing to Intel PT tracing
- First target study: pick something Stratum-A, write it up. Builds momentum and surfaces problems in the pipeline.

---

## 11. Naming and venue notes

**Project name:** PANopticon. Surveillance-metaphor fits the threat-intel framing.

**Venues, if publication-shaped output materializes:**

- **Non-academic (primary audience):** REcon (Montreal, the natural primary venue for per-target writeups), OffensiveCon (Berlin), Hexacon (Paris), SSTIC (Rennes), Hardwear.io, Black Hat, HITB.
- **Academic workshops that take this work:** CheckMATE @ CCS (the anti-cheat / MATE-attack home), PPREW (where the original PANDA paper appeared), SecDev, SecWeb, EuroSec.
- **Mid-tier academic conferences:** RAID, ACSAC, DIMVA, EuroS&P. RAID for whole-system analysis work (DRAKVUF lineage published there); ACSAC for "I built this thing, here's evaluation" papers without requiring a top-tier novelty story.

Hybrid cadence: present at the offensive con first for community feedback, then write the academic version with the talk's reception informing the framing. CheckMATE explicitly accepts work that's been presented at non-academic venues; conference-track venues want substantial novelty beyond a talk version.

What goes where:

- Per-target driver writeups → REcon / OffensiveCon / CheckMATE
- Harness tier writeups (T1, T2, T3) → PPREW / RAID / ACSAC / EuroSec
- Tool releases → GitHub, REcon tool track
- Empirical studies (Hyper-V hypercall surface; driver corpus characterization) → RAID / DIMVA / CheckMATE

Going to REcon (next is the usual June Montreal slot) before shipping anything is high-value — the relevant subcommunity is small (~50 people globally on this work seriously), and showing up at the venue is how one gets integrated. Tanda, Blazytko, Lutas, Lengyel (DRAKVUF), the SNAFUzz team at FKIE, the secret.club regulars, eversinc33, Daax — most are reachable through REcon attendance or Twitter/Mastodon.

---

## Appendix A — Acronym glossary

- **ASID** — Address Space Identifier (per-process address space tag; used as part of the canonical address reference)
- **BYOVD** — Bring Your Own Vulnerable Driver
- **CRTM** — Core Root of Trust for Measurement (the immutable firmware fragment that starts the measurement chain)
- **DBI** — Dynamic Binary Instrumentation
- **DKOM** — Direct Kernel Object Manipulation
- **DRTM** — Dynamic Root of Trust for Measurement (TXT / SKINIT)
- **EDR** — Endpoint Detection and Response
- **EFER** — Extended Feature Enable Register (MSR; syscall-hooking vector)
- **EPT** — Extended Page Tables (Intel's second-level address translation)
- **GPA / HPA** — Guest / Host Physical Address
- **HVCI** — Hypervisor-Protected Code Integrity (aka Memory Integrity)
- **KPP** — Kernel Patch Protection (PatchGuard)
- **MATE** — Man-At-The-End (attacker model; the CheckMATE workshop's subject)
- **MBA** — Mixed Boolean-Arithmetic (obfuscation technique)
- **MCP** — Model Context Protocol (the agentic tool interface)
- **MTF** — Monitor Trap Flag (VT-x single-step mechanism)
- **NMI** — Non-Maskable Interrupt (used by anti-cheats for stack-walk sampling)
- **OSI** — Operating System Introspection (PANDA plugin family)
- **PCR** — Platform Configuration Register (TPM register, extended via measurement)
- **PT** — Processor Trace (Intel hardware tracing facility)
- **rr2** — PANDA's record/replay trace format (the v2 format)
- **SLAT** — Second-Level Address Translation (generic term for EPT/NPT)
- **SRTM** — Static Root of Trust for Measurement (firmware-rooted, contrast DRTM)
- **SynIC** — Synthetic Interrupt Controller (Hyper-V paravirtualized interrupt machinery)
- **TCG** — Tiny Code Generator (QEMU's JIT) — *not* the Trusted Computing Group, despite both being relevant here
- **TLFS** — Hyper-V Top-Level Functional Specification
- **TTD** — Time Travel Debugging (Microsoft's record/replay debugger; vocabulary source for the MCP layer)
- **VBS** — Virtualization-Based Security
- **VMCS** — Virtual Machine Control Structure (Intel VT-x)
- **VMI** — Virtual Machine Introspection
- **VTIL** — Virtual-machine Translation Intermediate Language (can1357)
- **VTL** — Virtual Trust Level (VTL0 = normal, VTL1 = secure)
