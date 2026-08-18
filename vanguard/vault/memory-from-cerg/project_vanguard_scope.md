---
name: Vanguard RE scope and approach
description: ~/cerg/vanguard/ workstation; goal is novel VM-devirtualization research on current-gen VMP3 in kernel-mode, with vgk.sys as substrate and validation oracle
type: project
originSessionId: 138ba788-3462-4095-8cc8-63a9d1918edd
---
The `~/cerg/vanguard/` workstation is a parallel cerg-style setup whose **research goal is
novel VM-devirtualization work** — not "find bugs in Riot Vanguard." Vanguard is
the substrate; the deliverable is methodology + tooling that meaningfully advances
public devirt of current-generation VMProtect-3 in kernel mode.

**Why this framing:**
Tigress and older VMP corpora are solved by published work (NoVMP, VATOR, Loophole,
mba-blast, SiMBA, SAGA). Reproducing them isn't research. The frontiers are:

1. **Current-gen VMP3 (2023+)** — NoVMP/VTIL break on modern VMP because of handler
   diversification, anti-Triton tricks, MBA mixers added in 3.x. Anything that works
   on current in-the-wild VMP3 is publishable.
2. **Kernel-mode VMP** — academic devirt is almost entirely user-mode. Kernel-mode
   adds ABI differences (Ke/Mm/Ps/Ob), DriverEntry-time vs post-init state, async
   kernel callbacks firing during analysis. Novel target axis.
3. **Agentic-AI-assisted handler classification** — using LLMs to identify handler
   shapes, propose semantic guesses, validate symbolically. User has prior good
   results applying agentic AI to firmware RE. Methodology contribution in its own
   right; recent literature doesn't really go there yet.
4. **Combined unpack-then-devirt pipeline for kernel anti-cheats** — eversinc33's
   WinDbg-based unpacking (post-loader image dump + Unicorn-emulated trampoline IAT
   resolution) → devirt is novel as an integrated workflow.

**How to apply:**

- **Skip Tigress as a track.** Use only as a quick smoke test for any lifter we
  build. Skip published-VMP-corpus reproduction beyond the same purpose.
- **Devirt directly on vgk.sys with internal scaffolding** — pick simplest
  unprotected stub first (IRP dispatcher entry) for pipeline validation, then
  simplest virtualized handler (~100 virt insns) for handler-zoo learning, then
  scale.
- **Validation loop: lifted IR's predicted behavior must match observed runtime
  behavior.** IOCTL → state-change observation is the ground truth oracle. No
  source needed; the rigor comes from the validation, not from possessing source.
- The Track A "boundary capability map" of vgk.sys falls out for free — useful
  as a cataloging of what we devirt, not the primary deliverable.

**Operational constraints (from feedback_account_isolation.md):**
- Never run Vanguard against the user's real Riot account
- Network egress from Vanguard runtime VM must be blocked (iptables/DNS sinkhole)
  — see `~/cerg/vanguard/vault/internals/operational-isolation.md`
- For most devirt work, T1 (cold-boot dump only) is sufficient and minimizes
  account/telemetry exposure to near-zero

**Infra:**
- Working dir: `~/cerg/vanguard/` (binaries, projects, vault, rag — mirrors `~/cerg/`)
- Project-scoped `.mcp.json`: separate Ghidra project + LanceDB + vault path
- Quartz on port 8081 (cerg uses 8080)
- Shares Ghidra install, Arkana docker image, HuggingFace model cache
- gem5 rejected for this work (see project_gem5_rejected_for_vanguard.md);
  PANDA-TCG is the visibility/speed sweet spot
