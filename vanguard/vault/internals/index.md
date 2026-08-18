---
tags: [internals, index]
---

# Internals — Devirt R&D and Operational Notes

Methodology, tooling notes, literature, and operational constraints for the
vanguard devirt R&D project. The vault's research-substrate layer.

## Devirt research

- [[literature-survey-2026-05]] — **canonical** survey of academic + community
  state of the art (~75 sources, frontier-flagged)
- [[devirt-state-of-art]] — condensed quick-reference / summary of the survey
- [[vmp3-handler-zoo-vgk-sys]] — observed VMP3 handler shapes in this specific
  vgk.sys build (populated as we devirt)
- [[agentic-handler-classification]] — methodology for LLM-assisted handler
  shape classification and semantic guessing

## Pipeline

- [[unpacking-vmprotected-driver]] — eversinc33-style WinDbg dump + Unicorn IAT
  resolution, specialized to vgk.sys
- Runtime substrate / devirt validation framework: **TBD** — custom framework
  under development (replaces the prior PANDA-TCG plan from the cerg/vanguard tree)

## Operational

- [[operational-isolation]] — **REVISIT-PENDING.** Posture is being reworked for
  the panopticon framework; do NOT assume the prior cerg/vanguard constraints
  (throwaway account, egress-blocked, T1-default) carry over unchanged.
