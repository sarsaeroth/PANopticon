---
tags: [session, migration]
date: 2026-05-14
---

# Migration from `~/cerg/vanguard/` → `~/panopticon/vanguard/`

## Why

User is continuing the Vanguard research with a custom (non-PANDA, non-cerg-MCP)
framework, in a fresh tree. Migrate the research content; drop the old framework
scaffolding.

## What moved

- `binaries/` — vgk.sys, vgc.exe[.old], vgm.exe, vgrl.dll, vgtray.exe[.old],
  installer.exe, log-uploader.exe, vgc.ico, runtime Logs/. The research subject;
  framework-agnostic.
- `vault/` — index, internals (devirt-state-of-art, vmp3-handler-zoo,
  agentic-handler-classification, unpacking-vmprotected-driver, literature-survey,
  operational-isolation), per-binary triage pages, scaffold session note.

## What was dropped

- `projects/vanguard.{gpr,rep}` — Ghidra project tied to cerg's pyghidra/MCP setup.
  Re-import into the new framework when ready.
- `rag/` — LanceDB index tied to the cerg rag MCP server. Re-build under the
  new framework if RAG is in scope.
- `.mcp.json.disabled` — MCP server config (ghidra/arkana/rag stdio bridges).
  Custom framework will define its own tooling surface.
- `CLAUDE.md` — referenced cerg-specific MCP infra; will be re-written for
  panopticon when the framework's tooling shape is decided.
- `vault/internals/panda-as-devirt-substrate.md` — PANDA-TCG substrate plan.
  The custom framework supersedes this.

## What was patched

- All path references `~/cerg/vanguard` → `~/panopticon/vanguard` across `vault/`.
- All `[[panda-as-devirt-substrate]]` wikilinks → annotated as dropped (not
  scrubbed from substantive text).
- `vault/internals/index.md` — pipeline section notes runtime-substrate is TBD.
- `vault/internals/operational-isolation.md` — banner added: status changed
  to `REVISIT-PENDING`. Per user, **isolation posture for panopticon is being
  revised** — do not carry forward the throwaway-account / egress-blocked /
  T1-default rules unchanged.

## Open items for the next session

1. Define the custom framework's tooling shape (how does Claude reach the
   binary? How are decomp / traces / handler classifications surfaced?).
2. Re-define the isolation posture (or confirm the prior one still applies if
   that's what the revision lands on). Until then: any plan that involves
   running Vanguard live should pause and ask.
3. Decide the relationship between `~/cerg/vanguard/` and this tree. Currently
   the old tree still exists with its Ghidra project + binaries — leave it, or
   delete after framework lands here?

## Memory notes

- `[[feedback_account_isolation]]` in user memory was originally derived from
  the cerg/vanguard tree. User has flagged that posture is being revised; that
  memory should be re-checked before applying its constraints to panopticon
  work. (Not auto-rewriting the memory — waiting for new posture to land.)
