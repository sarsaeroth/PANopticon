# Project Instructions for AI Agents

This file provides instructions and context for AI coding agents working on this project.

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:6cd5cc61 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/SYNC_CONCEPTS.md for details and anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files, validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close beads, run quality gates, commit, and push as part of session close. A current "do not commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:
   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   git status

   # Team-maintainer opt-in only, unless current instructions forbid it:
   git pull --rebase
   git push
   git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->


## Build & Test

```bash
# QEMU: upstream submodule pinned at v10.2.0, platform series applied downstream
scripts/apply-qemu-patches.sh              # platform only
scripts/apply-qemu-patches.sh vanguard     # platform + targets/vanguard/patches/qemu
```

Moving the submodule pin means re-factoring `patches/qemu` against the new base.

## Architecture Overview

This repository is the **generic PANopticon platform**: a kernel-aware,
deterministically replayable whole-system emulation substrate (QEMU/TCG + PANDA
plugin layer, TCG->LLVM lifter, taint, TPM record/replay, SVM/CPU fidelity,
fail-closed lab network, decomp/deobfuscation pipeline).

- `vendor/qemu` -- submodule, upstream QEMU at the pinned hash
- `patches/qemu` -- the platform's QEMU series (applied by `scripts/apply-qemu-patches.sh`)
- `harness/`, `tools/` -- platform harness and analysis tools
- `analysis/` -- submodules for the Volatility and WinDbg MCP servers of the
  intended workflow (target decrypts itself on the presented hardware ->
  Volatility dumps memory -> WinDbg pulls keys -> Ghidra). Not platform code,
  not fetched by default: `scripts/setup-analysis-tools.sh` checks them out and
  writes `.mcp.json`. GhidraMCP is used from its own checkout (`~/GhidraMCP`,
  synced to Forgejo; changes for this project go on a branch there), run
  headless over a project in `harness/state/ghidra`.
- `targets/<name>` -- **not part of this repository.** Each target (vanguard now,
  falcon later) is its own git repo holding its scripts, QEMU patch series
  (`targets/<name>/patches/qemu`), data and findings.

**Boundary rule:** platform code never imports or calls anything under `targets/`.
A target drives the platform; the platform is parameterized (module name, RVA
window, paths) rather than hardcoded to a target. Docs may cite target findings
as motivating examples.

## Conventions & Patterns

- **Flat, explicit code.** All hand-written code (platform and targets) follows
  the `flatten-code-*` skills for its language (python, bash, c, cpp): large
  basic blocks, helpers only when called from 2+ places or genuinely large, no
  dense idioms (comprehensions, ternary chains, walrus, opaque pipelines), sparse
  phase comments. Rewrites must preserve interfaces and observable behavior.
- **Not flattened:** generated code (`tools/decomp/eval/corpus/obf_*.c`, `x*.c`,
  `tools/decomp/eval/scale/*`), upstream-QEMU code inside the patch series (it
  follows QEMU style), and vendored trees.
