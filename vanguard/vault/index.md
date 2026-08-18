# Vanguard RE — Wiki

Reverse-engineering knowledge base for Riot Vanguard (`vgk.sys` kernel driver and
the `vgc.exe` / `vgm.exe` / `vgrl.dll` / `vgtray.exe` userland family).

Migrated from `~/cerg/vanguard/` on 2026-05-14 — see
[[sessions/2026-05-14-migration-from-cerg]] for what moved and what was dropped.
Custom (non-PANDA, non-cerg-MCP) framework under development. Workstation
context (`CLAUDE.md`) will be re-written once the framework's tooling shape lands.

## Sections

- [[binaries/index|Binaries]] — per-binary triage (imports, exports, attack surface, IOCTL/IRP tables)
- [[functions/index|Functions]] — one page per function: decomp, annotations, callers/callees
- [[vulnerabilities/index|Vulnerabilities]] — findings, hypotheses, witnesses
- [[internals/index|Internals]] — devirt state-of-art, VMProtect-3 handler zoo, kernel-callback registrations
- `traces/` — runtime captures from a real Windows install (ground-truth oracle for devirt)
- `sessions/` — per-session progress notes

## Two-track scope

### Track A — Boundary mapping (static-only, fast)

Map the *capability surface* of vgk.sys without devirting the body:
- IOCTL surface accepted from usermode (driven by `vgc.exe` `DeviceIoControl` call sites)
- IRP dispatch table (`MajorFunction[]`)
- Registered kernel callbacks (`PsSetCreate*Notify`, `ObRegisterCallbacks`, etc.)
- Imports list (what kernel APIs vgk.sys uses)
- `*.exe.old` ↔ `*.exe` diffs (recent surface changes)

Boundary stubs are typically not VMProtected. This track is achievable with static
decomp alone and produces the consumer-trust deliverable: "what can this driver do."

### Track B — Devirtualization R&D (long-running)

Use vgk.sys as a learning vehicle for lifting VMProtect-3 obfuscated code:
- Literature survey + tooling evaluation (VTIL, NoVMP, Triton, maat, mba-blast)
- Ground-truth setup on a real Windows machine
- Pick one Track-A high-priority handler as the milestone target
- Iterate; document what worked and what didn't

## Initial corpus

| Binary | Size | Role | VMProtected? |
|--------|-----:|------|:------------:|
| `vgk.sys` | 53 MB | Kernel driver — the headline target | Yes (body) |
| `vgc.exe` | 66 MB | Userland service / orchestrator | Likely no |
| `vgc.exe.old` | 55 MB | Older `vgc` — diff target | Likely no |
| `vgm.exe` | 13 MB | Vanguard Manager | Likely no |
| `vgtray.exe` | 4 MB | Tray UI | Likely no |
| `vgrl.dll` | 3 MB | Runtime library | Likely no |
| `installer.exe` | 4 MB | Installer | Likely no |
| `log-uploader.exe` | 4 MB | Log uploader | Likely no |

`Logs/` under `binaries/` contains real runtime logs — useful as ground-truth signal
even before any traces are captured.

## Methodology

Same 4-stage pipeline as cerg:
1. **doc-build** (Stage 1 / 2) — enumerate surface, decompile, annotate
2. **verify** (Stage 2 cross-check) — fresh-context independent re-read
3. **witness** (Stage 3) — for findings, build a regression-test harness
4. **witness-verify** (Stage 4) — replay the witness from a fresh setup

Stage-1 enumeration is sequenced at *corpus level*, not per-function — stay wide
before going deep.
