---
tags: [binaries, index]
---

# Binaries — Vanguard corpus

Nine PE32+ x64 binaries plus runtime log artifacts at `~/panopticon/vanguard/binaries/`.
All Stage-0 pages list what's visible from headers alone (size, sections, hash);
Stage-1 triage and IOCTL / IRP / callback enumeration is filled in once each is
imported and Ghidra has run analysis.

| Binary | Size | Type | Sections | Stage-0 page |
|--------|-----:|------|---------:|--------------|
| [[vgk.sys]] | 51.3 MB | Kernel driver | 16 | ✓ |
| [[vgc.exe]] | 63.3 MB | Userland (GUI) — orchestrator | 10 | ✓ |
| [[vgc.exe.old]] | 53.2 MB | Older `vgc` for diff | 10 | _stub_ |
| [[vgm.exe]] | 12.9 MB | Vanguard Manager | 12 | _stub_ |
| [[vgrl.dll]] | 3.1 MB | Runtime library (unusual structure) | 9 | ✓ |
| [[vgtray.exe]] | 4.0 MB | Tray UI | 7 | _stub_ |
| [[vgtray.exe.old]] | 4.0 MB | Older tray (identical size, different hash) | 7 | _stub_ |
| [[installer.exe]] | 4.3 MB | Installer | 7 | _stub_ |
| [[log-uploader.exe]] | 4.1 MB | Log uploader | 8 | _stub_ |
| `Logs/` | — | Runtime logs from previous install (ground-truth signal) | — | — |

## Cross-cutting observations from section layout alone

Every "interesting" Vanguard binary shows the same custom-section fingerprint:
**`.grfn*` + `.riot0/1[/2]` + `.stub*` + `_ENTROPY`**. These are not standard
toolchain output — they're Vanguard's own build pipeline + VMProtect's section
sprawl. Their presence/absence and relative sizes are a quick proxy for "how
protected is this binary":

- `.grfn1` is the VMProtect bulk-virtualized-code section (`.grfn` → "guarded
  function", probably). When `.grfn1` >> `.text`, most of the binary's logic is
  virtualized. vgk.sys: 45 MB `.grfn1` vs 627 KB `.text`. vgc.exe: 53 MB `.grfn1`
  vs 3.9 MB `.text`. **Most code in both is virtualized.**
- `.riot0/1/2` are Vanguard-custom sections (probably anti-cheat-specific logic
  layered on top of VMP; not part of stock VMProtect output).
- `.stub0/1` are the VMP loader + IAT-trampoline stubs.
- `_ENTROPY` (64 bytes, vgk.sys only) — TPM/PCR-tied attestation hint;
  Vanguard cares about boot integrity.
- `.nt` (vgk.sys only, 16 KB) — Vanguard's NT-API runtime / wrapper layer.

This confirms two things up front:
1. Track A boundary mapping is what `.text` + section-0/1 (the unprotected
   regions) give us — small fraction of each binary.
2. Devirt R&D (Track B) is where the bulk of the analyzable surface lives.

## Related

- [[../internals/literature-survey-2026-05]] — canonical devirt survey
- [[../internals/unpacking-vmprotected-driver]] — recipe to convert `.grfn1` into something analyzable
- [[../index|Vault index]]
