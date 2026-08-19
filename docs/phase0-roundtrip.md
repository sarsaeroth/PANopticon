---
date: 2026-05-15
phase: 0
status: superseded
---

# Phase 0 — Record/replay round-trip

## Result

PANDA record/replay pipeline validated end-to-end on `i386_wheezy` (stand-in
for the PLAN's "FreeBSD example" — `pandare.qcows` no longer ships FreeBSD,
but the pipeline is identical):

- Recording: `traces/smoke-rr-{nondet.log,snp}`, 4,103,912 instructions,
  ~81 MB snapshot.
- Replay: success.
- `syscalls2` plugin: 377 syscalls observed → callbacks fire correctly.

## Environment

- Host: Ubuntu 24.04, Linux 6.17.0-23-generic, x86_64.
- Container: `pandawan:latest` (locally built, 33.1 GB, build date Apr 14 2026).
- PANDA upstream commit: `ea682853034aeb5df110fec4e439420162d65c4f`, 2023-01-20.
- QEMU base: 2.9.1 (the PANDA-fork base, normal).
- pypanda available, plugins shipped include `osi`, `wintrospection`,
  `syscalls2`, `coverage`, `taint`, `recctrl`, `pri_dwarf`.

## Reproduction

```bash
mkdir -p tools/panda-cache traces
# Record:
docker run --rm --user "$(id -u):$(id -g)" \
  -v $PWD:/work -v $PWD/tools/panda-cache:/.panda \
  --entrypoint bash pandawan:latest \
  -c "cd /work && python3 tools/roundtrip_smoke.py"
# Replay:
docker run --rm --user "$(id -u):$(id -g)" \
  -v $PWD:/work -v $PWD/tools/panda-cache:/.panda \
  --entrypoint bash pandawan:latest \
  -c "cd /work && python3 tools/roundtrip_replay.py"
```

## Gotchas hit

- **pypanda single-Panda-per-process.** `Panda()` cannot be instantiated twice
  in one Python process; QEMU's `qemu_init_exec_dir` global trips an assertion.
  Record and replay must run as separate processes. Affects how plugin-chained
  analyses get structured later (each is a separate process / separate replay
  pass — fine, since replay is deterministic).
- **Docker root-owned outputs.** Default container runs as root, so artifacts
  written to a bind-mounted host volume are root-owned. Use
  `--user "$(id -u):$(id -g)"` and mount a writable cache dir at `/.panda`.
- **PANDA upstream stale.** Last commit Jan 2023. Confirms PLAN §4's "upstream
  maintenance lag" risk. T1-T3 work needs our own fork.


---

## Superseded (2026-08-18)

The conclusion below — "PANDA upstream stale. Last commit Jan 2023 ... T1-T3 work
needs our own fork" — was right about the symptom and wrong about the remedy.

PANDA is not merely stale, it cannot host this project: its base is QEMU 2.9.1,
whose `hw/tpm/` has neither `tpm_emulator.c` nor `tpm_crb.c`, so the T1
configuration cannot be expressed there at all. And a fork was unnecessary —
modern QEMU already provides deterministic record/replay; only the TPM path
needed journalling, which took ~220 lines.

See `docs/substrate-decision.md` and `docs/t1-complete.md`. The record/replay
round-trip recorded here remains valid as the first working pipeline, but the
substrate moved to QEMU v10.2.0 under `vendor/qemu`.
