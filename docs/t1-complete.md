---
date: 2026-08-18
phase: 1
tier: T1
status: COMPLETE
---

# T1 complete: deterministic replay through measured boot

PLAN.md 1.1 calls recordability "the entire delta" and states T1's real content
is "get the TPM's contribution to guest state into the recording." That now
works.

## Result

Recorded a full firmware measured boot, then replayed it with a **fresh, empty
swtpm** that had never seen the original session:

```
RECORD   PCR_Extend to live TPM: 26     journal: 4,297,436 bytes
REPLAY   PCR_Extend to live TPM:  0     (served entirely from the journal)
         replay errors:           0
         serial output:  217 B record / 217 B replay -> byte-identical
```

Zero commands reached the live TPM on replay, and the guest produced identical
output. The TPM's contribution to guest state is in the recording.

## The patch

`harness/patches/0001-tpm-record-replay.patch`, against QEMU v10.2.0. Six files,
~220 lines.

- `replay/replay-tpm.c` (new) — `replay_tpm_read_save()` / `replay_tpm_read_load()`,
  modelled on `replay-char.c`.
- `replay/replay-internal.h` — new `EVENT_TPM_READ`.
- `replay/replay.c` — `REPLAY_VERSION` bumped, since the event enum changed.
- `include/system/replay.h`, `replay/meson.build` — declarations and build.
- `backends/tpm/tpm_backend.c` — the hook.

## Three things had to be right, and two were wrong first

**1. The hook belongs at the request boundary, not the socket.**

The obvious place was `tpm_emulator_unix_tx_bufs()`, where the raw `QIOChannel`
carries every command. That failed: it also catches capability probes and the
startup handshake issued while the device is still being set up. Those are
replayed live in both modes, so journalling them left events in the log the
replay side never asked for. Record made 120 calls there; replay made 1.

`tpm_backend_deliver_request()` is the correct layer — only the CRB/TIS MMIO
handlers call it, so it sees guest-issued commands and nothing else.

**2. The command must run synchronously under replay.**

Stock QEMU dispatches via `thread_pool_submit_aio()`. Two problems: the
completion lands at a nondeterministic instruction count, and a pool worker does
not hold the replay mutex the journal functions assert on. Under replay the
request now runs inline on the calling vCPU thread. TPM commands are short, so
serialising them costs little and buys exact ordering.

**3. Instruction events must be drained before the load.**

This was the last failure, and it was structural rather than flaky — the same
instruction count every run:

```
Missing TPM read event in the replay log
(insn total 565123479/20 left, event 35609 is EVENT_INSTRUCTION)
```

"20 left" is the tell. The chardev reads this was modelled on are driven from the
main loop, with the instruction budget already settled. A TPM command arrives
from a device MMIO handler part-way through an instruction block, so the pending
`EVENT_INSTRUCTION` still sat ahead of the TPM event in the log.
`replay_account_executed_instructions()` retires it, and the TPM event becomes
next.

## Why the response bytes must be journalled

Block replay does not store data: `blkreplay` journals only completion timing and
re-reads the same disk image. That cannot work for a TPM. Its state lives in an
external swtpm process and is not reproducible — the same command does not return
the same answer twice across sessions. So the response bytes themselves go in the
log, which is also why replay works against an empty TPM.

## This settles PLAN.md 9 Q1

The question was (a) journal swtpm socket responses versus (b) reimplement TPM
2.0 as an in-QEMU device, with (b) guessed to be "probably right for the writeup
story." (a) is demonstrably sufficient: ~220 lines against upstream, no
reimplementation, and the earlier evidence in `t1-pcr-checkpoint.md` — PCR state
reconstructed from the command stream with zero divergence across 305 values —
already showed the stream fully determines the state.

## Limitation

`TPMBackendCmd.selftest_done` is not journalled. It is set by the emulator
backend from the response and consumed by TIS for a status bit; CRB does not use
it. A TIS-based guest under replay would see it clear. Journalling it is a
one-field addition when a TIS guest is needed.

## Status against PLAN.md 8.1

- Measured boot under TCG with swtpm and Secure Boot — done.
- PCR 0-7 captured and verified — done, three independent ways: replay of the
  command stream, the TPM's own `PCR_Read` responses (305 cross-checks), and the
  guest's own Windows TCG event log recovered from the disk image.
- Compared against real hardware — done. PCR 3 and 6 match bit-for-bit; PCR 4's
  `EV_EFI_ACTION` and `EV_SEPARATOR` are byte-identical with divergence isolated
  to the `bootmgfw.efi` hash; PCR 7's `SecureBoot` variable measurement is
  byte-identical to the host, which is direct evidence Secure Boot is enforcing
  in the guest.
- **Recorded and replayed deterministically** — done, above.
