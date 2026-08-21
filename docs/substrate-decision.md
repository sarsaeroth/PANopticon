---
date: 2026-08-18
answers: PLAN.md 9 Q3 (PANDA upstream relationship)
status: superseded-in-part
---

> **Read this first.** This page reads as though it were the reasoning behind
> the original move away from PANDA. It is not. That decision was made in a
> session whose transcript was lost, and its rationale was never recovered —
> the user said as much when asking about it. What follows is an *independent
> re-derivation*, written later, that happens to reach the same conclusion.
>
> Treating it as settled was a mistake: a rationale invented after the fact was
> used to foreclose a question that had explicitly been left open. **The PANDA
> question is open.** See `docs/what-this-is.md` for what actually
> distinguishes this project, and `docs/taint-assessment.md` for what
> reopening PANDA would cost and buy.
>
> The technical findings below — PANDA's QEMU 2.9.1 base, the absent
> `tpm_emulator.c` and `tpm_crb.c`, and the TPM data channel bypassing the
> replay-aware chardev layer — were verified in this tree and stand on their own.

# Substrate: build on modern QEMU, not PANDA

PLAN.md 9 Q3 asked whether to patch PANDA upstream, fork it, or build on top.
The answer is none of those: **PANDA cannot host this project**, and modern QEMU
already provides the record/replay primitive PANDA was wanted for.

## PANDA is not viable

`vendor/panda` at HEAD `36502113`:

- **Base is QEMU 2.9.1** (April 2017).
- ~~**One commit since 2024-06**, and it is CI maintenance, not development.~~
  **This was wrong** and is retracted. It was read off a `--depth=1` shallow
  clone, which by construction contains exactly one commit; it said nothing
  about upstream. Deepened, `origin/dev` shows **214 commits in 2023, 150 in
  2024, 77 in 2025, 7 in 2026 so far**, including 37 in 2025-10 and 19 in
  2025-11. PANDA is maintained.

  What that maintenance consists of, from the commit messages, is Ubuntu 24
  packaging, LLVM-14 dependency pinning, CI, PyPanda documentation, a
  `syscalls2` null check, `pri_taint` fixes and RR snapshots via PyPanda —
  work on the plugin and packaging layer, keeping a 2.9.1-based QEMU building
  on current distributions. Nothing suggests the QEMU base is moving.
- **It cannot run the T1 harness at all.** (Verified from the files present in
  the tree, not inferred from commit history.) `hw/tpm/` contains only
  `tpm_passthrough.c` and `tpm_tis.c`:

  | needed | status in PANDA |
  |---|---|
  | `tpm_emulator.c` — the swtpm socket backend | **absent** (landed upstream in QEMU 2.11) |
  | `tpm_crb.c` — the CRB interface Windows requires | **absent** (landed upstream in QEMU 2.12) |

  Every T1 result so far depends on `-tpmdev emulator` and `-device tpm-crb`.
  Neither exists on a 2.9.1 base, so the entire validated T1 configuration is
  impossible there without backporting two subsystems across a nine-year gap.

Doing T2 on that base is worse still: VMX would be implemented against 2017-era
TCG and thrown away on any later move.

## Modern QEMU already has record/replay

QEMU 10.2 supports deterministic record/replay natively:

```
-icount shift=N,rr=record|replay,rrfile=<file>[,rrsnapshot=<snap>]
```

Tested against the T1 configuration — q35 + OVMF secboot + swtpm + tpm-crb under
TCG. Recording works: a 21 MB journal covering a firmware boot with 26
`PCR_Extend` commands.

## But the TPM is not in the journal — and here is exactly why

Replaying that recording against a *fresh, empty* swtpm let **3** commands reach
the live TPM and then desynchronised, producing no serial output.

The cause is precise. QEMU's chardev layer *is* replay-aware —
`chardev/char-fe.c` calls `replay_char_read_all_load()` on replay and
`replay_char_read_all_save_buf()` on record, gated on
`qemu_chr_replay(s)`, and `qemu_chardev_set_replay()` sets that feature on every
chardev whenever `replay_mode != REPLAY_MODE_NONE`.

The TPM does not use it for command traffic. `backends/tpm/tpm_emulator.c`:

```c
QIOChannel *data_ioc;                                          /* line 73  */
tpm_emu->data_ioc = qio_channel_socket_new_fd(fds[0], &err);   /* line 610 */

/* tpm_emulator_unix_tx_bufs() */
qio_channel_write_all(tpm_emu->data_ioc, in, in_len, errp);    /* line 187 */
qio_channel_read_all (tpm_emu->data_ioc, out, hdr_len, errp);  /* line 192 */
qio_channel_read_all (tpm_emu->data_ioc, out + hdr, rest);     /* line 198 */
```

The **control** channel is a Chardev and is journaled. The **data** channel —
carrying every command and response, including all PCR extends — is a raw
`QIOChannel` wrapping a file descriptor passed over SCM_RIGHTS.
`qio_channel_read_all`/`write_all` have no replay hooks. `grep -ri tpm replay/`
returns nothing.

## The T1 patch, located

One function: `tpm_emulator_unix_tx_bufs()` in `backends/tpm/tpm_emulator.c`.
On record, save the response bytes read from `data_ioc` into the replay journal;
on replay, satisfy the reads from the journal instead of the socket. Two reads
and one write.

`docs/t1-pcr-checkpoint.md` already established that PCR state is fully
determined by this command stream — 305 values reconstructed with zero
divergence. So journaling responses at this point is sufficient for
determinism, which is what made option (a) in 9 Q1 the right answer.

## Build

`vendor/qemu` at tag `v10.2.0`, configured `--target-list=x86_64-softmmu
--enable-tpm --enable-slirp --enable-debug --disable-docs --disable-werror`,
built clean. The resulting binary reports the `emulator` TPM backend and the
`tpm-crb` device, so it can run the existing harness unmodified.

Both trees are under `vendor/` and gitignored.

## What is kept from PANDA

Not the codebase — the ideas, and they are portable: the plugin architecture,
`osi`/`wintrospection` introspection, and the analysis passes PLAN.md Phase 2
describes. Those become plugins against modern QEMU (which has a stable TCG
plugin API) rather than a nine-year-old fork. The `vendor/panda` tree stays as a
reference for the introspection logic.
