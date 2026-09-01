# Findings

A dated research record, reconstructed from the session transcripts. One file
per day. These are the *process* — what was measured, what was overturned, and
what turned out to be wrong — as distinct from the polished conclusions in
`docs/`, which record only the surviving answer.

Where a finding was later corrected, both the original and the correction are
kept. A record that quietly deletes its mistakes cannot be trusted about the
results it keeps.

| Day | Headline |
|---|---|
| [2026-08-17](2026-08-17.md) | Plan recovered; the "non-PANDA" decision has no documentary record anywhere |
| [2026-08-18](2026-08-18.md) | Vanguard is MBA-obfuscated native code, not VM bytecode; T1 measured boot up under TCG |
| [2026-08-19](2026-08-19.md) | Upstream PANDA cannot run the harness; T1 deterministic replay closed, TPM in the journal |
| [2026-08-20](2026-08-20.md) | TCG implements 3 of 15 SVM features — Hyper-V's pre-flight check rejects it; L2 execution works |
| [2026-08-21](2026-08-21.md) | PANDA settled: forward-port onto modern QEMU. Anti-taint detected and defeated, 17/24 vs 0/24 |
| [2026-08-22](2026-08-22.md) | Lab network indistinguishable from real; Vanguard log format leaks equality between records |
| [2026-08-23](2026-08-23.md) | `vgk` traced to `DriverEntry` returning `0xC0000365`, a value stored nowhere in the file |
| [2026-08-24](2026-08-24.md) | Decomp pipeline stood up, then calibrated against Tigress — and found aimed wrong |
| [2026-08-25](2026-08-25.md) | `.riot1` is one shared 6.16 MB runtime across all three binaries; tier-3 `vgc` plaintext carved from a frozen guest |
| [2026-08-28](2026-08-28.md) | Vanguard's logs broken — a many-time XOR pad, cracked from a memory dump after cryptanalysis was *proved* impossible |
| [2026-08-29](2026-08-29.md) | Real-install logs decrypted: `vgk` logs handle operations and process events with EPROCESS pointers and image names |
| [2026-08-30](2026-08-30.md) | HVCI and machine.cfg eliminated; nine candidates down, the `vgk` refusal still unexplained |
| [2026-08-31](2026-08-31.md) | CFG collapses 51.7% — and the measurement that set the project's priorities was seeing 28.6% of the executed code |

## Wins

- **T1 complete.** Deterministic replay through measured boot with the TPM in
  the journal: 26 PCR extends on record, **0** reaching a live TPM on replay,
  byte-identical serial output. The gap this closes is precise — Proxmox and
  QEMU both give you a TPM; neither makes it replayable, because the TPM's data
  channel is a raw `QIOChannel` on an `SCM_RIGHTS` fd that bypasses the
  replay-hooked chardev layer.
- **T1 verified three independent ways** — reconstructed from the swtpm command
  stream (263 values, zero divergence against the TPM's own `PCR_Read`), against
  the guest's own Windows TCG log, and against real hardware, where PCR 7's
  first `EV_EFI_VARIABLE_DRIVER_CONFIG` is byte-identical (`ccfc4bb3…`) —
  direct evidence Secure Boot is enforcing in the guest.
- **T2 answered.** TCG's SVM runs a hypervisor and a full `VMRUN`/`#VMEXIT`
  round trip with a real L2 guest, but advertises 3 of 15 SVM features, so
  `winload` rejects the platform before loading `hvax64`.
- **Anti-taint detected blind and defeated** — 17/24 laundering sites versus
  0/24, with a cascade: breaking one site reveals the next.
- **Vanguard's protector identified** as MBA-obfuscated native code, with zero
  table-dispatch jumps anywhere in the corpus — overturning the standing
  "VMProtected" assumption.
- **`vgk` traced end to end** to the instruction that decides its fate.
- **Vanguard's log encryption broken**, and the mechanism fully described: a
  `pvpv` header, a 32-byte `rdtsc % 255` nonce in the clear, then every record
  XORed with **one per-file pad** — a many-time pad. AES was disproved by
  experiment (219 key/mode attempts, every one raised entropy), and the pad was
  shown *not* to derive from the nonce by a differential test that needs no
  plaintext at all.
- **The impossibility proof was the clue.** Records share a 22-character prefix,
  and where every record agrees a many-time pad degenerates to a **one-time
  pad**. No offline attack could ever recover it — which is what said the answer
  had to come from the runtime, where it duly was.
- **`vgk`'s capability surface observed live**, not inferred: 492 handle
  operations in one session carrying source `EPROCESS`, image name and target
  object — Steam, Discord, OneDrive, Explorer, Task Manager — plus process
  create/exit records. `vgk` imports neither `PsSetCreateProcessNotifyRoutine`
  nor `ObRegisterCallbacks`, so both are resolved dynamically: the static
  absence was concealment, not absence of capability.
- **Nine candidate explanations eliminated** for the `vgk` refusal, each by
  experiment rather than argument — OS generation, Vanguard version,
  accelerator, driver load path, Secure Boot, TPM 2.0, VBS, HVCI, and the CPUID
  hypervisor bit.

## Recurring lessons

**Validate the instrument before trusting the measurement.** Nearly every wrong
conclusion here came from a *check* being broken rather than the thing checked:
`tb->pc` reading 0 under `CF_PCREL` (and SeaBIOS mapping page 0, so it looked
healthy); shadowed counters reporting 50M successful reads as zero; statistics
that only print at clean shutdown; a liveness check looking for a script name
that `exec` had already replaced; `curl` normalising `../` client-side so a
traversal test passed for the wrong reason.

**Aggregate statistics hide structure.** One entropy number per section
concealed that `vgk.sys`'s `.text` is *mixed* plaintext and ciphertext — the
windowed view has a 6.192 spread. Same shape as the AST-size result on 08-24.

**Check what produced a derived number before citing it.** "One commit since
June 2024" was an artifact of a `--depth=1` clone and went into a decision
document as evidence.

**An undocumented prior decision is not evidence.** The PANDA question was
re-litigated three times because I kept arguing forward from a conclusion nobody
could justify.

**`pkill -f` matches your own shell.** At least six times, exit 144 each. Kill
by PID.

**A control that passes for the wrong reason is worse than no control.**
Crib-dragging the logs "succeeded" on `Program Files` — and equally on
`QQQQQQQQQQQQQ` and `THIS IS A FAKE CRIB!`, all scoring 100%. Printability
cannot discriminate when records are 81% self-similar. Two rules fix it: score
only positions where records **differ**, and break ties on real **tokens**. The
same failure recurred twice more (anchor selection, and a permissive-alphabet
score that actively degraded a decode from `explorer.exe` to `explorer.sxu`).

**Locality is the identification test, not plausibility.** A clean,
unobfuscated function emitting `0xE0000004` looked exactly like decrypted `vgk`.
No other `vgk` message id appeared anywhere near it — it was another driver
using the same constant as a flag. One coincidence plus a plausible
disassembly is not identification.

**A retraction can be right even when the guess was.** The file-path hypothesis
was retracted as a false positive, then turned out to be the actual log
contents. The retraction still stands: the evidence at the time could not
distinguish it from `THIS IS FAKE!`. Only the reasoning is worth keeping score of.
