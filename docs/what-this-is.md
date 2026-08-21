---
date: 2026-08-21
status: current
supersedes: the reverse-engineered rationale in docs/substrate-decision.md
---

# What this is, and what makes it different

Written because the question "what are we doing that Proxmox and upstream QEMU
don't already do" had no straight answer in the repo, and because
`docs/substrate-decision.md` filled that gap with a justification I derived
after the fact rather than one that drove the original decision.

## The one-line answer

Proxmox and upstream QEMU each give you **half** of this, and the halves are
mutually exclusive off the shelf.

| | Proxmox (KVM) | upstream QEMU (TCG) | what we need |
|---|---|---|---|
| Windows + TPM 2.0 + Secure Boot | yes | device exists | yes |
| deterministic record/replay | no — KVM cannot | yes | yes |
| TPM survives replay | n/a | **no** | yes |
| a guest hypervisor runs | yes (hardware does it) | **no** | yes |
| guest cannot tell it is emulated | not a goal | not a goal | yes |

We are building the intersection.

## Why the intersection is empty

### 1. Record/replay and the TPM silently do not compose

Upstream replay *is* wired into the chardev layer: `chardev/char-fe.c` calls
`replay_char_read_all_save_buf()` on record and `replay_char_read_all_load()` on
replay, and `qemu_chardev_set_replay()` enables it on every chardev whenever
replay is active.

The TPM's **control** channel is a Chardev and is journalled. Its **data**
channel — every command and response, including every `PCR_Extend` — is a raw
`QIOChannel` wrapping an fd passed over `SCM_RIGHTS`
(`backends/tpm/tpm_emulator.c`). `qio_channel_read_all`/`write_all` have no
replay hooks. `grep -ri tpm replay/` returns nothing.

So replay looks supported and is not. Replaying a recorded measured boot against
a fresh swtpm let 3 commands reach the live TPM, desynchronised, and produced no
serial output.

This matters more than a missing hook, because **swtpm state is not
reproducible**. A disk image can be re-read on replay and yields the same bytes.
A TPM cannot: PCRs only extend, NVRAM and monotonic counters move forward. You
cannot re-ask it. You must have recorded what it said.

Closed by `0001-tpm-record-replay.patch`, ~220 lines. After it: 26 `PCR_Extend`s
replayed, 0 commands to the live TPM, byte-identical serial output.

### 2. TCG's SVM had never been driven by a real hypervisor

Under KVM this is all free — silicon does it. Under TCG the path was
unexercised, and every one of these was load-bearing:

- Windows would not even *attempt* to load `hvax64` without `CPUID.01H:EDX.VME`,
  which TCG withheld in two independent places.
- `nRIP` was stale on every helper-raised intercept (MSR, CPUID, CR0 writes…),
  so a hypervisor that trusts it resumed its guest at a bogus address.
- `cpu_interrupt()` was called without the BQL on every CR8 write, aborting QEMU.
- Guest `EFER.SVME` was destroyed on `#VMEXIT`, failing the next VMRUN's own
  consistency check.
- SMM was entered while still in guest mode, so SMRAM fetches were translated
  through the *guest's* nested page tables.
- `tlb_ctl` flush scopes were silently ignored.

### 3. Transparency is inverted from Proxmox's goals

Proxmox *wants* the guest to know it is virtualised — virtio, balloon, guest
agent. Upstream QEMU announces itself by default: hypervisor bit forced on,
`TCGTCGTCGTCG` in leaf `0x40000000`, `BOCHS`/`BXPC` ACPI OEM, `QEMU HARDDISK`,
CPUID four times cheaper than hardware. We inverted every one and put a
regression test on it (`tools/svmtest`).

## The two requirements that justify all of it

Everything above is worth doing **only** if both of these hold:

1. **You need deterministic replay** — to inspect the same execution repeatedly,
   set breakpoints after the fact, and dump memory at a point you only
   identified later.
2. **You need the guest not to detect it** — because the subjects are
   anti-cheat and EDR drivers that change behaviour when they think they are
   being watched.

If either is soft, the correct answer is "use Proxmox and a kernel debugger,"
and this platform is waste. That is the actual decision criterion and it should
be re-tested whenever the project's direction is in doubt.

## On the name

`PANopticon` was `PANDA` + `opticon`. We are not on PANDA, so that etymology is
dead — but the word stands on its own, and better: Bentham's panopticon is a
building whose occupants cannot tell whether they are being observed. That is
exactly requirement 2. The name is kept and re-derived; `PAN-` no longer refers
to PANDA.

## On the PANDA decision itself

It was made in a session whose transcript was lost, and the rationale was never
recovered. `docs/substrate-decision.md` reads as if it were that rationale; it
is not. It is an independent re-derivation, made later, that happens to agree.
The decision is therefore **open**, and is treated as open. See
`docs/taint-assessment.md` for what reopening it would actually buy.
