---
date: 2026-08-20
phase: 3
tier: T2
status: checkpoint met
---

# L2 execution under TCG+SVM

PLAN.md 8.1's T2 checkpoint asks for more than a hypervisor coming up: "Run a
CPUID-based hypervisor-presence test from the L2 guest." Loading `kvm_amd` shows
initialisation; it does not show that VMRUN / #VMEXIT actually round-trips.

It does:

```
L2RESULT api=12
L2RESULT alive=1 hypervisor_bit=clear
L2RESULT L2_EXECUTED_OK
RUN_RC=0
```

Three levels deep: TCG-emulated AMD CPU -> Linux KVM (L1) -> real-mode payload
(L2) executing instructions, trapping out through KVM_EXIT_IO, and halting
cleanly.

`hypervisor_bit=clear` is the requested presence test. CPUID.01H:ECX.31 is clear
in L2 because raw KVM does not synthesise it — QEMU does, which is why L1 sees
the bit and L2 does not. That asymmetry is itself a useful transparency data
point.

## How it was run

The analysis guest has no compiler and no network, so `tools/l2test/l2free` is a
freestanding i386 binary — raw `int 0x80` syscalls, no libc — cross-compiled on
the host. Freestanding was not for size alone: the guest is Debian 7 with glibc
2.13, so anything dynamically linked against a modern toolchain dies on symbol
versions, and a static libc build is ~700 KB.

Delivery is a CD-ROM image, not the serial console. Serial was tried first and
failed twice: the 8250 has a 16-byte FIFO and no flow control, so under TCG the
guest cannot drain input fast enough and chunks arrive truncated mid-quote,
leaving the shell at a `>` continuation prompt. Pacing it down to 192-byte
chunks every 300 ms did not fix it. A CD is a block device with real flow
control and the transfer verified first time (md5 checked inside the guest).

## Three bugs worth recording

Each produced the same symptom — `Segmentation fault` after `api=12` — and only
step-by-step markers separated them.

1. **`%ebp` clobber.** i386 `mmap2` passes its sixth argument in `%ebp`, which
   GCC is also using as the frame pointer, so an inline-asm wrapper corrupts the
   stack. Replaced with `old_mmap` (syscall 90), which takes a single pointer to
   an argument block and never touches `%ebp`.
2. **`struct kvm_segment` offsets.** `base` is at 0x00, `limit` at 0x08,
   `selector` at 0x0C. Writing the selector at 0x08 sets the limit instead and
   leaves the reset-state `cs.base=0xffff0000`, so execution never reaches the
   payload.
3. **`struct kvm_run` offsets.** The exit union begins at 0x20, so `io.port` is
   at 0x22 and `io.data_offset` at 0x28. Reading `data_offset` from 0x18 picks
   up `apic_base` and dereferences it as a buffer offset — a guaranteed wild
   pointer, and the actual cause of the crash.

## T2 checkpoint status

- A guest hypervisor initialises under the harness — **done** (`kvm_amd`, with
  nested virtualisation and nested paging both reported enabled).
- A CPUID-based hypervisor-presence test runs from the L2 guest — **done**,
  above.
- Hyper-V itself initialises, or the missing pieces are documented — in
  progress; see `pan-gc6`.
