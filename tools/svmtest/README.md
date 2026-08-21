# svmtest — a minimal bare-metal AMD-V hypervisor

PLAN.md's T2 checklist asks for a small teaching hypervisor to initialise under
the harness before Hyper-V does. SimpleVisor and HyperPlatform are both Intel
VT-x; the AMD equivalents (SimpleSvm) are Windows drivers needing test-signing
and a way into a guest with no NIC. This does the same job with nothing but
QEMU and a serial port.

It enables SVM, builds a VMCB and nested page tables, VMRUNs a guest, and
reports each step. It is also the controlled reproducer for the nested-paging
fault that stops Hyper-V (`pan-31w.1`) — the same code path with no Windows in
the way.

## Build and run

```bash
make -C tools/svmtest
./harness/panopticon-vmm -L vendor/qemu/pc-bios -machine q35 \
  -accel tcg -cpu 'EPYC,-hypervisor,phys-bits=48' -m 512 \
  -kernel tools/svmtest/svmtest32.elf -serial stdio -display none \
  -device isa-debug-exit,iobase=0xf4,iosize=0x01
```

Expected: `RESULT PASS`, with `ok` for the gated tests and `note` for the two
characterisations.

## What it covers

**Gated** — a regression here is a real break:

1. `SVM advertised`, `nested paging advertised`, `VM_CR allows SVM`,
   `EFER.SVME set`, host save area, NPT built.
2. **Long-mode guest under NPT** — VMRUN, guest writes memory, exits via
   VMMCALL, host sees the write.
3. **Real-mode guest under NPT** — same, entered at a low physical address with
   `CR0.PE=0` and paging off. This is what a hypervisor's VP startup trampoline
   does; SVM supports it natively, with no unrestricted-guest bit to negotiate
   as on Intel.

**Characterised** — recorded so a change is noticed, but believed to match
hardware, so not gated:

4. **Guest `EFER=0`** → VMRUN rejected (`SVM_EXIT_ERR`). A guest never sets
   `EFER.SVME` itself, so a hypervisor must put it there. KVM does exactly this
   in `svm_set_efer()`, which is why `do_vmexit()` saves `efer | SVME`
   (patch 0009).
5. **NPT entries with U/S clear** → nested page fault. KVM sets `PT_USER_MASK`
   on every NPT SPTE for the same reason, so requiring it is correct rather
   than an emulator artefact. Worth knowing because it produces
   `info1` = present+user, the same shape as Hyper-V's first nested fault.

## Notes

- QEMU's multiboot loader only accepts a 32-bit ELF container, so the 64-bit
  image is converted with `objcopy -O elf32-i386`. Everything is fixed-address
  at 1 MiB, so the conversion is clean.
- Built `-mno-red-zone`: #VMEXIT returns onto this stack.
- Built `-mno-sse`: SSE is never enabled, and gcc would otherwise emit it.
