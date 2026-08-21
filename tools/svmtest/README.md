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

Expected:

```
ok 1 SVM advertised
   svm rev=0x1 nasid=0x8000 feat=0x9        <- NP | NRIPSAVE
ok 2 nested paging advertised
ok 3 VM_CR allows SVM
ok 4 EFER.SVME set
ok 5 host save area registered
ok 6 nested page tables built
ok 7 VMCB built
exit 0x81 ...                               <- SVM_EXIT_VMMCALL
ok 8 guest ran and issued VMMCALL
ok 9 guest memory write visible to host (NPT works)
RESULT PASS
```

## Notes

- QEMU's multiboot loader only accepts a 32-bit ELF container, so the 64-bit
  image is converted with `objcopy -O elf32-i386`. Everything is fixed-address
  at 1 MiB, so the conversion is clean.
- Built `-mno-red-zone`: #VMEXIT returns onto this stack.
- Built `-mno-sse`: SSE is never enabled, and gcc would otherwise emit it.
