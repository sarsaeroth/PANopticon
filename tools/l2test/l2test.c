/*
 * Minimal KVM-API VMM: proves an L2 guest actually executes.
 *
 * PLAN.md 8.1's T2 checkpoint asks for two things beyond "the hypervisor
 * initialises": that an L2 guest runs, and that a CPUID-based
 * hypervisor-presence test be run from inside it. Loading kvm_amd only shows
 * the hypervisor came up; it does not show that VMRUN/#VMEXIT round-trips
 * work. This does.
 *
 * The L2 payload runs in 16-bit real mode (no paging or descriptor setup
 * needed), executes CPUID leaf 1, and reports ECX bit 31 -- the
 * hypervisor-present bit -- out an I/O port, which traps to us as KVM_EXIT_IO.
 *
 * Built for the analysis guest, which has no compiler and no network, so it is
 * cross-compiled on the host and shipped in over the serial console.
 */

#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

/* 16-bit real-mode payload, loaded at guest physical 0x1000. */
static const uint8_t payload[] = {
    /* signal "L2 is alive" before doing anything else */
    0xB0, 0x01,             /* mov al, 1        */
    0xE6, 0x10,             /* out 0x10, al     */

    /* CPUID leaf 1 -> ECX bit 31 is the hypervisor-present bit */
    0xB8, 0x01, 0x00,       /* mov ax, 1        */
    0x0F, 0xA2,             /* cpuid            */
    0x0F, 0xBA, 0xE1, 0x1F, /* bt ecx, 31       */
    0x72, 0x04,             /* jc  hv_set       */
    0xB0, 0x00,             /* mov al, 0        */
    0xEB, 0x02,             /* jmp report       */
    0xB0, 0x02,             /* hv_set: mov al,2 */
    0xE6, 0x11,             /* report: out 0x11, al */

    /* report CPUID leaf 0 vendor: send EBX bytes out port 0x12 */
    0xB8, 0x00, 0x00,       /* mov ax, 0        */
    0x0F, 0xA2,             /* cpuid            */
    0x89, 0xD8,             /* mov ax, bx       */
    0xE6, 0x12,             /* out 0x12, al     */
    0x88, 0xE0,             /* mov al, ah       */
    0xE6, 0x12,             /* out 0x12, al     */

    0xF4,                   /* hlt              */
};

int main(void)
{
    int kvm, vm, vcpu, mmap_sz;
    struct kvm_userspace_memory_region region;
    struct kvm_sregs sregs;
    struct kvm_regs regs;
    struct kvm_run *run;
    uint8_t *mem;
    int alive = 0, hv = -1, vendor_n = 0;
    char vendor[8];

    kvm = open("/dev/kvm", O_RDWR);
    if (kvm < 0) { printf("L2RESULT open(/dev/kvm) failed\n"); return 1; }

    printf("L2RESULT api=%d\n", ioctl(kvm, KVM_GET_API_VERSION, 0));

    vm = ioctl(kvm, KVM_CREATE_VM, 0);
    if (vm < 0) { printf("L2RESULT KVM_CREATE_VM failed\n"); return 1; }

    mem = mmap(NULL, 0x10000, PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    memcpy(mem + 0x1000, payload, sizeof(payload));

    memset(&region, 0, sizeof(region));
    region.slot = 0;
    region.guest_phys_addr = 0;
    region.memory_size = 0x10000;
    region.userspace_addr = (uint64_t)(unsigned long)mem;
    if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region) < 0) {
        printf("L2RESULT set_memory failed\n"); return 1;
    }

    vcpu = ioctl(vm, KVM_CREATE_VCPU, 0);
    if (vcpu < 0) { printf("L2RESULT KVM_CREATE_VCPU failed\n"); return 1; }

    mmap_sz = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
    run = mmap(NULL, mmap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu, 0);

    /* real mode at 0x0000:0x1000 */
    ioctl(vcpu, KVM_GET_SREGS, &sregs);
    sregs.cs.selector = 0; sregs.cs.base = 0;
    ioctl(vcpu, KVM_SET_SREGS, &sregs);

    memset(&regs, 0, sizeof(regs));
    regs.rip = 0x1000;
    regs.rflags = 0x2;
    ioctl(vcpu, KVM_SET_REGS, &regs);

    for (;;) {
        if (ioctl(vcpu, KVM_RUN, 0) < 0) {
            printf("L2RESULT KVM_RUN failed\n"); return 1;
        }
        if (run->exit_reason == KVM_EXIT_IO) {
            uint8_t v = *((uint8_t *)run + run->io.data_offset);
            if (run->io.port == 0x10) alive = v;
            else if (run->io.port == 0x11) hv = v;
            else if (run->io.port == 0x12 && vendor_n < 7)
                vendor[vendor_n++] = (char)v;
            continue;
        }
        if (run->exit_reason == KVM_EXIT_HLT) break;
        printf("L2RESULT unexpected exit_reason=%d\n", run->exit_reason);
        return 1;
    }

    vendor[vendor_n] = 0;
    printf("L2RESULT alive=%d hypervisor_bit=%s vendor_ebx=%s\n",
           alive, hv == 2 ? "SET" : (hv == 0 ? "clear" : "?"), vendor);
    printf("L2RESULT L2_EXECUTED_OK\n");
    return 0;
}
