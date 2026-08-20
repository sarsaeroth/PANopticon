/*
 * Freestanding i386 KVM-API VMM — proves an L2 guest executes.
 *
 * No libc: the analysis guest is Debian 7 (glibc 2.13) while this is built on a
 * far newer toolchain, so a dynamically linked binary would die on symbol
 * versions and a static one is ~700 KB, which is painful to ship over a serial
 * console. Raw int 0x80 syscalls avoid both problems and land at a few KB.
 *
 * The L2 payload runs in 16-bit real mode, executes CPUID leaf 1, and reports
 * ECX bit 31 (hypervisor-present) out an I/O port, trapping to us as
 * KVM_EXIT_IO.
 */

typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned char u8;

static inline int sys3(int n, int a, int b, int c)
{
    int r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "b"(a), "c"(b), "d"(c)
                     : "memory");
    return r;
}
/*
 * i386 mmap2 takes six arguments, the sixth in %ebp -- which GCC is also using
 * as the frame pointer, so an inline-asm wrapper for it is a reliable way to
 * corrupt the stack. old_mmap (syscall 90) takes a single pointer to an
 * argument block instead and avoids the problem entirely.
 */
struct mmap_args { u32 addr, len, prot, flags, fd, off; };

static void *do_mmap(u32 len, u32 prot, u32 flags, int fd)
{
    struct mmap_args a;
    a.addr = 0; a.len = len; a.prot = prot;
    a.flags = flags; a.fd = (u32)fd; a.off = 0;
    return (void *)sys3(90 /* old_mmap */, (int)&a, 0, 0);
}

#define SYS_exit   1
#define SYS_write  4
#define SYS_open   5
#define SYS_ioctl 54

#define KVM_GET_API_VERSION      0xAE00
#define KVM_CREATE_VM            0xAE01
#define KVM_GET_VCPU_MMAP_SIZE   0xAE04
#define KVM_CREATE_VCPU          0xAE41
#define KVM_SET_USER_MEMORY_REGION 0x4020AE46
#define KVM_RUN                  0xAE80
#define KVM_GET_SREGS            0x8138AE83
#define KVM_SET_SREGS            0x4138AE84
#define KVM_SET_REGS             0x4090AE82

#define KVM_EXIT_IO  2
#define KVM_EXIT_HLT 5

/* GCC will happily turn hand-written loops into calls to strlen/memcpy/memset
   even under -nostdlib, so provide them rather than fight the optimiser. */
void *memset(void *d, int c, unsigned n)
{ u8 *p = d; while (n--) *p++ = (u8)c; return d; }
void *memcpy(void *d, const void *s, unsigned n)
{ u8 *a = d; const u8 *b = s; while (n--) *a++ = *b++; return d; }
unsigned strlen(const char *s)
{ unsigned n = 0; while (s[n]) n++; return n; }

static void outs(const char *s)
{
    sys3(SYS_write, 1, (int)s, (int)strlen(s));
}
static void outnum(int v)
{
    char b[12]; int i = 11; b[i--] = 0;
    if (!v) b[i--] = '0';
    while (v > 0) { b[i--] = '0' + (v % 10); v /= 10; }
    outs(&b[i + 1]);
}

/* mov al,1; out 0x10,al; mov ax,1; cpuid; bt ecx,31; jc +4; mov al,0; jmp +2;
   mov al,2; out 0x11,al; hlt */
static const u8 payload[] = {
    0xB0, 0x01, 0xE6, 0x10,
    0xB8, 0x01, 0x00, 0x0F, 0xA2,
    0x0F, 0xBA, 0xE1, 0x1F,
    0x72, 0x04, 0xB0, 0x00, 0xEB, 0x02, 0xB0, 0x02,
    0xE6, 0x11,
    0xF4,
};

struct umr { u32 slot, flags; u64 gpa, size, uaddr; };

void _start(void)
{
    int kvm, vm, vcpu, msz, i;
    struct umr r;
    u8 *mem, *run;
    unsigned char sregs[0x138], regs[0x90];
    int alive = 0, hv = -1;

    kvm = sys3(SYS_open, (int)"/dev/kvm", 2 /*O_RDWR*/, 0);
    if (kvm < 0) { outs("L2RESULT open_kvm_failed\n"); sys3(SYS_exit, 1, 0, 0); }

    outs("L2RESULT api="); outnum(sys3(SYS_ioctl, kvm, KVM_GET_API_VERSION, 0));
    outs("\n");

    outs("L2STEP S1_createvm\n");
    vm = sys3(SYS_ioctl, kvm, KVM_CREATE_VM, 0);
    if (vm < 0) { outs("L2RESULT create_vm_failed\n"); sys3(SYS_exit, 1, 0, 0); }

    outs("L2STEP S2_mmapmem\n");
    mem = (u8 *)do_mmap(0x10000, 3 /*RW*/, 0x21 /*SHARED|ANON*/, -1);
    if ((int)mem == -1 || !mem) { outs("L2RESULT mmap_mem_failed\n"); sys3(SYS_exit,1,0,0); }
    for (i = 0; i < (int)sizeof(payload); i++) mem[0x1000 + i] = payload[i];

    outs("L2STEP S3_setmem\n");
    for (i = 0; i < (int)sizeof(r); i++) ((u8 *)&r)[i] = 0;
    r.slot = 0; r.gpa = 0; r.size = 0x10000; r.uaddr = (u32)mem;
    if (sys3(SYS_ioctl, vm, KVM_SET_USER_MEMORY_REGION, (int)&r) < 0) {
        outs("L2RESULT set_mem_failed\n"); sys3(SYS_exit, 1, 0, 0);
    }

    outs("L2STEP S4_createvcpu\n");
    vcpu = sys3(SYS_ioctl, vm, KVM_CREATE_VCPU, 0);
    if (vcpu < 0) { outs("L2RESULT create_vcpu_failed\n"); sys3(SYS_exit, 1, 0, 0); }

    outs("L2STEP S5_mmapsize\n");
    msz = sys3(SYS_ioctl, kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
    run = (u8 *)do_mmap((u32)msz, 3, 1 /*SHARED*/, vcpu);
    if ((int)run == -1 || !run) { outs("L2RESULT mmap_run_failed\n"); sys3(SYS_exit,1,0,0); }

    outs("L2STEP S6_sregs\n");
    sys3(SYS_ioctl, vcpu, KVM_GET_SREGS, (int)sregs);
    /* struct kvm_segment: u64 base @0x00, u32 limit @0x08, u16 selector @0x0C.
       Reset state leaves cs.base=0xffff0000/selector=0xf000, so both must be
       cleared to execute at a flat 0x0000:0x1000. */
    *(u64 *)&sregs[0x00] = 0;              /* cs.base     */
    *(u32 *)&sregs[0x08] = 0xffff;         /* cs.limit    */
    *(unsigned short *)&sregs[0x0C] = 0;   /* cs.selector */
    sys3(SYS_ioctl, vcpu, KVM_SET_SREGS, (int)sregs);

    outs("L2STEP S7_regs\n");
    for (i = 0; i < (int)sizeof(regs); i++) regs[i] = 0;
    *(u64 *)&regs[0x80] = 0x1000;   /* rip  */
    *(u64 *)&regs[0x88] = 0x2;      /* rflags */
    sys3(SYS_ioctl, vcpu, KVM_SET_REGS, (int)regs);

    outs("L2STEP S8_run\n");
    for (;;) {
        if (sys3(SYS_ioctl, vcpu, KVM_RUN, 0) < 0) {
            outs("L2RESULT kvm_run_failed\n"); sys3(SYS_exit, 1, 0, 0);
        }
        u32 reason = *(u32 *)(run + 8);
        if (reason == KVM_EXIT_IO) {
            /*
             * struct kvm_run: exit_reason @0x08, cr8 @0x10, apic_base @0x18,
             * then the exit union at 0x20. Within it, struct io is
             * { u8 direction; u8 size; u16 port; u32 count; u64 data_offset; }
             * so port sits at 0x22 and data_offset at 0x28. Reading
             * data_offset from 0x18 instead picks up apic_base and yields a
             * wild pointer.
             */
            unsigned short port = *(unsigned short *)(run + 0x22);
            u64 off = *(u64 *)(run + 0x28);
            u8 port_lo = (u8)port;
            u8 v = *(run + (u32)off);
            if (port_lo == 0x10) alive = v; else if (port_lo == 0x11) hv = v;
            continue;
        }
        if (reason == KVM_EXIT_HLT) break;
        outs("L2RESULT unexpected_exit="); outnum(reason); outs("\n");
        sys3(SYS_exit, 1, 0, 0);
    }

    outs("L2RESULT alive="); outnum(alive);
    outs(" hypervisor_bit=");
    outs(hv == 2 ? "SET" : (hv == 0 ? "clear" : "unknown"));
    outs("\nL2RESULT L2_EXECUTED_OK\n");
    sys3(SYS_exit, 0, 0, 0);
}
