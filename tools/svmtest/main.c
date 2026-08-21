/*
 * svmtest -- a minimal bare-metal AMD-V hypervisor, as a QEMU multiboot kernel.
 *
 * PLAN.md's T2 checklist asks for a small teaching hypervisor to initialise
 * under the harness before Hyper-V does. SimpleVisor and HyperPlatform are
 * both Intel VT-x, and the AMD equivalents are Windows drivers needing signing
 * and a way into a network-less guest. This does the same job with nothing but
 * QEMU: it enables SVM, builds a VMCB and nested page tables, VMRUNs a tiny
 * guest, and reports what happened over the serial port.
 *
 * It is also the controlled reproducer for the nested-paging fault that stops
 * Hyper-V (pan-31w.1) -- same code path, no Windows in the way.
 *
 *   ok   <n> <what>   a step succeeded
 *   FAIL <n> <what>   a step failed
 *   exit <code>       a #VMEXIT, with its exit code
 */

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;

#define MSR_EFER        0xC0000080
#define EFER_SVME       (1ULL << 12)
#define MSR_VM_HSAVE_PA 0xC0010117
#define MSR_VM_CR       0xC0010114

#define SVM_EXIT_VMMCALL 0x081
#define SVM_EXIT_NPF     0x400
#define SVM_EXIT_ERR     0xFFFFFFFFFFFFFFFFULL

/* ---- port I/O and MSRs ---------------------------------------------- */

static inline void outb(u16 port, u8 v)
{
    __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(port));
}
static inline u8 inb(u16 port)
{
    u8 v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline u64 rdmsr(u32 msr)
{
    u32 lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((u64)hi << 32) | lo;
}
static inline void wrmsr(u32 msr, u64 val)
{
    __asm__ volatile("wrmsr" :: "c"(msr), "a"((u32)val), "d"((u32)(val >> 32)));
}
static inline void cpuid(u32 leaf, u32 *a, u32 *b, u32 *c, u32 *d)
{
    __asm__ volatile("cpuid"
                     : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
                     : "a"(leaf), "c"(0));
}

/* ---- serial --------------------------------------------------------- */

#define COM1 0x3F8

static void serial_init(void)
{
    outb(COM1 + 1, 0x00);
    outb(COM1 + 3, 0x80);
    outb(COM1 + 0, 0x01);   /* 115200 */
    outb(COM1 + 1, 0x00);
    outb(COM1 + 3, 0x03);   /* 8N1 */
    outb(COM1 + 2, 0xC7);
    outb(COM1 + 4, 0x0B);
}

static void putc(char c)
{
    while (!(inb(COM1 + 5) & 0x20)) {
    }
    outb(COM1, (u8)c);
}

static void puts(const char *s)
{
    while (*s) {
        if (*s == '\n') {
            putc('\r');
        }
        putc(*s++);
    }
}

static void puthex(u64 v)
{
    const char *d = "0123456789abcdef";
    char buf[17];
    int i;

    buf[16] = 0;
    for (i = 15; i >= 0; i--) {
        buf[i] = d[v & 0xf];
        v >>= 4;
    }
    puts("0x");
    puts(buf);
}

static int step = 0;

static void ok(const char *what)
{
    puts("ok ");
    putc('0' + (++step));
    putc(' ');
    puts(what);
    putc('\n');
}

static void fail(const char *what)
{
    puts("FAIL ");
    putc('0' + (++step));
    putc(' ');
    puts(what);
    putc('\n');
}

/* ---- page-aligned structures ---------------------------------------- */

#define PAGE 4096
static u8 hsave[PAGE]      __attribute__((aligned(PAGE)));
static u8 vmcb[PAGE]       __attribute__((aligned(PAGE)));
static u8 guest_stack[PAGE] __attribute__((aligned(PAGE)));

/* Nested page tables: identity-map the low 1 GiB with 2 MiB pages. */
static u64 n_pml4[512] __attribute__((aligned(PAGE)));
static u64 n_pdpt[512] __attribute__((aligned(PAGE)));
static u64 n_pd[512]   __attribute__((aligned(PAGE)));

/* VMCB field offsets (AMD APM vol.2 appendix B). */
#define C_INTERCEPT_MISC1  0x00C   /* includes INTR/NMI... */
#define C_INTERCEPT_MISC2  0x010   /* includes VMRUN (bit 0), VMMCALL (bit 1) */
#define C_ASID             0x058
#define C_TLB_CTL          0x05C
#define C_NP_ENABLE        0x090
#define C_N_CR3            0x0B0
#define C_EXITCODE         0x070
#define C_EXITINFO1        0x078
#define C_EXITINFO2        0x080

#define S_ES               0x400
#define S_CS               0x410
#define S_SS               0x420
#define S_DS               0x430
#define S_GDTR             0x460
#define S_IDTR             0x470
#define S_EFER             0x4D0
#define S_CR4              0x548
#define S_CR3              0x550
#define S_CR0              0x558
#define S_RFLAGS           0x570
#define S_RIP              0x578
#define S_RSP              0x5D8
#define S_RAX              0x5F8

static inline void vmcb_w64(u32 off, u64 v) { *(volatile u64 *)(vmcb + off) = v; }
static inline void vmcb_w32(u32 off, u32 v) { *(volatile u32 *)(vmcb + off) = v; }
static inline void vmcb_w16(u32 off, u16 v) { *(volatile u16 *)(vmcb + off) = v; }
static inline u64  vmcb_r64(u32 off) { return *(volatile u64 *)(vmcb + off); }

/*
 * Segment entries in the VMCB are {selector, attrib, limit, base}, with the
 * attrib field holding the descriptor's type/DPL/P/L/DB/G bits packed into 12.
 */
static void set_seg(u32 off, u16 sel, u16 attr, u32 limit, u64 base)
{
    vmcb_w16(off + 0x0, sel);
    vmcb_w16(off + 0x2, attr);
    vmcb_w32(off + 0x4, limit);
    vmcb_w64(off + 0x8, base);
}

/* ---- the guest ------------------------------------------------------ */

/*
 * Runs in long mode under NPT, on the same identity mapping as the host. It
 * touches memory (to force a nested page walk), then leaves via VMMCALL.
 */
static volatile u64 guest_scratch;

__attribute__((noinline)) static void guest_entry(void)
{
    guest_scratch = 0x5AFE5AFE5AFE5AFEULL;
    __asm__ volatile("vmmcall");
    for (;;) {
        __asm__ volatile("hlt");
    }
}

/* ---- main ----------------------------------------------------------- */

static u64 host_cr0(void) { u64 v; __asm__ volatile("mov %%cr0, %0" : "=r"(v)); return v; }
static u64 host_cr3(void) { u64 v; __asm__ volatile("mov %%cr3, %0" : "=r"(v)); return v; }
static u64 host_cr4(void) { u64 v; __asm__ volatile("mov %%cr4, %0" : "=r"(v)); return v; }

void kmain(void)
{
    u32 a, b, c, d;
    u64 efer, vmcr;
    int i;

    serial_init();
    puts("\nsvmtest: minimal AMD-V hypervisor\n");

    /* 1. Is SVM advertised at all? */
    cpuid(0x80000001, &a, &b, &c, &d);
    if (!(c & (1u << 2))) {
        fail("CPUID 80000001 ECX.SVM not set");
        return;
    }
    ok("SVM advertised");

    /* 2. What does the SVM feature leaf say? */
    cpuid(0x8000000A, &a, &b, &c, &d);
    puts("   svm rev="); puthex(a);
    puts(" nasid="); puthex(b);
    puts(" feat="); puthex(d);
    puts("\n");
    if (!(d & 1)) {
        fail("nested paging (NP) not advertised");
        return;
    }
    ok("nested paging advertised");

    /* 3. SVM must not be locked out. */
    vmcr = rdmsr(MSR_VM_CR);
    if (vmcr & (1ULL << 4)) {         /* SVMDIS */
        fail("VM_CR.SVMDIS set");
        return;
    }
    ok("VM_CR allows SVM");

    /* 4. Enable it. */
    efer = rdmsr(MSR_EFER);
    wrmsr(MSR_EFER, efer | EFER_SVME);
    if (!(rdmsr(MSR_EFER) & EFER_SVME)) {
        fail("EFER.SVME did not stick");
        return;
    }
    ok("EFER.SVME set");

    wrmsr(MSR_VM_HSAVE_PA, (u64)(unsigned long)hsave);
    ok("host save area registered");

    /* 5. Nested page tables: identity, 1 GiB, 2 MiB pages, all U+RW+P. */
    n_pml4[0] = ((u64)(unsigned long)n_pdpt) | 0x7;
    n_pdpt[0] = ((u64)(unsigned long)n_pd) | 0x7;
    for (i = 0; i < 512; i++) {
        n_pd[i] = ((u64)i << 21) | 0x87;      /* P|RW|US|PS */
    }
    ok("nested page tables built");

    /* 6. VMCB. */
    for (i = 0; i < PAGE; i++) {
        vmcb[i] = 0;
    }
    vmcb_w32(C_INTERCEPT_MISC2, (1u << 0) | (1u << 1));  /* VMRUN | VMMCALL */
    vmcb_w32(C_ASID, 1);
    vmcb_w32(C_TLB_CTL, 1);                              /* flush all */
    vmcb_w64(C_NP_ENABLE, 1);
    vmcb_w64(C_N_CR3, (u64)(unsigned long)n_pml4);

    /* Guest runs in the host's own long-mode environment. */
    set_seg(S_CS, 0x08, 0x029B, 0xFFFFFFFF, 0);   /* P|S|code|read|A, L=1 */
    set_seg(S_DS, 0x10, 0x0293, 0xFFFFFFFF, 0);
    set_seg(S_ES, 0x10, 0x0293, 0xFFFFFFFF, 0);
    set_seg(S_SS, 0x10, 0x0293, 0xFFFFFFFF, 0);
    set_seg(S_GDTR, 0, 0, 0xFFFF, 0);
    set_seg(S_IDTR, 0, 0, 0xFFFF, 0);

    vmcb_w64(S_EFER, rdmsr(MSR_EFER));            /* LME|LMA|SVME|NXE */
    vmcb_w64(S_CR0, host_cr0());
    vmcb_w64(S_CR3, host_cr3());
    vmcb_w64(S_CR4, host_cr4());
    vmcb_w64(S_RFLAGS, 0x2);
    vmcb_w64(S_RIP, (u64)(unsigned long)guest_entry);
    vmcb_w64(S_RSP, (u64)(unsigned long)(guest_stack + PAGE - 16));
    vmcb_w64(S_RAX, 0);
    ok("VMCB built");

    /* 7. Run it. */
    puts("   vmrun...\n");
    {
        u64 vmcb_pa = (u64)(unsigned long)vmcb;
        __asm__ volatile(
            "mov %0, %%rax\n\t"
            "vmload %%rax\n\t"
            "vmrun  %%rax\n\t"
            "vmsave %%rax\n\t"
            :: "r"(vmcb_pa) : "rax", "memory");
    }

    {
        u64 code = vmcb_r64(C_EXITCODE);
        puts("exit "); puthex(code);
        puts(" info1="); puthex(vmcb_r64(C_EXITINFO1));
        puts(" info2="); puthex(vmcb_r64(C_EXITINFO2));
        puts("\n");

        if (code == SVM_EXIT_VMMCALL) {
            ok("guest ran and issued VMMCALL");
            puts("   guest_scratch="); puthex(guest_scratch); puts("\n");
            if (guest_scratch == 0x5AFE5AFE5AFE5AFEULL) {
                ok("guest memory write visible to host (NPT works)");
                puts("RESULT PASS\n");
            } else {
                fail("guest write not visible");
                puts("RESULT FAIL\n");
            }
        } else if (code == SVM_EXIT_NPF) {
            fail("nested page fault");
            puts("RESULT FAIL-NPF\n");
        } else if (code == SVM_EXIT_ERR) {
            fail("VMRUN rejected (SVM_EXIT_ERR): invalid guest state");
            puts("RESULT FAIL-ERR\n");
        } else {
            fail("unexpected exit code");
            puts("RESULT FAIL-OTHER\n");
        }
    }

    /* Tell the harness we are done: QEMU -device isa-debug-exit. */
    outb(0xF4, 0x00);
    for (;;) {
        __asm__ volatile("hlt");
    }
}
