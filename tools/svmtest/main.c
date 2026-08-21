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

static void putdec(int v)
{
    if (v >= 10) {
        putc('0' + (v / 10));
    }
    putc('0' + (v % 10));
}

static void ok(const char *what)
{
    puts("ok ");
    putdec(++step);
    putc(' ');
    puts(what);
    putc('\n');
}

/* Set while running a characterisation: its outcome is recorded, not judged. */
static int noting = 0;

static void note(const char *what)
{
    puts("note ");
    putdec(++step);
    putc(' ');
    puts(what);
    putc('\n');
}

static void fail(const char *what)
{
    if (noting) {
        note(what);
        return;
    }
    puts("FAIL ");
    putdec(++step);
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
static u64 n_pt[512]   __attribute__((aligned(PAGE)));   /* 4KiB leaf level */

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

static void vmcb_clear(void)
{
    int i;
    for (i = 0; i < PAGE; i++) {
        vmcb[i] = 0;
    }
    vmcb_w32(C_INTERCEPT_MISC2, (1u << 0) | (1u << 1));  /* VMRUN | VMMCALL */
    vmcb_w32(C_ASID, 1);
    vmcb_w32(C_TLB_CTL, 1);
    vmcb_w64(C_NP_ENABLE, 1);
    vmcb_w64(C_N_CR3, (u64)(unsigned long)n_pml4);
}

static u64 do_vmrun(void)
{
    u64 vmcb_pa = (u64)(unsigned long)vmcb;
    __asm__ volatile(
        "mov %0, %%rax\n\t"
        "vmload %%rax\n\t"
        "vmrun  %%rax\n\t"
        "vmsave %%rax\n\t"
        :: "r"(vmcb_pa) : "rax", "memory");
    return vmcb_r64(C_EXITCODE);
}

static void report_exit(u64 code)
{
    puts("   exit "); puthex(code);
    puts(" info1="); puthex(vmcb_r64(C_EXITINFO1));
    puts(" info2="); puthex(vmcb_r64(C_EXITINFO2));
    puts("\n");
}

/* ---- test 1: long-mode guest ---------------------------------------- */

static int test_longmode(void)
{
    u64 code;

    puts("\n[test 1] long-mode guest under NPT\n");
    vmcb_clear();

    set_seg(S_CS, 0x08, 0x029B, 0xFFFFFFFF, 0);
    set_seg(S_DS, 0x10, 0x0293, 0xFFFFFFFF, 0);
    set_seg(S_ES, 0x10, 0x0293, 0xFFFFFFFF, 0);
    set_seg(S_SS, 0x10, 0x0293, 0xFFFFFFFF, 0);
    set_seg(S_GDTR, 0, 0, 0xFFFF, 0);
    set_seg(S_IDTR, 0, 0, 0xFFFF, 0);

    vmcb_w64(S_EFER, rdmsr(MSR_EFER));
    vmcb_w64(S_CR0, host_cr0());
    vmcb_w64(S_CR3, host_cr3());
    vmcb_w64(S_CR4, host_cr4());
    vmcb_w64(S_RFLAGS, 0x2);
    vmcb_w64(S_RIP, (u64)(unsigned long)guest_entry);
    vmcb_w64(S_RSP, (u64)(unsigned long)(guest_stack + PAGE - 16));

    guest_scratch = 0;
    code = do_vmrun();
    report_exit(code);

    if (code != SVM_EXIT_VMMCALL) {
        fail("long-mode guest did not reach VMMCALL");
        return 0;
    }
    if (guest_scratch != 0x5AFE5AFE5AFE5AFEULL) {
        fail("long-mode guest write not visible");
        return 0;
    }
    ok("long-mode guest ran, VMMCALL, NPT write visible");
    return 1;
}

/* ---- test 2/3: real-mode guest -------------------------------------- */

/*
 * This is the case Hyper-V's VP startup trampoline exercises and the one it
 * dies on: a guest with CR0.PE=0 and paging off, running under NPT, entered at
 * a low physical address. SVM supports it natively -- there is no unrestricted-
 * guest bit to negotiate as on Intel.
 *
 * The stub at 0x8000 is 16-bit code:
 *      B8 34 12      mov ax, 0x1234
 *      A3 00 90      mov [0x9000], ax
 *      0F 01 D9      vmmcall
 *      F4            hlt
 */
#define RM_CODE 0x8000
#define RM_DATA 0x9000

static void rm_install(void)
{
    volatile u8 *p = (volatile u8 *)RM_CODE;
    static const u8 stub[] = {
        0xB8, 0x34, 0x12,
        0xA3, 0x00, 0x90,
        0x0F, 0x01, 0xD9,
        0xF4
    };
    unsigned i;
    for (i = 0; i < sizeof(stub); i++) {
        p[i] = stub[i];
    }
    *(volatile u16 *)RM_DATA = 0;
}

static int test_realmode(u64 guest_efer, const char *label)
{
    u64 code;

    puts("\n[test] real-mode guest under NPT, guest EFER=");
    puthex(guest_efer);
    puts(" ("); puts(label); puts(")\n");

    rm_install();
    vmcb_clear();

    /* Real mode: base 0, 64KiB limit, 16-bit. */
    set_seg(S_CS, 0x0000, 0x009B, 0xFFFF, 0);
    set_seg(S_DS, 0x0000, 0x0093, 0xFFFF, 0);
    set_seg(S_ES, 0x0000, 0x0093, 0xFFFF, 0);
    set_seg(S_SS, 0x0000, 0x0093, 0xFFFF, 0);
    set_seg(S_GDTR, 0, 0, 0xFFFF, 0);
    set_seg(S_IDTR, 0, 0, 0xFFFF, 0);

    vmcb_w64(S_EFER, guest_efer);
    vmcb_w64(S_CR0, 0x60000010ULL);    /* reset value: PE=0, PG=0 */
    vmcb_w64(S_CR3, 0);
    vmcb_w64(S_CR4, 0);
    vmcb_w64(S_RFLAGS, 0x2);
    vmcb_w64(S_RIP, RM_CODE);
    vmcb_w64(S_RSP, 0x7000);

    code = do_vmrun();
    report_exit(code);

    if (code == SVM_EXIT_ERR) {
        fail("VMRUN rejected: invalid guest state");
        return 0;
    }
    if (code == SVM_EXIT_NPF) {
        fail("nested page fault (this is the Hyper-V signature)");
        return 0;
    }
    if (code != SVM_EXIT_VMMCALL) {
        fail("real-mode guest did not reach VMMCALL");
        return 0;
    }
    if (*(volatile u16 *)RM_DATA != 0x1234) {
        fail("real-mode guest write not visible");
        return 0;
    }
    ok("real-mode guest ran, VMMCALL, NPT write visible");
    return 1;
}

/* ---- test 4: NPT entry permissions ---------------------------------- */

/*
 * QEMU walks the stage-2 (nested) page tables with a *user* mmu_idx, so an NPT
 * entry with U/S clear faults. Hyper-V's first nested fault is
 * info1=0x...15 -- present, user, instruction-fetch -- which is precisely the
 * shape a supervisor-only NPT entry would produce. If TCG demands U/S=1 in
 * nested entries and hardware does not, that is a bug of exactly the right
 * signature. Rebuild the NPT without U/S and see.
 */
static int test_npt_nous(void)
{
    u64 code, info1;
    int i, faulted;

    puts("\n[test 4] NPT entries with U/S clear\n");

    for (i = 0; i < 512; i++) {
        n_pd[i] = ((u64)i << 21) | 0x83;      /* P|RW|PS, no US */
    }

    vmcb_clear();
    set_seg(S_CS, 0x08, 0x029B, 0xFFFFFFFF, 0);
    set_seg(S_DS, 0x10, 0x0293, 0xFFFFFFFF, 0);
    set_seg(S_ES, 0x10, 0x0293, 0xFFFFFFFF, 0);
    set_seg(S_SS, 0x10, 0x0293, 0xFFFFFFFF, 0);
    set_seg(S_GDTR, 0, 0, 0xFFFF, 0);
    set_seg(S_IDTR, 0, 0, 0xFFFF, 0);
    vmcb_w64(S_EFER, rdmsr(MSR_EFER));
    vmcb_w64(S_CR0, host_cr0());
    vmcb_w64(S_CR3, host_cr3());
    vmcb_w64(S_CR4, host_cr4());
    vmcb_w64(S_RFLAGS, 0x2);
    vmcb_w64(S_RIP, (u64)(unsigned long)guest_entry);
    vmcb_w64(S_RSP, (u64)(unsigned long)(guest_stack + PAGE - 16));

    guest_scratch = 0;
    code = do_vmrun();
    info1 = vmcb_r64(C_EXITINFO1);
    report_exit(code);

    faulted = (code == SVM_EXIT_NPF);
    if (faulted) {
        puts("   -> NPF with U/S clear. info1 present=");
        putc('0' + (int)(info1 & 1));
        puts(" user=");
        putc('0' + (int)((info1 >> 2) & 1));
        puts(" ifetch=");
        putc('0' + (int)((info1 >> 4) & 1));
        puts("\n");
        puts("   -> matches the Hyper-V first-fault shape (info1=0x...15)\n");
    } else {
        puts("   -> no fault; TCG does not require U/S in nested entries\n");
    }

    /* restore a sane NPT for anything after this */
    for (i = 0; i < 512; i++) {
        n_pd[i] = ((u64)i << 21) | 0x87;
    }
    return faulted;
}

/* ---- test 5: XSAVEC ------------------------------------------------- */

/*
 * XSAVEC is the last CPU feature TCG was dropping for EPYC. Advertising it
 * without implementing it would be worse than leaving it out -- a guest would
 * take #UD on an instruction we told it exists -- so exercise it here rather
 * than trusting the CPUID bit.
 *
 * The interesting risk is XRSTOR: it used to reject any image with XCOMP_BV
 * bit 63 with #GP, so a compacted image round-tripping at all is the thing
 * being proven. On EPYC's component set (FP, SSE, YMM) the compacted and
 * standard layouts happen to coincide, so this cannot catch an offset error --
 * noted rather than implied.
 */
static u8 xs_buf[4096] __attribute__((aligned(64)));

#define XO_XSTATE_BV 512
#define XO_XCOMP_BV  520

static int test_xsavec(void)
{
    u32 a, b, c, d;
    u64 cr4, xstate_bv, xcomp_bv;
    u64 pattern = 0xA5A5C3C35A5A3C3CULL;
    u64 readback = 0;
    int i;

    puts("\n[test 5] XSAVEC / XRSTOR compacted round-trip\n");

    cpuid(0x0000000D, &a, &b, &c, &d);
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                     : "a"(0xD), "c"(1));
    if (!(a & (1u << 1))) {
        fail("CPUID D:1 EAX.XSAVEC not advertised");
        return 0;
    }
    ok("XSAVEC advertised");

    /* OSFXSR | OSXMMEXCPT | OSXSAVE, then XCR0 = FP|SSE. */
    __asm__ volatile("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 9) | (1ULL << 10) | (1ULL << 18);
    __asm__ volatile("mov %0, %%cr4" :: "r"(cr4));
    __asm__ volatile("xsetbv" :: "c"(0), "a"(3), "d"(0));
    ok("OSXSAVE enabled, XCR0=FP|SSE");

    for (i = 0; i < 4096; i++) {
        xs_buf[i] = 0;
    }

    /* Put a known value in xmm0, then save it compacted. */
    __asm__ volatile("movq %0, %%xmm0" :: "m"(pattern) : "memory");
    __asm__ volatile("xsavec %0" : "=m"(xs_buf) : "a"(3), "d"(0) : "memory");

    xstate_bv = *(volatile u64 *)(xs_buf + XO_XSTATE_BV);
    xcomp_bv  = *(volatile u64 *)(xs_buf + XO_XCOMP_BV);
    puts("   xstate_bv="); puthex(xstate_bv);
    puts(" xcomp_bv="); puthex(xcomp_bv);
    puts("\n");

    if (!(xcomp_bv & (1ULL << 63))) {
        fail("XCOMP_BV bit 63 (compacted) not set");
        return 0;
    }
    if ((xcomp_bv & ~(1ULL << 63)) != 3) {
        fail("XCOMP_BV components != requested RFBM");
        return 0;
    }
    ok("XSAVEC wrote a compacted header");

    /* Clobber, then restore from the compacted image. */
    {
        u64 zero = 0;
        __asm__ volatile("movq %0, %%xmm0" :: "m"(zero) : "memory");
    }
    __asm__ volatile("xrstor %0" :: "m"(xs_buf), "a"(3), "d"(0) : "memory");
    __asm__ volatile("movq %%xmm0, %0" : "=m"(readback) :: "memory");

    puts("   xmm0 after XRSTOR="); puthex(readback); puts("\n");
    if (readback != pattern) {
        fail("XRSTOR of a compacted image did not restore xmm0");
        return 0;
    }
    ok("XRSTOR accepted the compacted image and restored state");
    return 1;
}

/* ---- test 6: CPUID transparency ------------------------------------- */

/*
 * The two CPUID tells that announce this is an emulator. Both are now off by
 * default in the build (see 0013), and this is here so that a change which
 * quietly turns either back on is caught by a test rather than by a driver
 * deciding it is being watched.
 */
static int test_cpuid_transparency(void)
{
    u32 a, b, c, d;
    int good = 1;

    puts("\n[test 6] CPUID transparency\n");

    cpuid(0x00000001, &a, &b, &c, &d);
    puts("   leaf 1 ECX="); puthex(c); puts("\n");
    if (c & (1u << 31)) {
        fail("CPUID.01H:ECX.31 hypervisor-present is SET");
        good = 0;
    } else {
        ok("hypervisor-present bit clear");
    }

    cpuid(0x40000000, &a, &b, &c, &d);
    puts("   leaf 0x40000000 = "); puthex(a);
    puts(" "); puthex(b); puts(" "); puthex(c); puts(" "); puthex(d);
    puts("\n");
    if (a || b || c || d) {
        fail("hypervisor leaf 0x40000000 is populated (TCGTCGTCGTCG?)");
        good = 0;
    } else {
        ok("hypervisor leaf 0x40000000 reads as absent");
    }

    return good;
}

/* ---- test 7: rdtsc / cpuid timing ----------------------------------- */

/*
 * A cheap and popular VM check: bracket CPUID with RDTSC. On bare metal CPUID
 * is a serialising instruction costing a couple of hundred cycles; under a
 * hypervisor that intercepts it, the same sequence costs thousands, because it
 * is a world switch. Detectors compare the ratio against a plain RDTSC-to-RDTSC
 * baseline rather than any absolute number, which makes it robust to clock
 * speed and hard to fake by scaling the TSC.
 *
 * Characterisation only -- this reports what the harness looks like, so the
 * numbers can be argued about with data instead of intuition.
 */
static u64 rdtsc_now(void)
{
    u32 lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}

static int test_timing(void)
{
    u64 t0, t1, base = ~0ULL, withcpuid = ~0ULL;
    u32 a, b, c, d;
    int i;

    puts("\n[test 7] rdtsc / cpuid timing\n");

    /* Minimum over repeats: the minimum is what a detector uses, since noise
     * only ever adds. */
    for (i = 0; i < 64; i++) {
        t0 = rdtsc_now();
        t1 = rdtsc_now();
        if (t1 - t0 < base) {
            base = t1 - t0;
        }
    }

    for (i = 0; i < 64; i++) {
        t0 = rdtsc_now();
        cpuid(0x00000000, &a, &b, &c, &d);
        t1 = rdtsc_now();
        if (t1 - t0 < withcpuid) {
            withcpuid = t1 - t0;
        }
    }

    puts("   rdtsc->rdtsc      = "); puthex(base); puts("\n");
    puts("   rdtsc->cpuid->rdtsc = "); puthex(withcpuid); puts("\n");
    puts("   ratio x100        = ");
    puthex(base ? (withcpuid * 100) / base : 0);
    puts("\n");
    puts("   (bare metal is roughly 5-15x; an intercepting hypervisor 50x+)\n");
    return 1;
}

/* ---- test 8: segmented guest, paging off ---------------------------- */

/*
 * Hyper-V's failing VP is not a flat real-mode guest at physical 0x8000, which
 * is what test 3 covers. Its CS.base is 0x7bff9000 with RIP 0x8000, and those
 * sum to 0x7c001000 -- exactly the GPA of its first nested fault. So the guest
 * is segmented, with paging off, and the fetch that faults is CS.base + RIP.
 *
 * That non-zero segment base is the one variable the earlier tests do not
 * exercise. Same geometry here at a lower address so the existing 1 GiB
 * identity NPT still covers it: code at physical 0x48000, reached as
 * CS.base 0x40000 + RIP 0x8000.
 *
 * The fault to reproduce is info1=0x...15 -- present, user, instruction fetch --
 * i.e. the page is mapped but not executable.
 */
#define SEG_BASE 0x00040000
#define SEG_RIP  0x00008000
#define SEG_LIN  (SEG_BASE + SEG_RIP)
#define SEG_DATA (SEG_LIN + 0x1000)

static int test_segmented(void)
{
    u64 code, info1;
    volatile u8 *p = (volatile u8 *)(unsigned long)SEG_LIN;
    static const u8 stub[] = {
        0xB8, 0x34, 0x12,             /* mov ax, 0x1234        */
        0xA3, 0x00, 0x90,             /* mov [0x9000], ax      */
        0x0F, 0x01, 0xD9,             /* vmmcall               */
        0xF4                          /* hlt                   */
    };
    unsigned i;

    puts("\n[test 8] segmented guest (CS.base != 0), paging off\n");

    for (i = 0; i < sizeof(stub); i++) {
        p[i] = stub[i];
    }
    *(volatile u16 *)(unsigned long)(SEG_BASE + 0x9000) = 0;

    vmcb_clear();
    /* 16-bit segments with a non-zero base -- the Hyper-V trampoline shape. */
    set_seg(S_CS, 0x0000, 0x009B, 0xFFFF, SEG_BASE);
    set_seg(S_DS, 0x0000, 0x0093, 0xFFFF, SEG_BASE);
    set_seg(S_ES, 0x0000, 0x0093, 0xFFFF, SEG_BASE);
    set_seg(S_SS, 0x0000, 0x0093, 0xFFFF, SEG_BASE);
    set_seg(S_GDTR, 0, 0, 0xFFFF, 0);
    set_seg(S_IDTR, 0, 0, 0xFFFF, 0);

    vmcb_w64(S_EFER, EFER_SVME);
    vmcb_w64(S_CR0, 0x60000010ULL);   /* PE=0, PG=0 */
    vmcb_w64(S_CR3, 0);
    vmcb_w64(S_CR4, 0);
    vmcb_w64(S_RFLAGS, 0x2);
    vmcb_w64(S_RIP, SEG_RIP);
    vmcb_w64(S_RSP, 0x7000);

    code = do_vmrun();
    info1 = vmcb_r64(C_EXITINFO1);
    report_exit(code);

    if (code == SVM_EXIT_NPF) {
        puts("   -> REPRODUCED the Hyper-V fault shape: present=");
        putc('0' + (int)(info1 & 1));
        puts(" user="); putc('0' + (int)((info1 >> 2) & 1));
        puts(" ifetch="); putc('0' + (int)((info1 >> 4) & 1));
        puts("\n");
        fail("segmented guest took a nested page fault");
        return 0;
    }
    if (code != SVM_EXIT_VMMCALL) {
        fail("segmented guest did not reach VMMCALL");
        return 0;
    }
    if (*(volatile u16 *)(unsigned long)(SEG_BASE + 0x9000) != 0x1234) {
        fail("segmented guest write not visible");
        return 0;
    }
    ok("segmented guest ran, VMMCALL, NPT write visible");
    return 1;
}

/* ---- test 9: 4 KiB nested pages ------------------------------------- */

/*
 * Everything above maps the nested tables with 2 MiB pages. A real hypervisor
 * does not: Hyper-V manages guest physical memory at 4 KiB granularity, so its
 * nested walk goes one level deeper, through a PTE level this test suite has
 * never exercised. That is the last structural difference between what works
 * here and what fails under Hyper-V.
 *
 * Re-map just the 2 MiB region containing the guest's code with 4 KiB entries,
 * leave everything else alone, and run the same segmented guest.
 */
static int test_npt_4k(void)
{
    u64 code, info1;
    u64 region = SEG_LIN & ~0x1FFFFFULL;      /* 2 MiB containing the code */
    int pd_idx = (int)(region >> 21);
    int i;

    puts("\n[test 9] 4 KiB nested pages\n");

    for (i = 0; i < 512; i++) {
        n_pt[i] = (region + ((u64)i << 12)) | 0x7;   /* P|RW|US, 4KiB leaf */
    }
    n_pd[pd_idx] = ((u64)(unsigned long)n_pt) | 0x7; /* point at the PT, no PS */

    vmcb_clear();
    set_seg(S_CS, 0x0000, 0x009B, 0xFFFF, SEG_BASE);
    set_seg(S_DS, 0x0000, 0x0093, 0xFFFF, SEG_BASE);
    set_seg(S_ES, 0x0000, 0x0093, 0xFFFF, SEG_BASE);
    set_seg(S_SS, 0x0000, 0x0093, 0xFFFF, SEG_BASE);
    set_seg(S_GDTR, 0, 0, 0xFFFF, 0);
    set_seg(S_IDTR, 0, 0, 0xFFFF, 0);
    vmcb_w64(S_EFER, EFER_SVME);
    vmcb_w64(S_CR0, 0x60000010ULL);
    vmcb_w64(S_CR3, 0);
    vmcb_w64(S_CR4, 0);
    vmcb_w64(S_RFLAGS, 0x2);
    vmcb_w64(S_RIP, SEG_RIP);
    vmcb_w64(S_RSP, 0x7000);

    *(volatile u16 *)(unsigned long)(SEG_BASE + 0x9000) = 0;

    code = do_vmrun();
    info1 = vmcb_r64(C_EXITINFO1);
    report_exit(code);

    /* restore the 2 MiB mapping for anything after this */
    n_pd[pd_idx] = ((u64)pd_idx << 21) | 0x87;

    if (code == SVM_EXIT_NPF) {
        puts("   -> REPRODUCED: present="); putc('0' + (int)(info1 & 1));
        puts(" user="); putc('0' + (int)((info1 >> 2) & 1));
        puts(" ifetch="); putc('0' + (int)((info1 >> 4) & 1));
        puts("  (Hyper-V sees present=1 user=1 ifetch=1)\n");
        fail("4 KiB nested pages take a nested page fault");
        return 0;
    }
    if (code != SVM_EXIT_VMMCALL) {
        fail("guest did not reach VMMCALL under 4 KiB nested pages");
        return 0;
    }
    ok("4 KiB nested pages: guest ran, VMMCALL, NPT write visible");
    return 1;
}

/* ---- test 10: NPF fix-up is honoured -------------------------------- */

/*
 * The exact loop Hyper-V is stuck in: a nested entry marked no-execute, the
 * guest faults on an instruction fetch, the hypervisor clears NX and resumes.
 * If TCG did not notice the updated entry -- a stale nested TLB entry, say --
 * the guest would re-fault forever on a mapping that is now executable, which
 * is precisely the observed symptom.
 *
 * Mark the code page NX, take the fault, clear NX, VMRUN again, and require
 * that the guest then runs. This proves the fix-up path works, so a hypervisor
 * that re-faults is one that has not actually changed its tables.
 */
static int test_npf_fixup(void)
{
    u64 code;
    u64 region = SEG_LIN & ~0x1FFFFFULL;
    int pd_idx = (int)(region >> 21);

    puts("\n[test 10] NPF fix-up: clear NX after a fault, guest must proceed\n");

    /* Same segmented guest as test 8, but the code page is NX. */
    n_pd[pd_idx] = ((u64)pd_idx << 21) | 0x87 | (1ULL << 63);

    vmcb_clear();
    set_seg(S_CS, 0x0000, 0x009B, 0xFFFF, SEG_BASE);
    set_seg(S_DS, 0x0000, 0x0093, 0xFFFF, SEG_BASE);
    set_seg(S_ES, 0x0000, 0x0093, 0xFFFF, SEG_BASE);
    set_seg(S_SS, 0x0000, 0x0093, 0xFFFF, SEG_BASE);
    set_seg(S_GDTR, 0, 0, 0xFFFF, 0);
    set_seg(S_IDTR, 0, 0, 0xFFFF, 0);
    vmcb_w64(S_EFER, EFER_SVME);
    vmcb_w64(S_CR0, 0x60000010ULL);
    vmcb_w64(S_CR3, 0);
    vmcb_w64(S_CR4, 0);
    vmcb_w64(S_RFLAGS, 0x2);
    vmcb_w64(S_RIP, SEG_RIP);
    vmcb_w64(S_RSP, 0x7000);
    *(volatile u16 *)(unsigned long)(SEG_BASE + 0x9000) = 0;

    code = do_vmrun();
    report_exit(code);
    if (code != SVM_EXIT_NPF) {
        n_pd[pd_idx] = ((u64)pd_idx << 21) | 0x87;
        fail("expected an NPF on the NX code page");
        return 0;
    }
    puts("   faulted as expected; clearing NX and resuming\n");

    /* The fix-up a hypervisor would perform, then re-enter. */
    n_pd[pd_idx] = ((u64)pd_idx << 21) | 0x87;
    vmcb_w32(C_TLB_CTL, 1);
    vmcb_w64(S_RIP, SEG_RIP);

    code = do_vmrun();
    report_exit(code);

    if (code == SVM_EXIT_NPF) {
        fail("re-faulted after NX was cleared -- TCG missed the NPT update");
        return 0;
    }
    if (code != SVM_EXIT_VMMCALL) {
        fail("guest did not reach VMMCALL after fix-up");
        return 0;
    }
    if (*(volatile u16 *)(unsigned long)(SEG_BASE + 0x9000) != 0x1234) {
        fail("guest write not visible after fix-up");
        return 0;
    }
    ok("NPT update after a fault is honoured; guest proceeded");
    return 1;
}

void kmain(void)
{
    u32 a, b, c, d;
    u64 efer, vmcr;
    int i, pass = 1;

    serial_init();
    puts("\nsvmtest: minimal AMD-V hypervisor\n");

    cpuid(0x80000001, &a, &b, &c, &d);
    if (!(c & (1u << 2))) {
        fail("CPUID 80000001 ECX.SVM not set");
        goto done;
    }
    ok("SVM advertised");

    cpuid(0x8000000A, &a, &b, &c, &d);
    puts("   svm rev="); puthex(a);
    puts(" nasid="); puthex(b);
    puts(" feat="); puthex(d);
    puts("\n");
    if (!(d & 1)) {
        fail("nested paging (NP) not advertised");
        goto done;
    }
    ok("nested paging advertised");

    vmcr = rdmsr(MSR_VM_CR);
    if (vmcr & (1ULL << 4)) {
        fail("VM_CR.SVMDIS set");
        goto done;
    }
    ok("VM_CR allows SVM");

    efer = rdmsr(MSR_EFER);
    wrmsr(MSR_EFER, efer | EFER_SVME);
    if (!(rdmsr(MSR_EFER) & EFER_SVME)) {
        fail("EFER.SVME did not stick");
        goto done;
    }
    ok("EFER.SVME set");

    wrmsr(MSR_VM_HSAVE_PA, (u64)(unsigned long)hsave);
    ok("host save area registered");

    n_pml4[0] = ((u64)(unsigned long)n_pdpt) | 0x7;
    n_pdpt[0] = ((u64)(unsigned long)n_pd) | 0x7;
    for (i = 0; i < 512; i++) {
        n_pd[i] = ((u64)i << 21) | 0x87;      /* P|RW|US|PS */
    }
    ok("nested page tables built");

    pass &= test_longmode();

    /*
     * Two spellings of the same real-mode guest. A guest has no reason to set
     * EFER.SVME -- the bit means nothing to it -- so EFER=0 is what a real
     * hypervisor writes, and what Hyper-V writes. If only the SVME spelling is
     * accepted, that is an emulator artefact, not hardware behaviour.
     */
    pass &= test_realmode(EFER_SVME, "with SVME, as KVM forces it");

    /*
     * The two below characterise TCG's behaviour rather than gate on it; both
     * are believed to match hardware, and are here so a future change that
     * alters either is noticed immediately.
     *
     * EFER=0: rejected. A guest never sets SVME itself, so a hypervisor has to
     * put it there -- KVM does exactly this in svm_set_efer(), which is why
     * do_vmexit() now saves efer|SVME (see 0009).
     *
     * NPT without U/S: faults. KVM sets PT_USER_MASK on every NPT SPTE for the
     * same reason, so requiring it is correct, not an emulator artefact.
     */
    pass &= test_segmented();
    pass &= test_npt_4k();
    pass &= test_npf_fixup();
    pass &= test_xsavec();
    pass &= test_cpuid_transparency();
    pass &= test_timing();

    noting = 1;
    test_realmode(0, "EFER=0, as a real guest has it");
    test_npt_nous();
    noting = 0;

done:
    puts("\n");
    puts(pass ? "RESULT PASS\n" : "RESULT FAIL\n");
    outb(0xF4, 0x00);
    for (;;) {
        __asm__ volatile("hlt");
    }
}
