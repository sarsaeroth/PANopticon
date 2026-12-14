/*
 * Guest side of tools/msrtest: APERF/MPERF, DEBUGCTL and the APIC
 * TSC-deadline timer, as PANOPT_HW_MSRS and the APIC present them.
 * Prints "key=value" lines on the debugcon port 0xe9, then exits through
 * isa-debug-exit (port 0xf4).
 */
typedef unsigned int u32;
typedef unsigned long long u64;

volatile u32 gp_count;
volatile u32 timer_count;
volatile u32 gp_err;
volatile u32 gp_eip;
void gp_stub(void);
void timer_stub(void);

static u64 idt[256];
static struct { unsigned short limit; u32 base; } __attribute__((packed)) idt_desc;

static void outb(unsigned short port, unsigned char v)
{
    __asm__ volatile("outb %0, %1" : : "a"(v), "Nd"(port));
}

static void puts_e9(const char *s)
{
    while (*s) {
        outb(0xe9, *s);
        s++;
    }
}

static void put_kv(const char *key, u64 v)
{
    char buf[17];
    int i;
    puts_e9(key);
    puts_e9("=");
    for (i = 15; i >= 0; i--) {
        int d = v & 0xf;
        if (d < 10) {
            buf[i] = '0' + d;
        } else {
            buf[i] = 'a' + d - 10;
        }
        v >>= 4;
    }
    buf[16] = 0;
    puts_e9(buf);
    puts_e9("\n");
}

static u64 rdtsc(void)
{
    u32 lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}

static u64 rdmsr(u32 msr)
{
    u32 lo = 0, hi = 0;
    __asm__ volatile("rdmsr" : "+a"(lo), "+d"(hi) : "c"(msr));
    return ((u64)hi << 32) | lo;
}

static void wrmsr(u32 msr, u64 v)
{
    __asm__ volatile("wrmsr" : : "c"(msr), "a"((u32)v), "d"((u32)(v >> 32)));
}

static void cpuid(u32 leaf, u32 *a, u32 *b, u32 *c, u32 *d)
{
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf), "c"(0));
}

static void apic_w(u32 reg, u32 v)
{
    *(volatile u32 *)(0xfee00000u + reg) = v;
}

static void set_gate(int vec, void (*fn)(void))
{
    u32 a = (u32)fn;
    idt[vec] = (u64)((a & 0xffff) | (0x08u << 16)) |
               ((u64)((a & 0xffff0000u) | 0x8e00u) << 32);
}

void main(void)
{
    u32 a, b, c, d;
    u64 t0, t1, m0, m1, a0, a1, v;

    set_gate(13, gp_stub);
    set_gate(0x40, timer_stub);
    idt_desc.limit = sizeof(idt) - 1;
    idt_desc.base = (u32)idt;
    __asm__ volatile("lidt %0" : : "m"(idt_desc));

    /* Legacy PIC off: only the local APIC timer may interrupt. */
    outb(0x21, 0xff);
    outb(0xa1, 0xff);

    /* Local APIC on, TPR 0. */
    apic_w(0xf0, 0x1ff);
    apic_w(0x80, 0);

    cpuid(0, &a, &b, &c, &d);
    put_kv("amd", b == 0x68747541);
    cpuid(6, &a, &b, &c, &d);
    put_kv("cpuid6_ecx0", c & 1);
    cpuid(1, &a, &b, &c, &d);
    put_kv("tscdl_cpuid", (c >> 24) & 1);

    /* APERF/MPERF across a busy stretch and a HLT woken by a one-shot timer. */
    gp_count = 0;
    m0 = rdmsr(0xe7);
    a0 = rdmsr(0xe8);
    t0 = rdtsc();
    apic_w(0x3e0, 0xb);            /* divide by 1 */
    apic_w(0x320, 0x40);           /* one-shot, vector 0x40 */
    apic_w(0x380, 20000000);       /* initial count */
    __asm__ volatile("sti; hlt; cli");
    m1 = rdmsr(0xe7);
    a1 = rdmsr(0xe8);
    t1 = rdtsc();
    put_kv("msr_gp_reads", gp_count);
    put_kv("gp_eip", gp_eip);
    put_kv("gp_err", gp_err);
    put_kv("hlt_woke_timer", timer_count);
    put_kv("dtsc", t1 - t0);
    put_kv("dmperf", m1 - m0);
    put_kv("daperf", a1 - a0);

    gp_count = 0;
    wrmsr(0xe7, 5);
    v = rdmsr(0xe7);
    put_kv("mperf_write_gp", gp_count);
    put_kv("mperf_after_write5", v);

    gp_count = 0;
    wrmsr(0x1d9, 0x1);
    put_kv("debugctl_w1_gp", gp_count);
    put_kv("debugctl_r", rdmsr(0x1d9));
    gp_count = 0;
    wrmsr(0x1d9, 0x40);
    put_kv("debugctl_w40_gp", gp_count);
    gp_count = 0;
    wrmsr(0x1d9, 0x10000);
    put_kv("debugctl_w10000_gp", gp_count);

    /* TSC-deadline timer. */
    cpuid(1, &a, &b, &c, &d);
    if ((c >> 24) & 1) {
        apic_w(0x380, 0);
        apic_w(0x320, 0x40);                 /* one-shot mode */
        wrmsr(0x6e0, rdtsc() + 1000);
        put_kv("tscdl_oneshot_readback", rdmsr(0x6e0));

        timer_count = 0;
        apic_w(0x320, 0x40 | (2u << 17));    /* TSC-deadline mode */
        wrmsr(0x6e0, rdtsc() + 2000000);
        put_kv("tscdl_armed_readback_nonzero", rdmsr(0x6e0) != 0);
        __asm__ volatile("sti");
        t0 = rdtsc();
        while (rdtsc() - t0 < 200000000ull) {
        }
        __asm__ volatile("cli");
        put_kv("tscdl_fires", timer_count);
        put_kv("tscdl_after_fire", rdmsr(0x6e0));

        timer_count = 0;
        wrmsr(0x6e0, 1);                     /* already passed */
        __asm__ volatile("sti");
        t0 = rdtsc();
        while (rdtsc() - t0 < 50000000ull) {
        }
        __asm__ volatile("cli");
        put_kv("tscdl_past_fires", timer_count);
        put_kv("tscdl_past_after", rdmsr(0x6e0));
    }
    puts_e9("done\n");
    outb(0xf4, 0);
}
