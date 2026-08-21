/*
 * Same computation as payload.c, but the inputs come from a global array so
 * every variant has one labelable memory region regardless of which transforms
 * were applied.
 *
 * payload.c bakes 7/5/10 into the instruction stream, which is fine when
 * Virtualize moves them into a bytecode array but leaves nothing to label when
 * AntiTaintAnalysis is measured on its own. Reading them from `seed` makes the
 * measurement point identical across virtualised and non-virtualised builds,
 * which is what lets AntiTaintAnalysis be isolated from Virtualize.
 *
 * No #include, for the same CIL reason as payload.c.
 * Must print result=0x59d4c3ff.
 */
typedef unsigned int u32;

int printf(const char *fmt, ...);

u32 seed[3] = {7u, 5u, 10u};

u32 compute(void)
{
    u32 r0 = seed[0], r1 = seed[1], r2 = seed[2], acc = 0;
    do {
        r0 = r0 * r1;
        r0 = r0 ^ r2;
        acc = acc * 31u + r0;
        r2 -= 1;
    } while (r2 != 0);
    return acc;
}

int main(void)
{
    printf("result=0x%08x\n", compute());
    return 0;
}
