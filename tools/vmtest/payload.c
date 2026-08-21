/*
 * The same computation vm.c's bytecode performs, written plainly, so Tigress
 * can virtualise it. Ground truth for the Tigress target is this source.
 *
 * No #include on purpose. Tigress 3.0's CIL frontend cannot parse modern
 * glibc headers -- it trips over __attribute__((__malloc__(fclose,1))) in
 * stdio.h and emits a file referencing fclose before it is declared. Declaring
 * printf by hand keeps those headers out of CIL's way.
 *
 * Must print result=0x59d4c3ff, matching vm_switch/vm_indirect/vm_hard.
 */
typedef unsigned int u32;

int printf(const char *fmt, ...);

u32 compute(void)
{
    u32 r0 = 7, r1 = 5, r2 = 10, acc = 0;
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
