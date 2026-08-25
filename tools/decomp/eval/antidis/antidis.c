/*
 * Overlapping-instruction anti-disassembly, with known semantics.
 *
 * Tigress is source-to-source and cannot emit this: overlapping instructions
 * have no C representation. But vgk uses it (`eb ff` at the obfuscation
 * boundary), so a surrogate has to be built at the assembly level.
 *
 * The trick: `eb ff` is `jmp .-1`, i.e. a jump into its OWN second byte. A
 * linear sweep decodes `eb ff <b>` as a jump followed by garbage; the CPU
 * decodes `<ff> <b>` as a different instruction entirely. Both readings are
 * "valid" -- only one of them runs.
 *
 *   eb ff c0   linear: jmp .-1 ; (c0 ..)     actual: ff c0 = inc eax
 *
 * Each function below has a clean twin computing the same value, so any
 * disassembly claim can be checked against ground truth.
 */

unsigned int ad_clean_1(unsigned int x) { return x + 2; }

unsigned int ad_overlap_1(unsigned int x)
{
    unsigned int r = x;
    __asm__ volatile (
        "addl $1, %%eax\n\t"
        ".byte 0xeb, 0xff, 0xc0\n\t"     /* runs as: inc eax */
        : "+a"(r) : : "cc");
    return r;
}

unsigned int ad_clean_2(unsigned int x) { return (x + 1) * 2; }

unsigned int ad_overlap_2(unsigned int x)
{
    unsigned int r = x;
    __asm__ volatile (
        ".byte 0xeb, 0xff, 0xc0\n\t"     /* inc eax */
        "addl %%eax, %%eax\n\t"
        : "+a"(r) : : "cc");
    return r;
}

unsigned int ad_clean_3(unsigned int x) { return x + 4; }

unsigned int ad_overlap_3(unsigned int x)
{
    unsigned int r = x;
    __asm__ volatile (
        ".byte 0xeb, 0xff, 0xc0\n\t"
        ".byte 0xeb, 0xff, 0xc0\n\t"
        ".byte 0xeb, 0xff, 0xc0\n\t"
        ".byte 0xeb, 0xff, 0xc0\n\t"     /* four chained overlaps */
        : "+a"(r) : : "cc");
    return r;
}
