/*
 * Multiplication was not the boundary (mix_nomul has none and still fails).
 * The other candidate: what the function RETURNS. status() returns one of two
 * constants; the mix family returns a full-width data-dependent value.
 *
 * Both functions below run the SAME deep arithmetic. They differ only in the
 * shape of the output. If wide_pred proves and narrow/mix do not, the tractable
 * question is "which constant, under what condition" -- which is exactly the
 * question vgk poses.
 */
unsigned long narrow(unsigned long x, unsigned long y)      /* 1-bit output */
{
    unsigned long a = x + y;
    unsigned long b = x ^ (y << 3);
    unsigned long c = ((a << 3) - a) - (b & 0xffff);
    return (c ^ 0xdeadbeefUL) & 1UL;
}

unsigned long wide_pred(unsigned long x, unsigned long y)   /* the vgk shape */
{
    unsigned long a = x + y;
    unsigned long b = x ^ (y << 3);
    unsigned long c = ((a << 3) - a) - (b & 0xffff);
    if ((c ^ 0xdeadbeefUL) > 0x1000UL) {
        return 0xC0000365UL;
    }
    return 0UL;
}

volatile unsigned long sink3;
int main(int argc, char **argv)
{
    sink3 = narrow((unsigned long)argc, (unsigned long)argc + 1);
    sink3 = wide_pred((unsigned long)argc, (unsigned long)argc + 1);
    return 0;
}
