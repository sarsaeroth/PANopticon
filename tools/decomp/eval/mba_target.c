/*
 * Ground truth for the decomp pipeline.
 *
 * Every function here is a self-contained arithmetic leaf: no libc, no loads
 * from anything angr would have to model, no branches it cannot resolve. That
 * is deliberate. The point is not to be realistic, it is to make any failure
 * unambiguously the deobfuscator's fault rather than the harness's.
 *
 * `mix` is pure dataflow -- the case Tigress EncodeArithmetic attacks directly.
 * `status` synthesizes a constant behind a predicate, which is the shape of the
 * thing we actually care about in vgk: 0xC0000365 is not stored in the file, it
 * is computed.
 */
unsigned long mix(unsigned long x, unsigned long y)
{
    unsigned long a = x + y;
    unsigned long b = x ^ (y << 3);
    unsigned long c = (a * 7) - (b & 0xffff);
    return c ^ 0xdeadbeefUL;
}

unsigned long status(unsigned long x)
{
    if ((x & 0xf) == 5) {
        return 0xC0000365UL;
    }
    return 0UL;
}

/*
 * Tigress refuses a translation unit with no main(). It is only here to satisfy
 * that and to keep mix/status from being eliminated as dead code -- nothing in
 * the evaluation executes it.
 *
 * Deliberately no <stdio.h>: CIL re-emits modern glibc headers in a form gcc
 * rejects (the __malloc__(fclose,1) attribute references fclose before it is
 * declared), so the obfuscated output would not compile. A volatile sink keeps
 * both functions live without pulling in any header at all.
 */
volatile unsigned long sink;

int main(int argc, char **argv)
{
    sink = mix((unsigned long)argc, (unsigned long)argc + 1);
    sink = status((unsigned long)argc);
    return 0;
}
