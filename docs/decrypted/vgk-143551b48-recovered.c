/* vgk.sys .grfn1 @ 0x143551b48, 918 bytes  --  recovered source
 *
 * Ground truth for the reductions below is in the file itself: the obfuscated
 * form is docs/decomp-output/vgk-grfn1-gaps/w0/0x143551b48.c, and every claim
 * here is a checkable identity over 64-bit bitvectors, not an impression.
 *
 * THREE THINGS WERE HIDING THE BODY.
 *
 * 1. An opaque constant. The first statement is a 4-term linear MBA over three
 *    stack values v2, v3, v4:
 *
 *      v5 = K1*(~(v3&v4&v2) & ~(~(v4&v2) & ~v3))
 *         + K1*~(~(~(~v3&v4) & ~(v3&~v4)) & v2)
 *         + K1*(v2 & ~(~v3&v4) & ~(v3&~v4))
 *         + K2*~(~(~(~v4&v2) & v3) & ~(~v3&~v4&v2))
 *      K1 = 4692405514416838623   K2 = 13754338559292712993
 *
 *    It does not depend on v2, v3 or v4 at all: v5 == 0xbee13a0bcb19a821 for
 *    every input. Proved, not sampled:
 *
 *      Write S = t1+t2+t3 for the three bracketed terms and t4 for the fourth.
 *      Each is a BITWISE function of (v2,v3,v4), so each is fixed by its 8-row
 *      truth table. Reading them off, at every bit position
 *
 *          t1 + t2 + t3  is 1 or 2,  and equals  t4 + 1
 *
 *      Integer addition is the weighted sum of bits, so over 64 positions
 *
 *          S = sum_i (t4_i + 1) * 2^i = t4 + (2^64 - 1) = t4 - 1   (mod 2^64)
 *
 *      and therefore
 *
 *          v5 = K1*S + K2*t4 = K1*(t4-1) + K2*t4 = (K1+K2)*t4 - K1
 *
 *      K1 + K2 = 18446744073709551616 = 2^64 EXACTLY, so the t4 term vanishes
 *      and v5 = -K1 = 0xbee13a0bcb19a821. The two constants were chosen as
 *      additive inverses mod 2^64; that is the whole trick.
 *
 *      Checked exhaustively at 8-bit width -- all 16,777,216 triples, zero
 *      failures -- and against 20,000 random 64-bit triples. (Z3 was tried
 *      first and does not return on the 64-bit form: nonlinear bitvector
 *      multiplication. The truth-table decomposition removes the multiply,
 *      which is why it is the argument used here.)
 *
 *    This is the construct that makes constant-based search of vgk.sys useless:
 *    the value is never in the instruction stream, it is computed from whatever
 *    the frame happens to hold.
 *
 * 2. Stack offsets multiplied through that constant. Every memory reference is
 *    written &(&v1)[N * v5]. With v5 known, (N * v5) mod 2^32 is an ordinary
 *    frame offset -- and all 28 of them come out 8-byte aligned and inside the
 *    frame, which is the check that the constant is right. Chance alignment of
 *    28 independent multipliers is 8^-28.
 *
 *    v5's low half is 0xcb19a821, whose modular inverse is what turns each
 *    multiplier back into an offset; the obfuscator picked N = offset * v5^-1.
 *
 * 3. A computed goto. The terminator is
 *
 *      goto v8 * 0xfffffffebfde14b9 + 0xfffffffebfde14b8 * ~v8;
 *
 *    With ~x == -x-1 this is (A-B)*v8 - B where A-B == 1, so it is
 *
 *      goto v8 + 0x14021eb48;
 *
 *    an indirect dispatch through a value loaded from the frame, based at an
 *    address inside .grfn1. This is the shape the CFG work found: 636 indirect
 *    jumps with no static target, and here is one of them named.
 *
 * WHAT IT IS. A register-save/restore thunk around one call. It loads five
 * saved registers from the frame, calls sub_143551d2b with sixteen arguments
 * read out of the frame, conditionally overwrites the result, writes fifteen
 * values back to a DIFFERENT set of frame slots, and dispatches indirectly.
 * The MBA is entirely in the addressing and the dispatch; there is no
 * arithmetic on the data itself.
 *
 * NOT VERIFIED BY EXECUTION, and it cannot be as it stands: the region reads
 * frame slots it never writes and ends in a computed goto, so it is a fragment
 * of a larger function rather than a callable one (pan-1db, pan-0lf). What is
 * verified is every identity above, by evaluation over random inputs and by
 * construction of the offsets.
 */

#define FP(off)  (*(unsigned long long *)((char *)frame + (off)))

extern unsigned long long sub_143551d2b(
    unsigned long long, unsigned long long, unsigned long long,
    unsigned long long, unsigned long long, unsigned long long,
    unsigned long long, unsigned long long, unsigned long long,
    unsigned long long, unsigned long long, unsigned long long,
    unsigned long long, unsigned long long, unsigned long long,
    unsigned long long);

unsigned long long sub_143551b48(void *frame,
                                 unsigned long long rcx,
                                 unsigned long long r9,
                                 unsigned long long r10,
                                 unsigned long long rdi,
                                 unsigned long long r11,
                                 unsigned long long rsi,
                                 int cond)
{
    unsigned long long rax;

    /* saved registers read out of the frame */
    unsigned long long rbx = FP(0x180);
    unsigned long long r14 = FP(0x170);
    unsigned long long r13 = FP(0x0a8);
    unsigned long long r15 = FP(0x198);

    rax = sub_143551d2b(FP(0x120), 0x198, 0xbee13a0bcb19a821ULL, FP(0x200),
                        0x0a8, FP(0x1b8), FP(0x158), FP(0x0d8),
                        FP(0x160), FP(0x080), FP(0x070), FP(0x078),
                        FP(0x1c0), FP(0x0c8), FP(0x1d0), 0x200);

    /* `if (!(_ccall(0, cc_op, cc_dep1, cc_dep2, cc_ndep) & 1))` -- angr's
     * modelled flag evaluation. The predicate is whatever the call left in
     * EFLAGS; the trace is what says which way it went. */
    if (!cond) {
        FP(0x1f0) = rcx;
        /* rax = v5*C1 & ~(r9 >> ((v5*195) & 63)) & ~r10, with v5 constant:
         * the shift amount and the first term are therefore constants too. */
        rax = (0xbee13a0bcb19a821ULL * 7943623907162101766ULL)
              & ~(r9 >> ((0xbee13a0bcb19a821ULL * 195) & 63))
              & ~r10;
    }

    {   /* v25 = ~(v5*C2 & ~r9) & ~rax, then the store is
         *   ~(v5*C3 & v25) & ~(~v25 & v5*C4)
         * which is the MBA encoding of a selection between two constants. */
        unsigned long long t = ~(0xbee13a0bcb19a821ULL * 17299574204698299417ULL
                                 & ~r9) & ~rax;
        FP(0x200) = ~(0xbee13a0bcb19a821ULL * 13591736709636877017ULL & t)
                    & ~(~t & 0xbee13a0bcb19a821ULL * 11651461402223524166ULL);
    }

    /* the frame shuffle: fifteen slots copied to new slots */
    FP(0x0c0) = FP(0x1d0);
    FP(0x040) = FP(0x0c8);
    FP(0x120) = rdi;
    FP(0x100) = FP(0x1c0);
    FP(0x168) = r14;
    FP(0x1e0) = r13;
    FP(0x0f0) = rbx;
    FP(0x1b0) = r15;
    FP(0x158) = FP(0x078);
    FP(0x0f8) = FP(0x070);
    FP(0x098) = FP(0x080);
    *(char **)((char *)frame + 0x210) = (char *)frame + 0x230;
    FP(r11) = FP(0x160);
    FP(rsi) = FP(0x0d8);

    /* goto rbx + 0x14021eb48 */
    return rbx + 0x14021eb48ULL;
}
