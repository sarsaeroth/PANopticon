/*
 * A channel inventory for implicit-flow laundering.
 *
 * Tigress, VMProtect and a bespoke obfuscator differ in what they emit, but any
 * anti-taint construction has the same job: move a value from a tainted source
 * to an untainted destination with no data dependency between them. The ways to
 * do that on x86 are enumerable, so this inventories the CHANNELS rather than
 * any one tool. Detection and repair that work here should work regardless of
 * who generated the code.
 *
 * Every variant computes result=0x59d4c3ff, so a broken launder is visible as a
 * wrong number rather than a plausible one.
 *
 * `volatile` is used deliberately. docs/anti-taint.md shows gcc -O1 folds the
 * counting idiom back into a data move while keeping the loop -- real, and the
 * reason Tigress's counter_int provides nothing. But here we are testing whether
 * a WORKING channel can be detected, so the channels are forced to survive
 * optimisation. Susceptibility to folding is a separate axis, checked statically
 * in Makefile target `launder-fold`.
 *
 * Build: make launder   (one binary per channel: ld_<name>)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef unsigned int u32;

/*
 * VOL is `volatile` by default and empty under -DLD_NO_VOLATILE. The two builds
 * of the same channel are what separate "this channel breaks taint" from "this
 * channel breaks taint unless the compiler notices". Tigress emits C and gets
 * whatever the optimiser decides; a hand-rolled obfuscator emitting assembly
 * does not, so both cases are real.
 */
#if defined(LD_NO_VOLATILE)
#define VOL
#else
#define VOL volatile
#endif

u32 seed[3] = {7u, 5u, 10u};

/* ------------------------------------------------------------------ */
/* LD_NONE: control. Ordinary data flow; taint must survive.           */
/* ------------------------------------------------------------------ */
#if defined(LD_NONE)
static u32 launder(u32 v) { return v; }

/* ------------------------------------------------------------------ */
/* LD_COUNT: counting copy. The canonical control-flow channel --      */
/* Tigress calls it counter_int. Destination is built by iterating.    */
/* ------------------------------------------------------------------ */
#elif defined(LD_COUNT)
/*
 * Counting is per byte, not per word. Counting to a full 32-bit value is O(v):
 * this payload reaches 0x59d4c3ff, so a word-wise version runs 1.5e9 iterations
 * per call and never finishes under taint2's ~100x slowdown. Tigress counts per
 * byte for the same reason -- 255 iterations maximum, 1020 per call.
 */
static u32 launder(u32 v)
{
    VOL u32 out = 0;
    int k;
    for (k = 0; k < 4; k++) {
        VOL u32 c = 0, i = 0;
        u32 byte = (v >> (8 * k)) & 0xffu;   /* tainted, used only as a bound */
        while (i < byte) { c = c + 1; i = i + 1; }
        out |= c << (8 * k);
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* LD_BITCOPY: per-bit branch. Each bit is tested and the destination  */
/* bit set in a taken branch, so no bit is ever assigned from the src. */
/* ------------------------------------------------------------------ */
#elif defined(LD_BITCOPY)
static u32 launder(u32 v)
{
    VOL u32 out = 0;
    int b;
    for (b = 0; b < 32; b++) {
        if ((v >> b) & 1u) out = out | (1u << b);
        else               out = out | 0u;
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* LD_TABLE: index laundering. The tainted value is used only as an    */
/* INDEX into an untainted identity table. This is the case taint2's   */
/* pointer-propagation setting is supposed to decide, so it doubles as */
/* a discriminator between implicit flow and tainted-pointer handling. */
/* ------------------------------------------------------------------ */
#elif defined(LD_TABLE)
static unsigned char idtbl[256];
static void ld_init(void) { int i; for (i = 0; i < 256; i++) idtbl[i] = (unsigned char)i; }
static u32 launder(u32 v)
{
    VOL u32 out = 0;
    int k;
    for (k = 0; k < 4; k++)
        out |= (u32)idtbl[(v >> (8 * k)) & 0xffu] << (8 * k);
    return out;
}

/* ------------------------------------------------------------------ */
/* LD_SWITCH: dispatch laundering. A switch on the tainted nibble;     */
/* each arm assigns a literal. Semantically a copy, structurally a     */
/* jump table -- what a virtualising packer's handler table looks like.*/
/* ------------------------------------------------------------------ */
#elif defined(LD_SWITCH)
/*
 * The accumulator is VOL because gcc recognises `switch (x) { case i: return i; }`
 * as the identity and folds the whole thing to `and $0xf` -- no jump table, no
 * control flow, and a measurement of nothing. Forcing a store per arm makes the
 * dispatch real. This is the same fold that silently undoes Tigress's
 * counter_int (docs/anti-taint.md), hit for the third time.
 */
static u32 nib(u32 n)
{
    VOL u32 r = 0;
    switch (n & 0xfu) {
    case 0:  r = 0u;  break;  case 1:  r = 1u;  break;
    case 2:  r = 2u;  break;  case 3:  r = 3u;  break;
    case 4:  r = 4u;  break;  case 5:  r = 5u;  break;
    case 6:  r = 6u;  break;  case 7:  r = 7u;  break;
    case 8:  r = 8u;  break;  case 9:  r = 9u;  break;
    case 10: r = 10u; break;  case 11: r = 11u; break;
    case 12: r = 12u; break;  case 13: r = 13u; break;
    case 14: r = 14u; break;  default: r = 15u; break;
    }
    return r;
}
static u32 launder(u32 v)
{
    VOL u32 out = 0;
    int k;
    for (k = 0; k < 8; k++) out |= nib(v >> (4 * k)) << (4 * k);
    return out;
}

/* ------------------------------------------------------------------ */
/* LD_SCALED: transforming launder. Counts to 2v, then halves. The     */
/* intermediate never equals the source, which is an attack on an      */
/* equality-based detector -- though the RESULT still equals it.       */
/* ------------------------------------------------------------------ */
#elif defined(LD_SCALED)
static u32 launder(u32 v)
{
    VOL u32 out = 0;
    int k;
    for (k = 0; k < 4; k++) {
        VOL u32 c = 0, i = 0;
        u32 byte = (v >> (8 * k)) & 0xffu;
        while (i < byte) { c = c + 2; i = i + 1; }   /* counts to 2*byte */
        out |= (c >> 1) << (8 * k);
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* LD_BITSERIAL: the real attack on equality detection. Bits are moved */
/* one at a time and CLEARED from the working copy as they go, so a    */
/* full untainted copy never coexists with a full tainted original.    */
/* ------------------------------------------------------------------ */
#elif defined(LD_BITSERIAL)
static u32 launder(u32 v)
{
    VOL u32 out = 0;
    VOL u32 work = v;
    int b;
    for (b = 0; b < 32; b++) {
        if (work & 1u) out = out | (1u << b);
        work = work >> 1;        /* source is consumed as it is read */
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* LD_BITKILL: the corrected attack on equality detection.             */
/*                                                                     */
/* LD_BITSERIAL was supposed to be this and was not: it consumed a     */
/* COPY while the original stayed live in the argument register for    */
/* the whole loop, so every witness matched against %rdi and the       */
/* detector found it easily. That was a flaw in the adversary, not a   */
/* win for the detector.                                               */
/*                                                                     */
/* Here the argument itself is destroyed as it is read, so at the      */
/* moment `out` is complete no register holds the full tainted value   */
/* and there is nothing for a same-state equality test to match.       */
/* ------------------------------------------------------------------ */
#elif defined(LD_BITKILL)
static u32 launder(u32 v)
{
    VOL u32 out = 0;
    int b;
    for (b = 0; b < 32; b++) {
        if (v & 1u) out = out | (1u << b);
        v >>= 1;                     /* the original is consumed, not a copy */
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* LD_FILE: laundering through the kernel. The value round-trips via   */
/* the filesystem, so propagation would have to follow it through      */
/* syscalls and page cache. Not implicit flow at all -- a different    */
/* channel with a different counter-move (PANDA's file_taint).         */
/* ------------------------------------------------------------------ */
#elif defined(LD_FILE)
static u32 launder(u32 v)
{
    u32 out = 0;
    FILE *f = fopen("/tmp/ld_chan.bin", "wb");
    if (!f) return v;
    fwrite((const void *)&v, 4, 1, f);
    fclose(f);
    f = fopen("/tmp/ld_chan.bin", "rb");
    if (!f) return v;
    if (fread(&out, 4, 1, f) != 1) out = v;
    fclose(f);
    return out;
}

/* ------------------------------------------------------------------ */
/* LD_PIPE: laundering through a pipe. Same idea as LD_FILE without    */
/* touching the filesystem, to separate "through the kernel" from      */
/* "through the page cache".                                           */
/* ------------------------------------------------------------------ */
#elif defined(LD_PIPE)
static u32 launder(u32 v)
{
    int fd[2];
    u32 out = 0;
    if (pipe(fd) != 0) return v;
    if (write(fd[1], (const void *)&v, 4) != 4) { close(fd[0]); close(fd[1]); return v; }
    if (read(fd[0], &out, 4) != 4) out = v;
    close(fd[0]); close(fd[1]);
    return out;
}
#else
#error "define one LD_* channel"
#endif

#if !defined(LD_TABLE)
static void ld_init(void) { }
#endif

u32 compute(void)
{
    u32 r0 = launder(seed[0]);
    u32 r1 = launder(seed[1]);
    u32 r2 = launder(seed[2]);
    u32 acc = 0;
    do {
        r0  = launder(r0 * r1);
        r0  = launder(r0 ^ r2);
        acc = launder(acc * 31u + r0);
        r2  = launder(r2 - 1u);
    } while (r2 != 0);
    return acc;
}

int main(void)
{
    ld_init();
    printf("result=0x%08x\n", compute());
    return 0;
}
