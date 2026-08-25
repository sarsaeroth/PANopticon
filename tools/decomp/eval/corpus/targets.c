/*
 * Ground-truth targets for measuring the decomp pipeline.
 *
 * Every function is pure: unsigned long in, unsigned long out, no memory, no
 * libc. That keeps the scoring harness uniform -- any of them can be run
 * concretely through angr and compared against the clean build.
 *
 * The shapes are chosen to break different parts of the pipeline on purpose:
 * straight-line arithmetic is the case GAMBA handles; predicates that yield a
 * constant are the vgk shape; loops and nested branches are what the current
 * bridge refuses outright. Measuring where each one fails is the point.
 */

/*
 * Hand-declared rather than #include'd. The opaque-predicate transforms need
 * malloc/free in the expanded source, but <stdlib.h> via CIL hits the same
 * glibc re-emission problem that <stdio.h> does. Declaring the two symbols we
 * need avoids the header entirely.
 */
struct timespec { long tv_sec; long tv_nsec; };
extern int clock_gettime(int, struct timespec *);
extern int nanosleep(const struct timespec *, struct timespec *);
extern int gettimeofday(void *, void *);
extern unsigned int sleep(unsigned int);

struct pthread_t { long a; long b; };
extern void *malloc(unsigned long);
extern void free(void *);
extern int rand(void);
extern void srand(unsigned int);
extern void exit(int);
extern void abort(void);
extern char *getenv(const char *);
extern long time(long *);
extern int printf(const char *, ...);
extern int strcmp(const char *, const char *);
extern void *memcpy(void *, const void *, unsigned long);

/* --- straight-line arithmetic: GAMBA's home ground --------------------- */
unsigned long t_arith(unsigned long x, unsigned long y)
{
    unsigned long a = x + y;
    unsigned long b = x ^ (y << 3);
    return ((a * 7) - (b & 0xffff)) ^ 0xdeadbeefUL;
}

/* --- multiplication-heavy: the term GAMBA leaves behind ---------------- */
unsigned long t_mul(unsigned long x, unsigned long y)
{
    return (x * y) + (x * 3) - (y * 5);
}

/* --- shift-heavy: exercises >> , which GAMBA cannot parse -------------- */
unsigned long t_shift(unsigned long x, unsigned long y)
{
    return ((x >> 7) | (y << 5)) ^ (x >> 31);
}

/* --- predicate -> constant: the vgk shape ------------------------------ */
unsigned long t_pred(unsigned long x)
{
    if ((x & 0xf) == 5) {
        return 0xC0000365UL;
    }
    return 0UL;
}

/* --- nested branches: several constants behind a decision tree --------- */
unsigned long t_nested(unsigned long x, unsigned long y)
{
    if ((x & 1) == 0) {
        if (y > 100) return 0xAAAAUL;
        return 0xBBBBUL;
    }
    if ((y & 3) == 2) return 0xCCCCUL;
    return 0xDDDDUL;
}

/* --- a loop: what the straight-line bridge refuses --------------------- */
unsigned long t_loop(unsigned long x)
{
    unsigned long acc = 0;
    unsigned long i;
    for (i = 0; i < 8; i++) {
        acc = acc * 31 + ((x >> (i * 8)) & 0xff);
    }
    return acc;
}

/* --- pure bitwise: no arithmetic at all -------------------------------- */
unsigned long t_bitops(unsigned long x, unsigned long y)
{
    return (x & ~y) | (~x & y);          /* == x ^ y */
}

/* --- mixed widths: sub-register writes the lifter must model ----------- */
unsigned long t_width(unsigned long x, unsigned long y)
{
    unsigned int lo = (unsigned int)x + (unsigned int)y;
    unsigned short w = (unsigned short)(lo ^ 0x1234);
    return (unsigned long)w | ((x >> 32) << 16);
}

/* --- a constant that is never a literal in the source ------------------ */
unsigned long t_const(unsigned long x)
{
    return x + 0xC0000365UL;
}

volatile unsigned long sink;
int main(int argc, char **argv)
{
    unsigned long a = (unsigned long)argc;
    sink = t_arith(a, a + 1);
    sink = t_mul(a, a + 1);
    sink = t_shift(a, a + 1);
    sink = t_pred(a);
    sink = t_nested(a, a + 1);
    sink = t_loop(a);
    sink = t_bitops(a, a + 1);
    sink = t_width(a, a + 1);
    sink = t_const(a);
    return 0;
}
