/* Substitute recovered code into the original program and run it.
 *
 * Everything until now compared a rebuilt function against the original side by
 * side. This does the thing that actually matters: it puts the recovered code
 * INTO the original image, in place of the function it was recovered from, and
 * then runs one of the original's own callers through it.
 *
 * The image is mapped at its preferred base with every section byte-for-byte,
 * so the original callers are real code executing at their linked addresses.
 * Patching a callee's entry with a jump to the rebuilt version means the call
 * site does not know anything changed.
 *
 * Two conversions are needed because the halves come from different worlds:
 *   win64_call     to enter the original from this Linux harness
 *   win64_to_sysv  to enter the rebuilt function from the original's call site
 *
 * With a fifth argument the substitution is wholesale rather than one at a time:
 * every recovered function in that list is patched into the image at once, and
 * then the callers are run. One function standing in correctly is a much weaker
 * statement than the whole recovered body standing in together, because errors
 * that cancel in isolation compound once every callee is replaced.
 *
 * Usage: substitute <lib.so> <image-size-hex> <pairs> <trials> [patch-all-list]
 *        pairs lines:     <caller> <hex va> <arity> <callee> <hex va> <arity>
 *        patch-all lines: <name> <hex va> <arity>
 */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/time.h>

unsigned long long win64_call(void *, unsigned long long, unsigned long long,
                              unsigned long long, unsigned long long);
void win64_to_sysv(void);

static jmp_buf jb;
static volatile sig_atomic_t trapped;

/* signal handler: any fault or timer expiry unwinds to the sigsetjmp */
static void onsig(int s)
{
    trapped = s;
    siglongjmp(jb, 1);
}

/* wall-clock budget per call; expiry raises SIGALRM like a fault */
static void arm(int ms)
{
    struct itimerval it = {{0, 0}, {ms / 1000, (ms % 1000) * 1000}};
    setitimer(ITIMER_REAL, &it, 0);
}

static void disarm(void)
{
    struct itimerval it = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &it, 0);
}

/* xorshift64 argument stream */
static unsigned long long rs = 0x9E3779B97F4A7C15ULL;
static unsigned long long nx(void)
{
    rs ^= rs << 13;
    rs ^= rs >> 7;
    rs ^= rs << 17;
    return rs;
}

/* Patching, in two pieces.
 *
 * The full stub is 22 bytes -- movabs r11, target ; movabs rax, thunk ; jmp rax
 * -- because the rebuilt function lives in the .so, which the loader places
 * gigabytes away from the image, far outside the reach of a relative jump.
 * Writing 22 bytes over a function entry overwrites the next function whenever
 * the patched one is shorter than that, and 28 recovered functions are.
 *
 * So the stub goes in a trampoline arena mapped immediately after the image --
 * within rel32 range of every function in it -- and the entry gets a 5-byte
 * `jmp rel32` to its own slot. Five bytes fits anything worth patching.
 */
#define SLOT 32
static unsigned char *arena;
static long arena_used;

static int patch(unsigned char *at, void *target)
{
    /* the stub in this function's arena slot */
    unsigned char *slot = arena + arena_used * SLOT;
    arena_used = arena_used + 1;
    unsigned long long th = (unsigned long long)&win64_to_sysv;
    slot[0] = 0x49;                               /* movabs r11, target */
    slot[1] = 0xBB;
    memcpy(slot + 2, &target, 8);
    slot[10] = 0x48;                              /* movabs rax, thunk */
    slot[11] = 0xB8;
    memcpy(slot + 12, &th, 8);
    slot[20] = 0xFF;                              /* jmp rax */
    slot[21] = 0xE0;

    /* the entry jumps to its slot */
    long long rel = (long long)slot - ((long long)at + 5);
    if (rel > 0x7fffffffLL || rel < -0x80000000LL) {
        return 0;
    }
    at[0] = 0xE9;                                 /* jmp rel32 */
    memcpy(at + 1, &rel, 4);
    return 1;
}

int main(int argc, char **argv)
{
    /* load the rebuilt library and make its copy of the image executable */
    void *h = dlopen(argv[1], RTLD_NOW);
    if (h == NULL) {
        printf("dlopen: %s\n", dlerror());
        return 1;
    }
    unsigned char **img = dlsym(h, "__vg_image");
    unsigned long long *base = dlsym(h, "__vg_base");
    if (mprotect(*img, strtoull(argv[2], 0, 16), PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("mprotect");
        return 1;
    }
    if ((unsigned long long)*img != *base) {
        puts("image not at preferred base");
        return 1;
    }
    /* trampolines, adjacent to the image so a rel32 from any function reaches */
    unsigned long long isz = strtoull(argv[2], 0, 16);
    arena = mmap((void *)(*base + ((isz + 0xfffff) & ~0xfffffULL)), 1u << 20,
                 PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (arena == MAP_FAILED) {
        perror("arena");
        return 1;
    }

    int trials = atoi(argv[4]);
    signal(SIGSEGV, onsig);
    signal(SIGBUS, onsig);
    signal(SIGILL, onsig);
    signal(SIGFPE, onsig);
    signal(SIGALRM, onsig);

    /* wholesale mode: read the set to patch, but do not patch yet -- the
     * baseline has to be taken against the untouched image */
    long n_patch = 0;
    static struct {
        unsigned long long va;
        void *fn;
    } patchset[65536];
    if (argc > 5) {
        FILE *pf = fopen(argv[5], "r");
        char pn[128];
        unsigned long long pva;
        int pa;
        while (pf != NULL && fscanf(pf, "%127s %llx %d", pn, &pva, &pa) == 3) {
            void *r = dlsym(h, pn);
            if (r != NULL && n_patch < 65536) {
                patchset[n_patch].va = pva;
                patchset[n_patch].fn = r;
                n_patch++;
            }
        }
        if (pf != NULL) {
            fclose(pf);
        }
        printf("  wholesale mode: %ld recovered functions will replace their originals\n",
               n_patch);
    }

    FILE *f = fopen(argv[3], "r");
    char cn[128];
    char tn[128];
    unsigned long long cva;
    unsigned long long tva;
    int ca;
    int ta;
    long same = 0;
    long differ = 0;
    long unusable = 0;
    while (fscanf(f, "%127s %llx %d %127s %llx %d", cn, &cva, &ca, tn, &tva, &ta) == 6) {
        void *rebuilt = dlsym(h, tn);
        if (rebuilt == NULL) {
            continue;
        }
        /* one child per pair; exit status 0 same, 1 differs, 2/3 unusable */
        pid_t pid = fork();
        if (pid == 0) {
            unsigned long long a[4];
            unsigned long long before[16];
            unsigned long long after[16];
            int ok = 1;
            rs ^= cva;
            /* 1. run the original caller, untouched */
            for (int t = 0; t < trials; t++) {
                for (int i = 0; i < 4; i++) {
                    if (i < ca) {
                        a[i] = nx() >> 32;
                    } else {
                        a[i] = 0;
                    }
                }
                if (sigsetjmp(jb, 1) == 0) {
                    arm(40);
                    before[t] = win64_call((void *)cva, a[0], a[1], a[2], a[3]);
                    disarm();
                } else {
                    disarm();
                    ok = 0;
                    break;
                }
            }
            if (ok == 0) {
                _exit(2);
            }
            /* 2. replace the callee -- or, in wholesale mode, everything */
            if (n_patch != 0) {
                for (long k = 0; k < n_patch; k++) {
                    patch((unsigned char *)patchset[k].va, patchset[k].fn);
                }
            } else {
                patch((unsigned char *)tva, rebuilt);
            }
            /* 3. run the same caller again, now going through recovered code */
            rs = 0x9E3779B97F4A7C15ULL ^ cva;
            for (int t = 0; t < trials; t++) {
                for (int i = 0; i < 4; i++) {
                    if (i < ca) {
                        a[i] = nx() >> 32;
                    } else {
                        a[i] = 0;
                    }
                }
                if (sigsetjmp(jb, 1) == 0) {
                    arm(40);
                    after[t] = win64_call((void *)cva, a[0], a[1], a[2], a[3]);
                    disarm();
                } else {
                    disarm();
                    _exit(3);
                }
            }
            for (int t = 0; t < trials; t++) {
                if (before[t] != after[t]) {
                    _exit(1);
                }
            }
            _exit(0);
        }

        /* tally the child's verdict */
        int st = 0;
        waitpid(pid, &st, 0);
        int code;
        if (WIFEXITED(st)) {
            code = WEXITSTATUS(st);
        } else {
            code = 3;
        }
        if (code == 0) {
            same++;
            printf("  %-20s through recovered %-20s IDENTICAL\n", cn, tn);
        } else if (code == 1) {
            differ++;
            printf("  %-20s through recovered %-20s differs\n", cn, tn);
        } else {
            unusable++;
        }
    }
    printf("\n  caller behaviour unchanged with recovered callee : %ld\n", same);
    printf("  caller behaviour changed                        : %ld\n", differ);
    printf("  not exercisable (original faulted or timed out) : %ld\n", unusable);
    return 0;
}
