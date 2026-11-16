/* Run the original Vanguard function and the rebuilt one, natively, in one
 * process, and compare.
 *
 * The oracle used until now was angr: execute the original symbolically inside
 * the PE. It works, and it is slow and fragile -- 45 of 246 functions never
 * reached a return inside any budget, and a 4x budget increase recovered three
 * of them.
 *
 * There is a better oracle sitting in the tree already. mktree maps the PE at
 * its preferred base with every section byte-for-byte, so the ORIGINAL machine
 * code is present, correctly placed, and its internal references resolve.
 * Making that range executable turns it into a callable copy of the original.
 * No emulator, no budget, and the same addresses on both sides.
 *
 * Two things it needs to get right:
 *   - the Microsoft calling convention (win64call.S)
 *   - faults: recovered code and 25-year-old-ABI code both segfault readily,
 *     so every call runs under sigsetjmp and a fault is a result, not a crash.
 *
 * Usage: nativecheck <lib.so> <image-size-hex> <list> <trials>
 *        list lines: <name> <hex va> <arity>
 */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

/* Recovered code loops forever often enough that a fault handler alone is not
 * enough: the first version of this harness ran until it was killed. Each call
 * gets a wall-clock budget, and expiry is a result like any other. */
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

unsigned long long win64_call(void *, unsigned long long, unsigned long long,
                              unsigned long long, unsigned long long);
typedef unsigned long long (*fn4)(unsigned long long, unsigned long long,
                                  unsigned long long, unsigned long long);

static jmp_buf jb;
static volatile sig_atomic_t trapped;
/* signal handler: any fault or timer expiry unwinds to the sigsetjmp */
static void onsig(int s)
{
    trapped = s;
    siglongjmp(jb, 1);
}

static unsigned long long rng_s = 0x243F6A8885A308D3ULL;

int main(int argc, char **argv)
{
    /* load the rebuilt library and make its copy of the image executable */
    if (argc < 5) {
        puts("usage: nativecheck lib size list trials");
        return 2;
    }
    void *h = dlopen(argv[1], RTLD_NOW);
    if (h == NULL) {
        printf("dlopen: %s\n", dlerror());
        return 1;
    }
    unsigned char **img = dlsym(h, "__vg_image");
    unsigned long long *base = dlsym(h, "__vg_base");
    if (img == NULL || *img == NULL) {
        puts("no image");
        return 1;
    }
    size_t span = strtoull(argv[2], 0, 16);
    if (mprotect(*img, span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("mprotect");
        return 1;
    }
    if ((unsigned long long)*img != *base) {
        printf("image at %p, not its preferred %llx -- comparison invalid\n",
               (void *)*img, *base);
        return 1;
    }
    int trials = atoi(argv[4]);
    signal(SIGSEGV, onsig);
    signal(SIGBUS, onsig);
    signal(SIGILL, onsig);
    signal(SIGFPE, onsig);
    signal(SIGALRM, onsig);

    FILE *f = fopen(argv[3], "r");
    char name[128];
    unsigned long long va;
    int arity;
    long agree = 0;
    long disagree = 0;
    long orig_fault = 0;
    long new_fault = 0;
    long both_fault = 0;
    long vary = 0;
    while (fscanf(f, "%127s %llx %d", name, &va, &arity) == 3) {
        fn4 rebuilt = (fn4)dlsym(h, name);
        if (rebuilt == NULL) {
            continue;
        }
        /* One child per function.
         *
         * siglongjmp out of a SIGSEGV leaves the process in an undefined state:
         * running every function in one process made the first fault poison all
         * the rest, and 242 of 246 came back as "both faulted" when tested
         * individually they did not. A fresh child per function is the only way
         * the result of one call cannot depend on the last.
         *
         * The child reports through its exit status: 0 agree, 1 disagree,
         * 2 original faulted, 3 rebuilt faulted, 4 both, plus 8 if the output
         * varied across trials.
         */
        pid_t pid = fork();
        if (pid == 0) {
            int st = 0;
            int seen_two = 0;
            int ran = 0;
            unsigned long long first = 0;
            rng_s ^= va;                      /* per-function input stream */
            for (int t = 0; t < trials; t++) {
                /* arguments: xorshift64 draws, upper half, for the first `arity` */
                unsigned long long a[4];
                for (int i = 0; i < 4; i++) {
                    if (i < arity) {
                        rng_s ^= rng_s << 13;
                        rng_s ^= rng_s >> 7;
                        rng_s ^= rng_s << 17;
                        a[i] = rng_s >> 32;
                    } else {
                        a[i] = 0;
                    }
                }

                /* original, then rebuilt, each under a 40ms budget */
                unsigned long long ro = 0;
                unsigned long long rn = 0;
                int fo = 0;
                int fn_ = 0;
                if (sigsetjmp(jb, 1) == 0) {
                    arm(40);
                    ro = win64_call((void *)va, a[0], a[1], a[2], a[3]);
                    disarm();
                } else {
                    disarm();
                    fo = 1;
                }
                if (sigsetjmp(jb, 1) == 0) {
                    arm(40);
                    rn = rebuilt(a[0], a[1], a[2], a[3]);
                    disarm();
                } else {
                    disarm();
                    fn_ = 1;
                }

                if (fo != 0 && fn_ != 0) {
                    st = 4;
                    break;
                }
                if (fo != 0) {
                    st = 2;
                    break;
                }
                if (fn_ != 0) {
                    st = 3;
                    break;
                }
                ran++;
                if (ran == 1) {
                    first = ro;
                } else if (ro != first) {
                    seen_two = 1;
                }
                if (ro != rn) {
                    st = 1;
                    break;
                }
            }
            if (st == 0 && ran == 0) {
                st = 2;
            }
            if (seen_two != 0) {
                st = st | 8;
            }
            _exit(st);
        }

        /* tally the child's verdict */
        int wst = 0;
        waitpid(pid, &wst, 0);
        int code;
        if (WIFEXITED(wst)) {
            code = WEXITSTATUS(wst);
        } else {
            code = 4;
        }
        int varied = code & 8;
        code = code & 7;
        if (code == 0) {
            agree++;
            if (varied != 0) {
                vary++;
            }
        } else if (code == 1) {
            disagree++;
        } else if (code == 2) {
            orig_fault++;
        } else if (code == 3) {
            new_fault++;
        } else {
            both_fault++;
        }
    }
    printf("  agree                 %ld\n", agree);
    printf("    output varied         %ld\n", vary);
    printf("  disagree              %ld\n", disagree);
    printf("  original faulted      %ld\n", orig_fault);
    printf("  rebuilt faulted       %ld\n", new_fault);
    printf("  both faulted          %ld\n", both_fault);
    printf("  (a fault here includes a call that exceeded its 40ms budget)\n");
    return 0;
}
