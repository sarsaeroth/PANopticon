/* Compare original and rebuilt using arguments the program itself passes.
 *
 * Random arguments made 392 of 403 call sites unexercisable -- the original
 * faults, correctly, on values it is never called with. callargs.py reads the
 * real ones back out of the binary's own call sites, statically. This runs both
 * halves on those.
 *
 * Usage: vectorcheck <lib.so> <image-size-hex> <vectors>
 *        vector lines: <name> <hex va> <argc> <hex a0> ...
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
typedef unsigned long long (*fn4)(unsigned long long, unsigned long long,
                                  unsigned long long, unsigned long long);
/* Every import resolves here. Returns 0; both sides call it. */
static unsigned long long import_stub(void) { return 0; }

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
    signal(SIGSEGV, onsig);
    signal(SIGBUS, onsig);
    signal(SIGILL, onsig);
    signal(SIGFPE, onsig);
    signal(SIGALRM, onsig);

    /* Populate the import table.
     *
     * Functions that fault even with correct arguments call out 71.8% of the
     * time, against 28.9% for the ones that run -- they are dying on a call
     * through an IAT that nothing filled in. Pointing every slot at a stub that
     * returns 0 lets them get past it.
     *
     * That is sound for the comparison even though the stub computes nothing:
     * BOTH sides call the same stub, so what is being tested is still whether
     * the recovered code does the same thing as the original with identical
     * inputs and identical import behaviour. It is not sound as a claim about
     * what the function does in a real process, and is not used as one. */
    long iat_filled = 0;
    unsigned char *im = *img;
    unsigned int pe = *(unsigned int *)(im + 0x3c);
    unsigned short optmagic = *(unsigned short *)(im + pe + 24);
    unsigned int ddoff;
    if (optmagic == 0x20b) {
        ddoff = pe + 24 + 112;                    /* PE32+ data directories */
    } else {
        ddoff = pe + 24 + 96;
    }
    unsigned int imp_rva = *(unsigned int *)(im + ddoff + 8);
    if (imp_rva != 0) {
        unsigned char *desc = im + imp_rva;
        while (*(unsigned int *)(desc + 12) != 0) {          /* Name RVA */
            unsigned int first = *(unsigned int *)(desc + 16);
            if (first != 0) {
                unsigned long long *slots = (unsigned long long *)(im + first);
                long k = 0;
                while (slots[k] != 0) {
                    slots[k] = (unsigned long long)&import_stub;
                    k++;
                    iat_filled++;
                }
            }
            desc += 20;
        }
    }
    printf("  import table: %ld slots pointed at a stub\n", iat_filled);

    /* Run the image's own initialisation before testing.
     *
     * The functions that fault on both sides need state a bare invocation does
     * not have -- initialised globals, TLS, whatever the program builds at
     * startup. The startup code is in the image and the image is executable, so
     * it can be run here: TLS callbacks first, then the entry point, each under
     * a fault handler and a time limit because neither is expected to complete
     * in a process that is not really Windows.
     *
     * Whatever it manages to initialise before dying is state the later
     * comparisons did not have. */
    if (getenv("VG_INIT") != NULL) {
        unsigned int tls_rva = *(unsigned int *)(im + ddoff + 9 * 8);
        int ran = 0;
        if (tls_rva != 0) {
            unsigned long long cbs = *(unsigned long long *)(im + tls_rva + 24);
            if (cbs > *base && cbs < *base + strtoull(argv[2], 0, 16)) {
                unsigned long long *cb = (unsigned long long *)cbs;
                for (int i = 0; i < 16 && cb[i] != 0; i++) {
                    if (sigsetjmp(jb, 1) == 0) {
                        arm(100);
                        win64_call((void *)cb[i], (unsigned long long)im, 1, 0, 0);
                        disarm();
                        ran++;
                    } else {
                        disarm();
                    }
                }
            }
        }
        unsigned int ep = *(unsigned int *)(im + pe + 24 + 16);
        if (ep != 0) {
            if (sigsetjmp(jb, 1) == 0) {
                arm(300);
                win64_call((void *)(*base + ep), (unsigned long long)im, 1, 0, 0);
                disarm();
                ran++;
            } else {
                disarm();
            }
        }
        printf("  ran %d of the image's own initialisers before comparing\n", ran);
    }

    /* each vector: original vs rebuilt in a child; exit status is the verdict
     * (0 agree, 1 disagree, 2 original faulted, 3 rebuilt faulted, 4 both) */
    FILE *f = fopen(argv[3], "r");
    char name[128];
    unsigned long long va;
    unsigned long long a[4];
    int n;
    long agree = 0;
    long disagree = 0;
    long ofault = 0;
    long nfault = 0;
    long bfault = 0;
    while (fscanf(f, "%127s %llx %d", name, &va, &n) == 3) {
        for (int i = 0; i < 4; i++) {
            a[i] = 0;
        }
        for (int i = 0; i < n && i < 4; i++) {
            if (fscanf(f, "%llx", &a[i]) != 1) {
                break;
            }
        }
        void *rb = dlsym(h, name);
        if (rb == NULL) {
            continue;
        }
        pid_t pid = fork();
        if (pid == 0) {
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
                rn = ((fn4)rb)(a[0], a[1], a[2], a[3]);
                disarm();
            } else {
                disarm();
                fn_ = 1;
            }
            if (fo != 0 && fn_ != 0) {
                _exit(4);
            }
            if (fo != 0) {
                _exit(2);
            }
            if (fn_ != 0) {
                _exit(3);
            }
            if (ro == rn) {
                _exit(0);
            }
            _exit(1);
        }
        int st = 0;
        waitpid(pid, &st, 0);
        int c;
        if (WIFEXITED(st)) {
            c = WEXITSTATUS(st);
        } else {
            c = 4;
        }
        printf("V %s %d\n", name, c);
        if (c == 0) {
            agree++;
        } else if (c == 1) {
            disagree++;
        } else if (c == 2) {
            ofault++;
        } else if (c == 3) {
            nfault++;
        } else {
            bfault++;
        }
    }
    long ran = agree + disagree + nfault;
    printf("  argument vectors taken from the binary's own call sites\n");
    printf("    agree               %ld\n", agree);
    printf("    disagree            %ld\n", disagree);
    printf("    rebuilt faulted     %ld\n", nfault);
    printf("    original faulted    %ld\n", ofault);
    printf("    both faulted        %ld\n", bfault);
    if (ran != 0) {
        printf("    agreement where the original ran: %.1f%% (%ld/%ld)\n",
               100.0 * agree / ran, agree, ran);
    }
    return 0;
}
