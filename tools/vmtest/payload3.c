/*
 * payload2.c plus hand-written declarations of the libc functions Tigress's
 * implicit-flow primitives reach for.
 *
 * Still no #include: CIL cannot parse modern glibc headers (see payload.c).
 * But the timing and signal primitives need signal/log/fopen/getpagesize to be
 * visible "in the expanded source", so they are declared here by hand. Without
 * these, 19 of Tigress's 23 implicit-flow kinds refuse to generate -- which
 * would look like the primitives being unavailable when it is really our
 * include-free constraint.
 *
 * Must print result=0x59d4c3ff.
 */
typedef unsigned int u32;
typedef unsigned long size_t;
typedef long ssize_t;
typedef long off_t;
typedef long time_t;
typedef long clock_t;
typedef struct _IO_FILE FILE;
struct timespec { time_t tv_sec; long tv_nsec; };
struct timeval  { time_t tv_sec; long tv_usec; };

int printf(const char *fmt, ...);

/* math -- timing primitives use log() to size their probe loops */
double log(double x);
double sqrt(double x);
double floor(double x);

/* signals -- counter_signal / bitcopy_signal move the value via a handler */
typedef void (*__sighandler_t)(int);
__sighandler_t signal(int sig, __sighandler_t handler);
int raise(int sig);

/* files -- file_write / file_cache_* */
FILE *fopen(const char *path, const char *mode);
int fclose(FILE *stream);
size_t fread(void *ptr, size_t size, size_t n, FILE *stream);
size_t fwrite(const void *ptr, size_t size, size_t n, FILE *stream);
int fseek(FILE *stream, long off, int whence);
long ftell(FILE *stream);
int fflush(FILE *stream);
int remove(const char *path);
int open(const char *path, int flags, ...);
int close(int fd);
ssize_t read(int fd, void *buf, size_t n);
ssize_t write(int fd, const void *buf, size_t n);

/* memory / pages -- mem_cache_* and jit_* */
void *malloc(size_t n);
void *calloc(size_t n, size_t sz);
void free(void *p);
int getpagesize(void);
long sysconf(int name);
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off);
int munmap(void *addr, size_t len);
int mprotect(void *addr, size_t len, int prot);
void *memset(void *s, int c, size_t n);
void *memcpy(void *d, const void *s, size_t n);

/* threads -- InitEntropy spawns a thread, and the *_thread_* primitives need
 * the full pthread surface. Sizes match glibc x86_64 so the hand declarations
 * are ABI-compatible with the real library. */
typedef unsigned long pthread_t;
typedef union { char __size[56]; long __align; } pthread_attr_t;
typedef union { char __size[48]; long __align; } pthread_cond_t;
typedef union { char __size[40]; long __align; } pthread_mutex_t;
typedef union { char __size[4];  int  __align; } pthread_condattr_t;
typedef union { char __size[4];  int  __align; } pthread_mutexattr_t;
int pthread_create(pthread_t *th, const pthread_attr_t *attr,
                   void *(*fn)(void *), void *arg);
int pthread_join(pthread_t th, void **ret);
int pthread_detach(pthread_t th);
int pthread_cond_init(pthread_cond_t *c, const pthread_condattr_t *a);
int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m);
int pthread_cond_signal(pthread_cond_t *c);
int pthread_cond_broadcast(pthread_cond_t *c);
int pthread_mutex_init(pthread_mutex_t *m, const pthread_mutexattr_t *a);
int pthread_mutex_lock(pthread_mutex_t *m);
int pthread_mutex_unlock(pthread_mutex_t *m);

/* timing / scheduling -- the entropy and cache-timing primitives sleep and
 * seed themselves before probing */
int nanosleep(const struct timespec *req, struct timespec *rem);
unsigned int sleep(unsigned int sec);
int usleep(unsigned int usec);
int rand(void);
void srand(unsigned int seed);
long random(void);
void srandom(unsigned int seed);
int getpid(void);
int sched_yield(void);
void exit(int status);
int atoi(const char *s);
size_t strlen(const char *s);
int sprintf(char *buf, const char *fmt, ...);
int fprintf(FILE *stream, const char *fmt, ...);

/* misc libc the timing primitives use for probe buffers and statistics */
int posix_memalign(void **memptr, size_t align, size_t size);
void qsort(void *base, size_t n, size_t sz, int (*cmp)(void *, void *));
int fscanf(FILE *stream, const char *fmt, ...);
void perror(const char *s);
int scanf(const char *fmt, ...);
char *tmpnam(char *s);
int unlink(const char *path);

/* clocks */
clock_t clock(void);
time_t time(time_t *t);
int clock_gettime(int clk, struct timespec *tp);
int gettimeofday(struct timeval *tv, void *tz);

u32 seed[3] = {7u, 5u, 10u};

u32 compute(void)
{
    u32 r0 = seed[0], r1 = seed[1], r2 = seed[2], acc = 0;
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
