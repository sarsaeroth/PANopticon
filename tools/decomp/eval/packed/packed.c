/*
 * A ground-truth packer.
 *
 * Tigress is source-to-source and cannot model Vanguard's dominant property:
 * code that is not present in the file. Here the payload ships encrypted, is
 * decrypted in place at runtime, and only then executes -- the same shape as
 * vgk's page-sweep, minus the sophistication.
 *
 * Because we generated it, plaintext.bin holds exactly what must appear in
 * memory, and when. That turns "did we capture the unpacked image" from a
 * judgement call into a comparison.
 */
#include <sys/mman.h>
#include <unistd.h>
extern int printf(const char *, ...);

#define KEY 0x5a
#define N 31

/* page-aligned so mprotect can make it executable in place */
__attribute__((aligned(4096)))
unsigned char blob[4096] = {169,85,68,160,18,219,157,110,72,90,90,18,215,94,167,90,90,90,90,18,115,162,224,63,89,90,154,18,107,138,153};

typedef unsigned long (*fn)(unsigned long);

int main(int argc, char **argv)
{
    unsigned long i;
    /* --- still ciphertext here: a static dump sees nothing useful --- */
    mprotect(blob, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
    for (i = 0; i < N; i++) {
        blob[i] ^= KEY;                 /* the unpack */
    }
    /* --- peak unpack: plaintext is resident from here until it is used --- */
    fn f = (fn)(void *)blob;
    printf("%lx\n", f((unsigned long)argc));
    return 0;
}
