/*
 * Isolates *why* mix() is intractable while status() proves instantly.
 * mix_nomul is mix with the *7 replaced by shift+add (same value, no MUL).
 * mix_onlymul keeps a single multiply and nothing else.
 * If nomul proves and onlymul does not, the boundary is multiplication.
 */
unsigned long mix_nomul(unsigned long x, unsigned long y)
{
    unsigned long a = x + y;
    unsigned long b = x ^ (y << 3);
    unsigned long c = ((a << 3) - a) - (b & 0xffff);   /* a*7 without MUL */
    return c ^ 0xdeadbeefUL;
}

unsigned long mix_onlymul(unsigned long x, unsigned long y)
{
    return (x * y) ^ 0xdeadbeefUL;
}

volatile unsigned long sink2;
int main(int argc, char **argv)
{
    sink2 = mix_nomul((unsigned long)argc, (unsigned long)argc + 1);
    sink2 = mix_onlymul((unsigned long)argc, (unsigned long)argc + 1);
    return 0;
}
