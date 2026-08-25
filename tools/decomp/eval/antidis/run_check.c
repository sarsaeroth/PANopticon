extern unsigned int ad_clean_1(unsigned int), ad_overlap_1(unsigned int);
extern unsigned int ad_clean_2(unsigned int), ad_overlap_2(unsigned int);
extern unsigned int ad_clean_3(unsigned int), ad_overlap_3(unsigned int);
extern int printf(const char *, ...);
int main(void)
{
    int bad = 0;
    for (unsigned int x = 0; x < 5000; x++) {
        if (ad_clean_1(x) != ad_overlap_1(x)) bad |= 1;
        if (ad_clean_2(x) != ad_overlap_2(x)) bad |= 2;
        if (ad_clean_3(x) != ad_overlap_3(x)) bad |= 4;
    }
    printf("semantics match: %s (mask=%d)\n", bad ? "NO" : "YES", bad);
    return bad;
}
