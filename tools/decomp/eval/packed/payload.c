/* The secret. Its compiled bytes become the packed payload, so we know the
 * plaintext exactly -- which is the whole point of a ground-truth packer. */
unsigned long secret(unsigned long x)
{
    unsigned long a = x + 0x1234;
    return (a * 7) ^ 0xC0000365UL;
}
