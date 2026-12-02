#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

int main(int argc, char **argv)
{
    unsigned char *base = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 4096; i++)
        base[i] = (unsigned char)(7 * i + 19);
    FILE *f = fopen(argv[1], "rb");
    size_t got = fread(base + strtol(argv[2], NULL, 0), 1, 192, f);
    fprintf(stderr, "loaded %zu gift bytes at %s\n", got, argv[2]);
    void (*fn)(void) = (void (*)(void))(base + strtol(argv[3], NULL, 0));
    fn();
    return 0;
}
