#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
void jump_to(void *target, void *stack);
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open"); return 1; }
    void *region = mmap(0, 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC,
                        MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    size_t n = fread(region, 1, 0x1000, f);
    fclose(f);
    unsigned long entry = strtoul(argv[2], 0, 0);
    char *stack = malloc(1 << 16);
    fprintf(stderr, "loaded %zu region bytes, entry 0x%lx\n", n, entry);
    jump_to((char *)region + entry, stack + (1 << 16) - 64);
    return 0;
}
