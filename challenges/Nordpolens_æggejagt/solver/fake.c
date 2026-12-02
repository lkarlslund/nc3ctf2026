#include <stdlib.h>
#include <sys/types.h>

/* Pin the gift slot: the service picks it from one 8-byte getrandom call.
   The service's PLT reference is versioned (getrandom@GLIBC_2.25), so the
   interposing symbol must carry that version or glibc binds libc's own. */
ssize_t egg_getrandom(void *buf, size_t buflen, unsigned int flags) {
    (void)flags;
    unsigned long long v = 0;
    const char *e = getenv("EGGSEED");
    if (e) v = strtoull(e, NULL, 0);
    if (buflen >= 8) *(unsigned long long *)buf = v;
    return buflen;
}
__asm__(".symver egg_getrandom,getrandom@GLIBC_2.25");
