// memprobe.c - read-only 32-bit physical memory probe via /dev/mem mmap
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s <phys_addr_hex>\n", argv[0]); return 1; }

    char *end;
    uint64_t pa = strtoull(argv[1], &end, 0);
    if (pa & 3) { fprintf(stderr, "address must be 4-byte aligned\n"); return 1; }
    if (argv[1][0] == '-' || *end != '\0' || end == argv[1]) {
        fprintf(stderr, "invalid address '%s' (use e.g. 0x812FFFFC)\n", argv[1]);
        return 1;
    }

    long pg = sysconf(_SC_PAGESIZE);
    uint64_t base = pa & ~((uint64_t)pg - 1);

    int fd = open("/dev/mem", O_RDONLY | O_SYNC);
    if (fd < 0) { perror("open /dev/mem"); return 1; }

    void *map = mmap(NULL, pg, PROT_READ, MAP_SHARED, fd, (off_t)base);
    if (map == MAP_FAILED) { perror("mmap"); return 1; }   /* kernel refused: e.g. STRICT_DEVMEM */

    printf("probing PA 0x%llx ...\n", (unsigned long long)pa);
    fflush(stdout);                     /* print before the access, in case it kills us */

    volatile uint32_t *p = (volatile uint32_t *)((char *)map + (pa - base));
    uint32_t v = *p;                    /* single aligned 32-bit load */

    printf("PA 0x%llx = 0x%08x\n", (unsigned long long)pa, v);
    munmap(map, pg);
    close(fd);
    return 0;
}
