######memprobe

A read-only probe of one 32-bit word of **physical memory**, through `/dev/mem`. It was written for the M.Tech TrustZone experiments on the **STM32MP257F-EV1** (Linux 6.1.82, OP-TEE 3.19, A35-TD flavor) to answer one question per address:

> Does the **kernel** allow the mapping, and if so, does the **hardware firewall (RIF / RISAF / RISAB)** allow the access?

The program never writes. It opens `/dev/mem` with `O_RDONLY` and maps the page with `PROT_READ`.

---

## Build and install

```sh
# on the host (cross-compile, static, so it runs regardless of the board's libc)
aarch64-linux-gnu-gcc -O2 -static -o memprobe memprobe.c
scp memprobe root@192.168.10.2:/usr/local/bin/
```

## Usage

```sh
memprobe <phys_addr>        # hex (0x...), octal (0...) or decimal; must be 4-byte aligned
memprobe 0x812FFFFC
```

**Rule for secure addresses: one per boot**, with the serial console logged. A blocked access can make OP-TEE panic and the watchdog reset the board.

---

## Source

```c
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
    if (argv[1][0] == '-' || *end != '\0' || end == argv[1]) {
        fprintf(stderr, "invalid address '%s' (use e.g. 0x812FFFFC)\n", argv[1]);
        return 1;
    }
    if (pa & 3) { fprintf(stderr, "address must be 4-byte aligned\n"); return 1; }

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
```

> **Note:** in this version the **validity check comes before the alignment check**. With the order reversed, an input such as `-1` (which `strtoull` turns into `0xFFFFFFFFFFFFFFFF`) would report "must be 4-byte aligned" instead of "invalid address". Neither order is unsafe; this order gives the correct message.

---

## Line-by-line explanation

### 1. Includes

| Header | Provides |
|---|---|
| `<stdio.h>` | `printf`, `fprintf`, `perror`, `fflush` |
| `<stdlib.h>` | `strtoull` |
| `<stdint.h>` | exact-width types `uint32_t`, `uint64_t` |
| `<fcntl.h>` | `open()`, `O_RDONLY`, `O_SYNC` |
| `<unistd.h>` | `sysconf()`, `close()` |
| `<sys/mman.h>` | `mmap()`, `munmap()`, `PROT_READ`, `MAP_SHARED`, `MAP_FAILED` |

### 2. Argument count

```c
if (argc != 2) { fprintf(stderr, "usage: %s <phys_addr_hex>\n", argv[0]); return 1; }
```
`argc` counts the program name plus its arguments, so exactly one argument means `argc == 2`. On a wrong count, the program prints usage to **stderr** and exits with status 1.

### 3. Parsing the address

```c
char *end;
uint64_t pa = strtoull(argv[1], &end, 0);
```
- **Base `0`:** the prefix selects the base. `0x…` is hex, a leading `0` is octal, anything else is decimal.
- **`end`** points at the first character that was not converted. The validation uses it.
- **`uint64_t`:** physical addresses on this SoC exceed 4 GiB; System RAM reaches `0x17FFFFFFF`.

### 4. Input validation

```c
if (argv[1][0] == '-' || *end != '\0' || end == argv[1]) { ... return 1; }
```
| Condition | Rejects | Why |
|---|---|---|
| `argv[1][0] == '-'` | `-4`, `-v` | `strtoull` accepts a minus sign and wraps the value. This also stops options like `-v` from being parsed as address 0. An early version read PA `0x0` because of exactly that. |
| `*end != '\0'` | `0x812Fzz` | Leftover characters after the number |
| `end == argv[1]` | `abc` | Nothing was converted |

### 5. Alignment check

```c
if (pa & 3) { fprintf(stderr, "address must be 4-byte aligned\n"); return 1; }
```
`pa & 3` keeps the two lowest bits. If either is set, the address is not a multiple of 4. An unaligned 32-bit load from **device memory** (see §8) causes an alignment fault on ARMv8. That fault would come from the CPU, not the firewall, and would spoil the measurement.

### 6. Page size

```c
long pg = sysconf(_SC_PAGESIZE);
```
Gets the page size from the kernel: **4096 (`0x1000`)** on the board. `mmap` works only on whole, page-aligned pages.

### 7. Page base

```c
uint64_t base = pa & ~((uint64_t)pg - 1);
```
Rounds the address **down** to the start of its page:

```
pg - 1            = 0x0000000000000FFF
~(pg - 1)         = 0xFFFFFFFFFFFFF000
0x812FFFFC & mask = 0x812FF000          (the target word is at offset 0xFFC)
```
The `(uint64_t)` cast keeps the mask 64 bits wide, so high address bits survive.

### 8. Opening `/dev/mem`

```c
int fd = open("/dev/mem", O_RDONLY | O_SYNC);
if (fd < 0) { perror("open /dev/mem"); return 1; }
```
- `/dev/mem` is a character device whose **file offset is the physical address**.
- **`O_RDONLY`:** together with `PROT_READ`, this makes writing impossible, which is what makes probing secure regions safe.
- **`O_SYNC`:** on arm64 it changes the memory type only for pages that belong to the kernel's mapped RAM (they become write-combining). The probe's targets are `no-map` carve-outs, which the kernel maps as **uncached device memory** in any case. This is why §10 uses a single, aligned, `volatile` 32-bit access.
- On failure, `perror` prints the reason, e.g. `open /dev/mem: Permission denied` (not root, or kernel lockdown).

### 9. Mapping the page: the kernel's checkpoint

```c
void *map = mmap(NULL, pg, PROT_READ, MAP_SHARED, fd, (off_t)base);
if (map == MAP_FAILED) { perror("mmap"); return 1; }
```
| Argument | Meaning |
|---|---|
| `NULL` | the kernel picks the virtual address |
| `pg` | map one page (4 KiB) |
| `PROT_READ` | read-only mapping |
| `MAP_SHARED` | required for device mappings (no private copy) |
| `(off_t)base` | file offset = **physical address**; must be page-aligned |

Inside the kernel (Linux 6.1):
- `mmap_mem()` (`drivers/char/mem.c`) calls `range_is_allowed()`, which returns **`-EPERM`** if any page is refused.
- With `CONFIG_STRICT_DEVMEM=y`, the per-page decision is `devmem_is_allowed()` (`lib/devmem_is_allowed.c`, the generic version based on arm64's):
  ```c
  if (iomem_is_exclusive(PFN_PHYS(pfn))) return 0;   /* exclusive MMIO: refuse */
  if (!page_is_ram(pfn))                 return 1;   /* not "System RAM": allow */
  return 0;                                          /* System RAM: refuse */
  ```

On the board, `/proc/iomem` shows:
```
80000000-83ffffff : reserved      -> mapping allowed (only the hardware can block the access)
84000000-fa7fffff : System RAM    -> mapping refused by the kernel
```
That is why `memprobe 0x84000000` stops here with `mmap: Operation not permitted`, **before any bus access**.

### 10. The "probing" line

```c
printf("probing PA 0x%llx ...\n", (unsigned long long)pa);
fflush(stdout);
```
- This prints the address **before** touching it. `%llx` needs `unsigned long long`, hence the cast.
- `fflush` forces the text out immediately. Otherwise it could stay in the output buffer and be lost if the next line kills the process or crashes the system.
- **Seeing this line proves the kernel allowed the mapping.** Whatever happens after it is the hardware's response.

### 11. The access: the only line that touches the bus

```c
volatile uint32_t *p = (volatile uint32_t *)((char *)map + (pa - base));
uint32_t v = *p;
```
- `pa - base` is the offset inside the page (e.g. `0xFFC`). The `char *` arithmetic steps in bytes.
- **`volatile`** forces the compiler to issue **exactly one** real 32-bit load: not removed, merged, widened or reordered.
- The CPU issues a **non-secure, Cortex-A35 (CID1)** read of that physical address:
  - **Not firewalled:** the value returns.
  - **Firewalled:** RISAF/RISAB rejects the transaction and the IAC interrupts OP-TEE (the trusted domain). On this image OP-TEE then panics and the IWDG1 watchdog resets the SoC, so the program never reaches the next line.

### 12. Result and clean-up

```c
printf("PA 0x%llx = 0x%08x\n", (unsigned long long)pa, v);
munmap(map, pg);
close(fd);
return 0;
```
Prints the word as 8 hex digits (`%08x` zero-pads), unmaps the page, closes `/dev/mem`, and exits with status 0.

---

## Interpreting the output

| Output | Stopped at | Meaning |
|---|---|---|
| `usage:` / `invalid address` / `must be 4-byte aligned` | argument checks | Bad input; nothing accessed |
| `open /dev/mem: …` | `open()` | No permission to use `/dev/mem` |
| `mmap: Operation not permitted` | `mmap()` | **Kernel** refused (STRICT_DEVMEM, System RAM); no bus access |
| `probing …` then `PA … = 0x…` | finished | Hardware allowed the read |
| `probing …` then silence; OP-TEE IAC/RISAF log; board resets | the `*p` load | **Hardware firewall** blocked the read |

## Observed results (STM32MP257F-EV1, experiment E2)

| Address | Region | Output |
|---|---|---|
| `0x812FFFFC` | vdev0buffer, last word (shared) | `PA 0x812ffffc = 0x9c3955c3` |
| `0x81200000` | ipc-shmem-1 (shared) | `PA 0x81200000 = 0x00000001` |
| `0x84000000` | Linux System RAM | `mmap: Operation not permitted` |
| `0x81FBFFFC` | spare1, last word | `PA 0x81fbfffc = 0x9c3955c3` |
| `0x81FC0000` | bl31-context, first word | `probing …` → OP-TEE: `IAC exception ID: 137`, `risaf@420d0000` `IAESR0: 0x1`, `IADDR0: 0x81fc0000`, `Panic at …/stm32_iac.c:200` → `IWDG1 system reset` |

The last two rows sit 4 bytes apart and show the hardware enforcing the device-tree boundary at the exact word.

---

## Safety notes

- **Read-only by construction:** `O_RDONLY` plus `PROT_READ`. Never change these to write.
- **One secure address per boot**, with the serial console logged, so each fault is attributed to exactly one access.
- Don't use `dd if=/dev/mem` instead. On arm64, the `read()` path accepts only mapped memory (`valid_phys_addr_range()` → `memblock_is_map_memory()`) and rejects every `no-map` region, so the kernel, not the firewall, would refuse.
