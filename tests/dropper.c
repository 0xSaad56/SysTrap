#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef int (*shellcode_func_t)(void);

int main(void) {
    printf("[*] Running Dropper / Dynamic Unpacking Test...\n");

    size_t page_size = 4096;
    void *mem = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        perror("[-] mmap failed");
        return 1;
    }

    printf("[*] Allocated 4KB RW memory at %p\n", mem);

    /* Construct payload with ELF magic header and minimal valid function returning 42 */
    /* 0x7f, 'E', 'L', 'F', ... */
    unsigned char payload[] = {
        0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00, /* ELF magic */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xb8, 0x2a, 0x00, 0x00, 0x00,               /* mov eax, 42 */
        0xc3                                        /* ret */
    };

    memcpy(mem, payload, sizeof(payload));
    printf("[*] Injected %zu bytes of packed payload with ELF magic header\n", sizeof(payload));

    /* W^X transition: Change protection from RW to RX */
    printf("[*] Triggering mprotect(PROT_READ | PROT_EXEC)...\n");
    if (mprotect(mem, page_size, PROT_READ | PROT_EXEC) < 0) {
        perror("[-] mprotect failed");
        munmap(mem, page_size);
        return 1;
    }

    /* Execute the unpacked payload */
    shellcode_func_t fn = (shellcode_func_t)((uint8_t *)mem + 16);
    int res = fn();
    printf("[*] Executed unpacked payload, returned: %d\n", res);

    munmap(mem, page_size);

    if (res == 42) {
        printf("[+] SUCCESS: Dropper payload executed cleanly.\n");
        return 0;
    }

    return 2;
}
