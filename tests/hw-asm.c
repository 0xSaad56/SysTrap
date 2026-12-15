#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>
#include <signal.h>
#include <ucontext.h>

/* NASM Assembly Declarations */
extern int avx2_scan_elf_magic(const void *buf, size_t len);
extern int avx2_scan_shellcode(const void *buf, size_t len);
extern void fast_u64_to_hex(uint64_t val, char *out_16chars);
extern void fast_u64_to_hex_prefixed(uint64_t val, char *out_19chars);
extern uint64_t get_rflags(void);
extern void set_trap_flag(void);
extern void clear_trap_flag(void);

static volatile int s_trap_fired = 0;

static void sigtrap_handler(int sig, siginfo_t *info, void *context) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)context;

    /* Verify Trap Flag (Bit 8) was active */
    uint64_t rflags = (uint64_t)uc->uc_mcontext.gregs[REG_EFL];
    if (rflags & 0x0100) {
        s_trap_fired = 1;
    }

    /* Clear Trap Flag in signal frame context to resume normal execution */
    uc->uc_mcontext.gregs[REG_EFL] &= ~0x0100;
}

int main(void) {
    printf("[*] Running Hardware CPU & SIMD Assembly Verification Test Suite...\n");

    /* 1. Test fast_u64_to_hex */
    printf("[*] Testing NASM fast_u64_to_hex()...\n");
    char hex_buf[32];
    memset(hex_buf, 0, sizeof(hex_buf));

    fast_u64_to_hex(0xdeadbeef12345678ULL, hex_buf);
    assert(strcmp(hex_buf, "deadbeef12345678") == 0);

    fast_u64_to_hex(0x0ULL, hex_buf);
    assert(strcmp(hex_buf, "0000000000000000") == 0);

    fast_u64_to_hex(0xffffffffffffffffULL, hex_buf);
    assert(strcmp(hex_buf, "ffffffffffffffff") == 0);

    fast_u64_to_hex_prefixed(0xcafebebe00001111ULL, hex_buf);
    assert(strcmp(hex_buf, "0xcafebebe00001111") == 0);
    printf("[+] NASM fast_u64_to_hex() passed.\n");

    /* 2. Test AVX2 SIMD ELF Magic Scanner */
    printf("[*] Testing NASM AVX2 SIMD ELF Magic Scanner...\n");
    uint8_t buffer[256];
    memset(buffer, 0xaa, sizeof(buffer));

    assert(avx2_scan_elf_magic(buffer, sizeof(buffer)) == 0);

    /* Inject ELF magic at offset 47 */
    buffer[47] = 0x7f;
    buffer[48] = 'E';
    buffer[49] = 'L';
    buffer[50] = 'F';
    assert(avx2_scan_elf_magic(buffer, sizeof(buffer)) == 1);

    /* Test boundary at start */
    memset(buffer, 0x55, sizeof(buffer));
    buffer[0] = 0x7f; buffer[1] = 'E'; buffer[2] = 'L'; buffer[3] = 'F';
    assert(avx2_scan_elf_magic(buffer, sizeof(buffer)) == 1);

    /* Test boundary at end */
    memset(buffer, 0x55, sizeof(buffer));
    buffer[252] = 0x7f; buffer[253] = 'E'; buffer[254] = 'L'; buffer[255] = 'F';
    assert(avx2_scan_elf_magic(buffer, sizeof(buffer)) == 1);
    printf("[+] NASM AVX2 SIMD ELF scanner passed.\n");

    /* 3. Test AVX2 SIMD Shellcode Scanner */
    printf("[*] Testing NASM AVX2 SIMD Shellcode Scanner...\n");
    memset(buffer, 0x00, sizeof(buffer));
    assert(avx2_scan_shellcode(buffer, sizeof(buffer)) == 0);
    assert(avx2_scan_shellcode(buffer, 1) == 0);

    /* 3a. Test 0x0F, 0x05 (syscall) at various offsets */
    buffer[85] = 0x0f; buffer[86] = 0x05;
    assert(avx2_scan_shellcode(buffer, sizeof(buffer)) == 1);

    memset(buffer, 0x00, sizeof(buffer));
    buffer[0] = 0x0f; buffer[1] = 0x05;
    assert(avx2_scan_shellcode(buffer, sizeof(buffer)) == 1);

    memset(buffer, 0x00, sizeof(buffer));
    buffer[254] = 0x0f; buffer[255] = 0x05;
    assert(avx2_scan_shellcode(buffer, sizeof(buffer)) == 1);

    /* 3b. Test 0xCD, 0x80 (int 0x80) across SIMD & scalar regions */
    memset(buffer, 0x00, sizeof(buffer));
    buffer[10] = 0xcd; buffer[11] = 0x80; /* Inside SIMD 32-byte block */
    assert(avx2_scan_shellcode(buffer, sizeof(buffer)) == 1);

    memset(buffer, 0x00, sizeof(buffer));
    buffer[0] = 0xcd; buffer[1] = 0x80;
    assert(avx2_scan_shellcode(buffer, sizeof(buffer)) == 1);

    memset(buffer, 0x00, sizeof(buffer));
    buffer[120] = 0xcd; buffer[121] = 0x80;
    assert(avx2_scan_shellcode(buffer, sizeof(buffer)) == 1);

    memset(buffer, 0x00, sizeof(buffer));
    buffer[254] = 0xcd; buffer[255] = 0x80;
    assert(avx2_scan_shellcode(buffer, sizeof(buffer)) == 1);

    printf("[+] NASM AVX2 SIMD shellcode scanner passed (both 0x0F05 and 0xCD80 verified).\n");

    /* 4. Test RFLAGS Trap Flag (#DB) Manipulation */
    printf("[*] Testing NASM RFLAGS Trap Flag (#DB) single-step...\n");
    uint64_t rfl_initial = get_rflags();
    printf("[*] Initial RFLAGS: 0x%016lx (TF bit 8 = %ld)\n", rfl_initial, (rfl_initial >> 8) & 1);

    /* Verify clear_trap_flag() */
    clear_trap_flag();
    uint64_t rfl_cleared = get_rflags();
    assert(((rfl_cleared >> 8) & 1) == 0);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigtrap_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGTRAP, &sa, NULL);

    s_trap_fired = 0;
    set_trap_flag();

    /* Instruction immediately following set_trap_flag generates #DB / SIGTRAP */
    printf("[*] Hardware trap signal handled: s_trap_fired = %d\n", s_trap_fired);
    assert(s_trap_fired == 1);
    printf("[+] NASM hardware Trap Flag manipulation passed.\n");

    printf("\n[+] SUCCESS: All hardware CPU & SIMD assembly tests passed.\n");
    return 0;
}
