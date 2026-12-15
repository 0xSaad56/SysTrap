; ==============================================================================
; SysTrap: Fast AVX2 Memory Scanner & SIMD Vector Primitives
; Architecture: x86-64 System V ABI
; Functions:
;   - avx2_scan_elf_magic   : 256-bit SIMD "\x7fELF" detector
;   - avx2_scan_shellcode   : 256-bit SIMD syscall/int80 opcode scanner
;   - avx2_scan_nop_sled    : 256-bit SIMD >=16-byte 0x90 NOP sled detector
;   - avx2_memmem           : 256-bit SIMD dual-anchor binary substring search
;   - avx2_byte_histogram   : 4-way unrolled + AVX2 vpaddd 256-bin histogram
; ==============================================================================

default rel
section .text

global avx2_scan_elf_magic
global avx2_scan_shellcode
global avx2_scan_nop_sled
global avx2_memmem
global avx2_byte_histogram

; ------------------------------------------------------------------------------
; int avx2_scan_elf_magic(const void *buf, size_t len)
; Scans a memory buffer (rdi = buf, rsi = len) for "\x7fELF" (hidden Linux binary).
; Returns 1 in eax if found, 0 if not found.
; ------------------------------------------------------------------------------
avx2_scan_elf_magic:
    ; Safety check: quit if pointer is NULL or buffer is shorter than 4 bytes.
    test rdi, rdi
    jz .not_found
    cmp rsi, 4
    jb .not_found

    ; Quick check: if the very first 4 bytes are "\x7fELF" (0x464c457f), return 1 now.
    mov r8d, 0x464c457f     ; 32-bit ELF magic "\x7fELF" (little-endian)
    cmp dword [rdi], r8d
    je .found

    ; Fill all 32 lanes of ymm1 with the first magic byte (0x7f).
    mov eax, 0x7f
    vmovd xmm1, eax
    vpbroadcastb ymm1, xmm1

    mov rcx, rdi            ; rcx = current scan cursor
    lea rdx, [rdi + rsi - 4]; rdx = last valid 4-byte start address

.simd_loop:
    ; If fewer than 32 bytes remain, switch to the 1-by-1 scalar cleanup loop.
    lea rax, [rcx + 32]
    cmp rax, rdx
    ja .scalar_loop

    ; Load 32 bytes at once, compare all 32 against 0x7f, and pack results into eax.
    vmovdqu ymm0, [rcx]
    vpcmpeqb ymm2, ymm0, ymm1
    vpmovmskb eax, ymm2     ; Each bit i in eax is 1 if byte i == 0x7f
    test eax, eax
    jz .simd_advance        ; If eax == 0, none of the 32 bytes is 0x7f -> skip!

.simd_check_bits:
    ; At least one 0x7f was found! Find its slot (0..31) and check all 4 bytes.
    bsf r9d, eax            ; Bit Scan Forward: r9d = index of lowest 1 bit
    lea r10, [rcx + r9]
    cmp r10, rdx
    ja .simd_advance
    cmp dword [r10], r8d    ; Do all 4 bytes at [r10] equal "\x7fELF"?
    je .found_simd

    blsr eax, eax           ; Clear that checked bit and loop if more 0x7f exist
    jnz .simd_check_bits

.simd_advance:
    ; Advance by 29 (not 32) so a 4-byte "\x7fELF" split across chunks isn't missed.
    add rcx, 29
    jmp .simd_loop

.scalar_loop:
    ; Check any remaining tail bytes (< 32) one byte at a time.
    cmp rcx, rdx
    ja .not_found
    cmp dword [rcx], r8d
    je .found
    inc rcx
    jmp .scalar_loop

.found_simd:
.found:
    ; Clear upper YMM bits before returning to avoid SSE/AVX transition penalties.
    vzeroupper
    mov eax, 1
    ret

.not_found:
    vzeroupper
    xor eax, eax
    ret

; ------------------------------------------------------------------------------
; int avx2_scan_shellcode(const void *buf, size_t len)
; Scans memory 32 bytes at a time for raw x86 syscall opcodes:
;   0x0F 0x05 (64-bit syscall) or 0xCD 0x80 (legacy int 0x80).
; Returns 1 if found, 0 if not found.
; ------------------------------------------------------------------------------
avx2_scan_shellcode:
    ; Safety check: quit if NULL or shorter than 2 bytes.
    test rdi, rdi
    jz .sc_not_found
    cmp rsi, 2
    jb .sc_not_found

    ; Fill ymm1 with 0x0f (1st byte of syscall) and ymm3 with 0xcd (1st byte of int 0x80).
    mov eax, 0x0f
    vmovd xmm1, eax
    vpbroadcastb ymm1, xmm1

    mov eax, 0xcd
    vmovd xmm3, eax
    vpbroadcastb ymm3, xmm3

    mov rcx, rdi
    lea rdx, [rdi + rsi - 2]

.sc_simd_loop:
    ; If fewer than 32 bytes left, finish in .sc_scalar_loop.
    lea rax, [rcx + 32]
    cmp rax, rdx
    ja .sc_scalar_loop

    ; Load 32 bytes once and check for 0x0f bytes first.
    vmovdqu ymm0, [rcx]
    vpcmpeqb ymm2, ymm0, ymm1
    vpmovmskb eax, ymm2
    test eax, eax
    jnz .sc_check_syscall_bits

.sc_after_syscall:
    ; Reuse the same 32 bytes in ymm0 to check for 0xcd bytes.
    vpcmpeqb ymm4, ymm0, ymm3
    vpmovmskb eax, ymm4
    test eax, eax
    jnz .sc_check_int80_bits

.sc_simd_advance:
    ; Advance by 31 so a 2-byte opcode on a chunk boundary isn't skipped.
    add rcx, 31
    jmp .sc_simd_loop

.sc_check_syscall_bits:
    ; For each 0x0f found, verify if the very next byte is 0x05 (syscall).
    bsf r9d, eax
    lea r10, [rcx + r9]
    cmp r10, rdx
    ja .sc_after_syscall
    cmp byte [r10 + 1], 0x05
    je .sc_found_simd

    blsr eax, eax
    jnz .sc_check_syscall_bits
    jmp .sc_after_syscall

.sc_check_int80_bits:
    ; For each 0xcd found, verify if the very next byte is 0x80 (int 0x80).
    bsf r9d, eax
    lea r10, [rcx + r9]
    cmp r10, rdx
    ja .sc_simd_advance
    cmp byte [r10 + 1], 0x80
    je .sc_found_simd

    blsr eax, eax
    jnz .sc_check_int80_bits
    jmp .sc_simd_advance

.sc_scalar_loop:
    ; Check leftover tail bytes (< 32) one byte at a time.
    cmp rcx, rdx
    ja .sc_not_found
    cmp word [rcx], 0x050f          ; 0x0f 0x05 in little-endian
    je .sc_found
    cmp word [rcx], 0x80cd          ; 0xcd 0x80 in little-endian
    je .sc_found
    inc rcx
    jmp .sc_scalar_loop

.sc_found_simd:
.sc_found:
    vzeroupper
    mov eax, 1
    ret

.sc_not_found:
    vzeroupper
    xor eax, eax
    ret

; ------------------------------------------------------------------------------
; int avx2_scan_nop_sled(const void *buf, size_t len)
; Detects >= 16 consecutive 0x90 (NOP = "No Operation") bytes in memory.
; Attackers put NOP sleds as a landing pad before shellcode.
; rdi = buf, rsi = len. Returns 1 if found, 0 if not.
; ------------------------------------------------------------------------------
avx2_scan_nop_sled:
    ; Safety check: quit if NULL or buffer is shorter than 16 bytes.
    test rdi, rdi
    jz .nop_not_found
    cmp rsi, 16
    jb .nop_not_found

    ; Fill all 32 lanes of ymm1 with 0x90 (NOP opcode).
    mov eax, 0x90
    vmovd xmm1, eax
    vpbroadcastb ymm1, xmm1

    xor r8d, r8d            ; r8d = running streak of consecutive 0x90 bytes
    mov rcx, rdi
    lea rdx, [rdi + rsi]

.nop_simd_loop:
    lea rax, [rcx + 32]
    cmp rax, rdx
    ja .nop_scalar_loop

    ; Compare 32 bytes at once against 0x90.
    vmovdqu ymm0, [rcx]
    vpcmpeqb ymm2, ymm0, ymm1
    vpmovmskb eax, ymm2
    test eax, eax
    jnz .nop_has_bits

    ; Fast skip: if no 0x90 exists in this 32-byte block, reset streak to 0.
    xor r8d, r8d
    add rcx, 32
    jmp .nop_simd_loop

.nop_has_bits:
    ; If all 32 bits are 1 (0xffffffff), that's 32 NOPs in a row -> instant match!
    cmp eax, 0xffffffff
    je .nop_found

    ; Otherwise walk the 32 bits to see if consecutive 1s ever reach 16.
    mov r9d, 32
.nop_bit_loop:
    test eax, 1
    jz .nop_bit_zero
    inc r8d
    cmp r8d, 16
    jae .nop_found
    jmp .nop_bit_next
.nop_bit_zero:
    xor r8d, r8d
.nop_bit_next:
    shr eax, 1
    dec r9d
    jnz .nop_bit_loop

    add rcx, 32
    jmp .nop_simd_loop

.nop_scalar_loop:
    ; Check remaining tail bytes (< 32) one byte at a time.
    cmp rcx, rdx
    jae .nop_not_found
    cmp byte [rcx], 0x90
    jne .nop_scalar_reset
    inc r8d
    cmp r8d, 16
    jae .nop_found
    inc rcx
    jmp .nop_scalar_loop
.nop_scalar_reset:
    xor r8d, r8d
    inc rcx
    jmp .nop_scalar_loop

.nop_found:
    vzeroupper
    mov eax, 1
    ret

.nop_not_found:
    vzeroupper
    xor eax, eax
    ret

; ------------------------------------------------------------------------------
; const uint8_t *avx2_memmem(const void *hay, size_t hlen,
;                            const void *needle, size_t nlen)
; rdi = hay, rsi = hlen, rdx = needle, rcx = nlen
; Returns pointer into hay or NULL in rax.
; ------------------------------------------------------------------------------
avx2_memmem:
    test rdi, rdi
    jz .mm_null
    test rdx, rdx
    jz .mm_null
    test rcx, rcx
    jz .mm_null
    cmp rcx, rsi
    ja .mm_null

    ; Single-byte needle fast path
    cmp rcx, 1
    je .mm_single

    lea r9, [rcx - 1]       ; r9 = nlen - 1
    movzx eax, byte [rdx]
    vmovd xmm1, eax
    vpbroadcastb ymm1, xmm1 ; ymm1 = first byte

    movzx eax, byte [rdx + r9]
    vmovd xmm2, eax
    vpbroadcastb ymm2, xmm2 ; ymm2 = last byte

    ; r11 = last valid start pointer = hay + hlen - nlen
    mov r11, rdi
    add r11, rsi
    sub r11, rcx

    mov rcx, rdi            ; rcx = current cursor

.mm_simd_loop:
    lea rax, [rcx + 31]
    cmp rax, r11
    ja .mm_scalar_loop

    vmovdqu ymm3, [rcx]
    vpcmpeqb ymm3, ymm3, ymm1
    vmovdqu ymm4, [rcx + r9]
    vpcmpeqb ymm4, ymm4, ymm2
    vpand ymm3, ymm3, ymm4
    vpmovmskb eax, ymm3
    test eax, eax
    jz .mm_simd_next

.mm_check_bits:
    bsf r8d, eax
    ; Check inner bytes [1 .. r9-1] at candidate (rcx + r8) vs needle (rdx)
    mov r10, 1
.mm_inner_loop:
    cmp r10, r9
    jae .mm_match_simd
    mov al, byte [rcx + r8]
    ; Reload bitmask? No, we haven't modified eax if we use a different reg for byte!
    ; Wait: al IS low byte of eax! Save eax or use another reg (rsi).
    ; Let's use sil (low byte of rsi, since hlen in rsi is no longer needed!)
    jmp .mm_inner_check_safe

.mm_inner_check_safe:
    push rax                ; save bitmask across inner verify
.mm_inner_cmp:
    cmp r10, r9
    jae .mm_match_pop
    mov sil, byte [rcx + r8] ; dummy? no, index r10!
    lea rax, [rcx + r8]
    mov sil, byte [rax + r10]
    cmp sil, byte [rdx + r10]
    jne .mm_inner_mismatch
    inc r10
    jmp .mm_inner_cmp

.mm_inner_mismatch:
    pop rax
    blsr eax, eax
    jnz .mm_check_bits

.mm_simd_next:
    add rcx, 32
    jmp .mm_simd_loop

.mm_match_pop:
    pop rax
.mm_match_simd:
    lea rax, [rcx + r8]
    vzeroupper
    ret

.mm_scalar_loop:
    cmp rcx, r11
    ja .mm_null
    mov al, byte [rdx]
    cmp byte [rcx], al
    jne .mm_scalar_next
    mov al, byte [rdx + r9]
    cmp byte [rcx + r9], al
    jne .mm_scalar_next

    mov r10, 1
.mm_sc_inner:
    cmp r10, r9
    jae .mm_match_scalar
    mov al, byte [rcx + r10]
    cmp al, byte [rdx + r10]
    jne .mm_scalar_next
    inc r10
    jmp .mm_sc_inner

.mm_scalar_next:
    inc rcx
    jmp .mm_scalar_loop

.mm_match_scalar:
    mov rax, rcx
    vzeroupper
    ret

.mm_single:
    movzx eax, byte [rdx]
    vmovd xmm1, eax
    vpbroadcastb ymm1, xmm1
    lea r11, [rdi + rsi]
    mov rcx, rdi
.mm_s1_loop:
    lea rax, [rcx + 32]
    cmp rax, r11
    ja .mm_s1_scalar
    vmovdqu ymm0, [rcx]
    vpcmpeqb ymm2, ymm0, ymm1
    vpmovmskb eax, ymm2
    test eax, eax
    jnz .mm_s1_hit
    add rcx, 32
    jmp .mm_s1_loop
.mm_s1_hit:
    bsf r8d, eax
    lea rax, [rcx + r8]
    vzeroupper
    ret
.mm_s1_scalar:
    cmp rcx, r11
    jae .mm_null
    mov al, byte [rdx]
    cmp byte [rcx], al
    je .mm_match_scalar
    inc rcx
    jmp .mm_s1_scalar

.mm_null:
    vzeroupper
    xor eax, eax
    ret

; ------------------------------------------------------------------------------
; void avx2_byte_histogram(const uint8_t *data, size_t len, uint32_t out_freq[256])
; Counts how many times each byte value (0..255) appears in a buffer.
; Used by src/entropy.c to compute Shannon Entropy (to detect packed/encrypted code).
; rdi = data, rsi = len, rdx = out_freq (256 x 32-bit counters = 1024 bytes)
; ------------------------------------------------------------------------------
avx2_byte_histogram:
    ; Safety check: quit if NULL; if len == 0, just zero out_freq and return.
    test rdi, rdi
    jz .hist_ret
    test rdx, rdx
    jz .hist_ret
    test rsi, rsi
    jz .hist_zero_out

    ; Allocate 4 separate 256-entry tables on the stack (4 * 1024 = 4096 bytes),
    ; aligned to 32 bytes so AVX2 vmovdqa/vpaddd can merge them cleanly.
    push rbp
    mov rbp, rsp
    sub rsp, 4128
    and rsp, -32

    ; Clear all 4096 bytes of scratch memory to 0 using 32-byte AVX2 stores.
    vpxor ymm0, ymm0, ymm0
    xor rcx, rcx
.hist_clear:
    vmovdqa [rsp + rcx], ymm0
    add rcx, 32
    cmp rcx, 4096
    jb .hist_clear

    ; Process 4 bytes per loop into 4 separate tables so consecutive identical
    ; bytes don't stall the CPU pipeline waiting on the same memory address.
    cmp rsi, 4
    jb .hist_tail
.hist_loop4:
    movzx eax, byte [rdi]
    movzx r8d, byte [rdi + 1]
    movzx r9d, byte [rdi + 2]
    movzx r10d, byte [rdi + 3]
    inc dword [rsp + rax*4]
    inc dword [rsp + 1024 + r8*4]
    inc dword [rsp + 2048 + r9*4]
    inc dword [rsp + 3072 + r10*4]
    add rdi, 4
    sub rsi, 4
    cmp rsi, 4
    jae .hist_loop4

.hist_tail:
    ; Count any leftover 1..3 bytes into the first table.
    test rsi, rsi
    jz .hist_merge
.hist_tail_loop:
    movzx eax, byte [rdi]
    inc dword [rsp + rax*4]
    inc rdi
    dec rsi
    jnz .hist_tail_loop

.hist_merge:
    ; Add all 4 tables together, 8 uint32_t counters at a time, using AVX2 vpaddd
    ; and store the final totals into out_freq (rdx).
    xor rcx, rcx
.hist_merge_loop:
    vmovdqa ymm0, [rsp + rcx]
    vpaddd  ymm0, ymm0, [rsp + 1024 + rcx]
    vpaddd  ymm1, ymm0, [rsp + 2048 + rcx]
    vpaddd  ymm1, ymm1, [rsp + 3072 + rcx]
    vmovdqu [rdx + rcx], ymm1
    add rcx, 32
    cmp rcx, 1024
    jb .hist_merge_loop

    ; Clean up YMM state, restore stack pointer, and return.
    vzeroupper
    mov rsp, rbp
    pop rbp
    ret

.hist_zero_out:
    vpxor ymm0, ymm0, ymm0
    xor rcx, rcx
.hist_zloop:
    vmovdqu [rdx + rcx], ymm0
    add rcx, 32
    cmp rcx, 1024
    jb .hist_zloop
    vzeroupper
.hist_ret:
    ret
