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
; ------------------------------------------------------------------------------
avx2_scan_elf_magic:
    test rdi, rdi
    jz .not_found
    cmp rsi, 4
    jb .not_found

    mov r8d, 0x464c457f     ; 32-bit ELF magic "\x7fELF"
    cmp dword [rdi], r8d
    je .found

    mov eax, 0x7f
    vmovd xmm1, eax
    vpbroadcastb ymm1, xmm1

    mov rcx, rdi
    lea rdx, [rdi + rsi - 4]

.simd_loop:
    lea rax, [rcx + 32]
    cmp rax, rdx
    ja .scalar_loop

    vmovdqu ymm0, [rcx]
    vpcmpeqb ymm2, ymm0, ymm1
    vpmovmskb eax, ymm2
    test eax, eax
    jz .simd_advance

.simd_check_bits:
    bsf r9d, eax
    lea r10, [rcx + r9]
    cmp r10, rdx
    ja .simd_advance
    cmp dword [r10], r8d
    je .found_simd

    blsr eax, eax
    jnz .simd_check_bits

.simd_advance:
    add rcx, 29
    jmp .simd_loop

.scalar_loop:
    cmp rcx, rdx
    ja .not_found
    cmp dword [rcx], r8d
    je .found
    inc rcx
    jmp .scalar_loop

.found_simd:
.found:
    vzeroupper
    mov eax, 1
    ret

.not_found:
    vzeroupper
    xor eax, eax
    ret

; ------------------------------------------------------------------------------
; int avx2_scan_shellcode(const void *buf, size_t len)
; ------------------------------------------------------------------------------
avx2_scan_shellcode:
    test rdi, rdi
    jz .sc_not_found
    cmp rsi, 2
    jb .sc_not_found

    mov eax, 0x0f
    vmovd xmm1, eax
    vpbroadcastb ymm1, xmm1

    mov eax, 0xcd
    vmovd xmm3, eax
    vpbroadcastb ymm3, xmm3

    mov rcx, rdi
    lea rdx, [rdi + rsi - 2]

.sc_simd_loop:
    lea rax, [rcx + 32]
    cmp rax, rdx
    ja .sc_scalar_loop

    vmovdqu ymm0, [rcx]
    vpcmpeqb ymm2, ymm0, ymm1
    vpmovmskb eax, ymm2
    test eax, eax
    jnz .sc_check_syscall_bits

.sc_after_syscall:
    vpcmpeqb ymm4, ymm0, ymm3
    vpmovmskb eax, ymm4
    test eax, eax
    jnz .sc_check_int80_bits

.sc_simd_advance:
    add rcx, 31
    jmp .sc_simd_loop

.sc_check_syscall_bits:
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
    cmp rcx, rdx
    ja .sc_not_found
    cmp word [rcx], 0x050f
    je .sc_found
    cmp word [rcx], 0x80cd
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
; Detects >= 16 consecutive 0x90 (NOP) bytes at 32 bytes/cycle.
; rdi = buf, rsi = len
; ------------------------------------------------------------------------------
avx2_scan_nop_sled:
    test rdi, rdi
    jz .nop_not_found
    cmp rsi, 16
    jb .nop_not_found

    mov eax, 0x90
    vmovd xmm1, eax
    vpbroadcastb ymm1, xmm1

    xor r8d, r8d            ; running consecutive 0x90 counter
    mov rcx, rdi
    lea rdx, [rdi + rsi]

.nop_simd_loop:
    lea rax, [rcx + 32]
    cmp rax, rdx
    ja .nop_scalar_loop

    vmovdqu ymm0, [rcx]
    vpcmpeqb ymm2, ymm0, ymm1
    vpmovmskb eax, ymm2
    test eax, eax
    jnz .nop_has_bits

    ; Fast skip: zero 0x90 bytes in entire 32-byte chunk
    xor r8d, r8d
    add rcx, 32
    jmp .nop_simd_loop

.nop_has_bits:
    cmp eax, 0xffffffff
    je .nop_found           ; 32 consecutive 0x90 bytes -> instant hit

    ; Count consecutive 0x90 bytes across this 32-byte chunk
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
; 4-way independent unrolled histogram + AVX2 vpaddd merge (breaks store-to-load stalls)
; rdi = data, rsi = len, rdx = out_freq
; ------------------------------------------------------------------------------
avx2_byte_histogram:
    test rdi, rdi
    jz .hist_ret
    test rdx, rdx
    jz .hist_ret
    test rsi, rsi
    jz .hist_zero_out

    push rbp
    mov rbp, rsp
    sub rsp, 4128
    and rsp, -32            ; 32-byte aligned 4 * 1024 = 4096 byte scratch

    ; Zero 4096-byte scratch via AVX2
    vpxor ymm0, ymm0, ymm0
    xor rcx, rcx
.hist_clear:
    vmovdqa [rsp + rcx], ymm0
    add rcx, 32
    cmp rcx, 4096
    jb .hist_clear

    ; 4-way unrolled scalar accumulation into 4 disjoint tables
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
    test rsi, rsi
    jz .hist_merge
.hist_tail_loop:
    movzx eax, byte [rdi]
    inc dword [rsp + rax*4]
    inc rdi
    dec rsi
    jnz .hist_tail_loop

.hist_merge:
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
