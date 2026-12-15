; ==============================================================================
; SysTrap: High-Speed Register & SIMD Vector ASCII Hex Formatter
; Formats 64-bit registers and arbitrary digest buffers (e.g. SHA-256)
; without libc snprintf overhead using SSSE3/AVX2 pshufb nibble lookup.
; Architecture: x86-64 System V ABI
; ==============================================================================

default rel
section .data
align 16
hex_table:
    db "0123456789abcdef"
align 16
mask_0f:
    times 16 db 0x0f

section .text

global fast_u64_to_hex
global fast_u64_to_hex_prefixed
global avx2_bytes_to_hex

; ------------------------------------------------------------------------------
; void fast_u64_to_hex(uint64_t val, char *out_16chars)
; ------------------------------------------------------------------------------
fast_u64_to_hex:
    test rsi, rsi
    jz .done

    lea rdx, [hex_table]
    mov rcx, 16

.loop:
    dec rcx
    mov rax, rdi
    and rax, 0x0F
    mov al, byte [rdx + rax]
    mov byte [rsi + rcx], al
    shr rdi, 4
    test rcx, rcx
    jnz .loop

    mov byte [rsi + 16], 0
.done:
    ret

; ------------------------------------------------------------------------------
; void fast_u64_to_hex_prefixed(uint64_t val, char *out_19chars)
; ------------------------------------------------------------------------------
fast_u64_to_hex_prefixed:
    test rsi, rsi
    jz .p_done

    mov word [rsi], 0x7830
    lea rdx, [hex_table]
    mov rcx, 16

.p_loop:
    dec rcx
    mov rax, rdi
    and rax, 0x0F
    mov al, byte [rdx + rax]
    mov byte [rsi + 2 + rcx], al
    shr rdi, 4
    test rcx, rcx
    jnz .p_loop

    mov byte [rsi + 18], 0
.p_done:
    ret

; ------------------------------------------------------------------------------
; void avx2_bytes_to_hex(const uint8_t *in, size_t len, char *out)
; Encodes len raw bytes into 2*len lowercase ASCII hex chars + NUL terminator.
; rdi = in, rsi = len, rdx = out
; ------------------------------------------------------------------------------
avx2_bytes_to_hex:
    test rdi, rdi
    jz .b2h_ret
    test rdx, rdx
    jz .b2h_ret

    movdqa xmm5, [hex_table]
    movdqa xmm6, [mask_0f]

    cmp rsi, 16
    jb .b2h_scalar

.b2h_simd_loop:
    movdqu xmm0, [rdi]

    movdqa xmm1, xmm0
    pand xmm1, xmm6         ; low nibbles [0..15]

    movdqa xmm2, xmm0
    psrlw xmm2, 4
    pand xmm2, xmm6         ; high nibbles [0..15]

    movdqa xmm3, xmm5
    pshufb xmm3, xmm2       ; high nibble ASCII

    movdqa xmm4, xmm5
    pshufb xmm4, xmm1       ; low nibble ASCII

    movdqa xmm0, xmm3
    punpcklbw xmm0, xmm4    ; interleaved bytes 0..7 -> 16 ASCII chars
    punpckhbw xmm3, xmm4    ; interleaved bytes 8..15 -> 16 ASCII chars

    movdqu [rdx], xmm0
    movdqu [rdx + 16], xmm3

    add rdi, 16
    add rdx, 32
    sub rsi, 16
    cmp rsi, 16
    jae .b2h_simd_loop

.b2h_scalar:
    test rsi, rsi
    jz .b2h_nul
    lea r8, [hex_table]
.b2h_sc_loop:
    movzx eax, byte [rdi]
    mov r9d, eax
    shr r9d, 4
    and eax, 0x0f
    mov cl, byte [r8 + r9]
    mov byte [rdx], cl
    mov cl, byte [r8 + rax]
    mov byte [rdx + 1], cl
    inc rdi
    add rdx, 2
    dec rsi
    jnz .b2h_sc_loop

.b2h_nul:
    mov byte [rdx], 0
.b2h_ret:
    ret
