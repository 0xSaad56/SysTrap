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
; Converts a 64-bit number (rdi) into 16 lowercase hex characters in out (rsi).
; ------------------------------------------------------------------------------
fast_u64_to_hex:
    ; Safety check: if output pointer is NULL, return.
    test rsi, rsi
    jz .done

    ; Load lookup table address and set loop counter to 16 hex digits.
    lea rdx, [hex_table]
    mov rcx, 16

.loop:
    ; We extract the lowest 4 bits first, so we write backward from index 15 to 0.
    dec rcx
    mov rax, rdi
    and rax, 0x0F                   ; Keep only the bottom 4 bits (0..15)
    mov al, byte [rdx + rax]        ; Look up the ASCII letter in hex_table
    mov byte [rsi + rcx], al        ; Write that letter into out[rcx]
    shr rdi, 4                      ; Shift right by 4 bits to move to next digit
    test rcx, rcx                   ; Check if all 16 digits are done
    jnz .loop

    ; Add '\0' string terminator at the end (out[16] = 0).
    mov byte [rsi + 16], 0
.done:
    ret

; ------------------------------------------------------------------------------
; void fast_u64_to_hex_prefixed(uint64_t val, char *out_19chars)
; Same as fast_u64_to_hex, but writes "0x" at the start (e.g. "0x0000...").
; ------------------------------------------------------------------------------
fast_u64_to_hex_prefixed:
    test rsi, rsi
    jz .p_done

    ; Write "0x" at the start (0x7830 in little-endian = '0' followed by 'x').
    mov word [rsi], 0x7830
    lea rdx, [hex_table]
    mov rcx, 16

.p_loop:
    dec rcx
    mov rax, rdi
    and rax, 0x0F
    mov al, byte [rdx + rax]
    mov byte [rsi + 2 + rcx], al    ; Offset +2 skips past the "0x" prefix
    shr rdi, 4
    test rcx, rcx
    jnz .p_loop

    mov byte [rsi + 18], 0          ; Null-terminate at index 18 ("0x" + 16 chars)
.p_done:
    ret

; ------------------------------------------------------------------------------
; void avx2_bytes_to_hex(const uint8_t *in, size_t len, char *out)
; Converts raw bytes (e.g. 32-byte SHA-256) into hex text, 16 bytes at a time.
; rdi = input bytes, rsi = byte count, rdx = output string buffer
; ------------------------------------------------------------------------------
avx2_bytes_to_hex:
    ; Safety check: quit if input or output pointer is NULL.
    test rdi, rdi
    jz .b2h_ret
    test rdx, rdx
    jz .b2h_ret

    ; Load "0123456789abcdef" into xmm5 and 0x0f mask into xmm6 for parallel lookup.
    movdqa xmm5, [hex_table]
    movdqa xmm6, [mask_0f]

    ; If fewer than 16 bytes, skip SIMD and go straight to 1-by-1 scalar loop.
    cmp rsi, 16
    jb .b2h_scalar

.b2h_simd_loop:
    ; --- Block 1: Load 16 raw bytes and split each byte into high & low 4 bits ---
    movdqu xmm0, [rdi]

    movdqa xmm1, xmm0
    pand xmm1, xmm6         ; xmm1 = low 4 bits (0..15) of all 16 bytes

    movdqa xmm2, xmm0
    psrlw xmm2, 4           ; Shift right by 4 bits
    pand xmm2, xmm6         ; xmm2 = high 4 bits (0..15) of all 16 bytes

    ; --- Block 2: Parallel 16-way table lookup using pshufb ---
    ; pshufb uses each 0..15 value as an index into xmm5 ("0123456789abcdef").
    movdqa xmm3, xmm5
    pshufb xmm3, xmm2       ; xmm3 = 16 ASCII chars for high nibbles

    movdqa xmm4, xmm5
    pshufb xmm4, xmm1       ; xmm4 = 16 ASCII chars for low nibbles

    ; --- Block 3: Interleave high & low chars in order and write 32 chars ---
    movdqa xmm0, xmm3
    punpcklbw xmm0, xmm4    ; First 8 bytes -> 16 interleaved ASCII hex chars
    punpckhbw xmm3, xmm4    ; Next 8 bytes  -> 16 interleaved ASCII hex chars

    movdqu [rdx], xmm0      ; Store first 16 chars
    movdqu [rdx + 16], xmm3 ; Store next 16 chars

    ; Advance input by 16 bytes, output by 32 chars, and repeat while >= 16 left.
    add rdi, 16
    add rdx, 32
    sub rsi, 16
    cmp rsi, 16
    jae .b2h_simd_loop

.b2h_scalar:
    ; --- Block 4: Finish any remaining bytes (< 16) one byte at a time ---
    test rsi, rsi
    jz .b2h_nul
    lea r8, [hex_table]
.b2h_sc_loop:
    movzx eax, byte [rdi]
    mov r9d, eax
    shr r9d, 4              ; High 4 bits
    and eax, 0x0f           ; Low 4 bits
    mov cl, byte [r8 + r9]
    mov byte [rdx], cl      ; Write high hex char
    mov cl, byte [r8 + rax]
    mov byte [rdx + 1], cl  ; Write low hex char
    inc rdi
    add rdx, 2
    dec rsi
    jnz .b2h_sc_loop

.b2h_nul:
    ; Null-terminate the final hex string.
    mov byte [rdx], 0
.b2h_ret:
    ret
