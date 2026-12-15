; ============================================================================
; sha256-ni.asm — hardware-accelerated SHA-256 block transform using the
; Intel SHA Extensions (SHA-NI): sha256rnds2 / sha256msg1 / sha256msg2.
;
;   void systrap_sha256_ni_transform(uint32_t state[8],
;                                    const uint8_t *data,
;                                    size_t nblocks);
;
; System V AMD64 calling convention:
;   rdi = state   (uint32_t[8], updated in place)
;   rsi = data    (const uint8_t *, nblocks * 64 bytes)
;   rdx = nblocks (number of 64-byte blocks to process)
;
; Assemble with:  nasm -f elf64 sha256-ni.asm -o sha256-ni.o
;
; This routine follows Intel's canonical SHA-NI SHA-256 reference sequence
; (Intel SHA Extensions whitepaper / Intel 64 and IA-32 Architectures Software
; Developer's Manual; see also the public-domain intrinsics example by Jeffrey
; Walton). It is a straight NASM transcription of that intrinsics flow.
;
; ---------------------------------------------------------------------------
; State / register layout
; ---------------------------------------------------------------------------
; SHA-256 keeps eight 32-bit words A..H. The sha256rnds2 instruction consumes
; the state in two 128-bit halves with a specific word ordering:
;       STATE0 = { A, B, E, F }   (the "ABEF" layout)
;       STATE1 = { C, D, G, H }   (the "CDGH" layout)
; In memory state[] is stored { A,B,C,D,E,F,G,H } (native little-endian dwords),
; so on entry we shuffle it into ABEF/CDGH, and on exit we shuffle back.
;
; Message words must be byte-swapped from the big-endian input stream into the
; machine's little-endian dword form before the rounds; PSHUFB with BSWAP_MASK
; does that. The round constants K[0..63] are added to the scheduled message
; words with PADDD; message expansion uses sha256msg1 + palignr + sha256msg2.
;
; Register assignments inside the loop:
;   xmm0  MSG        (sha256rnds2 implicitly reads its round words from xmm0)
;   xmm1  STATE0     (ABEF)
;   xmm2  STATE1     (CDGH)
;   xmm3  MSG0       (message schedule words  0.. 3, rotating)
;   xmm4  MSG1       (                        4.. 7)
;   xmm5  MSG2       (                        8..11)
;   xmm6  MSG3       (                       12..15)
;   xmm7  TMP        (scratch for palignr)
;   xmm8  ABEF_SAVE  (block-entry STATE0, feed-forward add)
;   xmm9  CDGH_SAVE  (block-entry STATE1, feed-forward add)
;   xmm10 BSWAP_MASK (PSHUFB mask, big-endian message load)
; All xmm registers are caller-saved under SysV, so no spill is required.
; ============================================================================

default rel

section .text
global systrap_sha256_ni_transform

systrap_sha256_ni_transform:
        ; If there are 0 blocks to hash, return immediately.
        test    rdx, rdx
        jz      .done

        ; --- Block 1: Load 8 SHA-256 state words (A..H) and reorder for Intel SHA-NI ---
        ; Intel's sha256rnds2 instruction expects xmm1 = {A,B,E,F} and xmm2 = {C,D,G,H}.
        movdqu  xmm7, [rdi]             ; Load state[0..3]
        movdqu  xmm2, [rdi + 16]        ; Load state[4..7]

        pshufd  xmm7, xmm7, 0xB1
        pshufd  xmm2, xmm2, 0x1B
        movdqa  xmm1, xmm7
        palignr xmm1, xmm2, 8           ; xmm1 = ABEF
        pblendw xmm2, xmm7, 0xF0        ; xmm2 = CDGH

        movdqa  xmm10, [BSWAP_MASK]     ; Mask to flip big-endian file bytes to little-endian

.loop:
        ; --- Block 2: Save current state before running the 64 SHA-256 rounds ---
        movdqa  xmm8, xmm1              ; Save ABEF for feed-forward addition at end
        movdqa  xmm9, xmm2              ; Save CDGH for feed-forward addition at end

        ; --- Block 3: Rounds 0..15 (load 64-byte block, byte-swap, add K256, run sha256rnds2) ---
        ; Each sha256rnds2 runs 2 SHA-256 rounds in hardware at once.
        movdqu  xmm0, [rsi]
        pshufb  xmm0, xmm10
        movdqa  xmm3, xmm0              ; MSG0
        paddd   xmm0, [K256 + 0*16]
        sha256rnds2 xmm2, xmm1
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2

        ; ---- Rounds 4-7 ----
        movdqu  xmm0, [rsi + 16]
        pshufb  xmm0, xmm10
        movdqa  xmm4, xmm0              ; MSG1
        paddd   xmm0, [K256 + 1*16]
        sha256rnds2 xmm2, xmm1
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm3, xmm4

        ; ---- Rounds 8-11 ----
        movdqu  xmm0, [rsi + 32]
        pshufb  xmm0, xmm10
        movdqa  xmm5, xmm0              ; MSG2
        paddd   xmm0, [K256 + 2*16]
        sha256rnds2 xmm2, xmm1
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm4, xmm5

        ; ---- Rounds 12-15 ----
        movdqu  xmm0, [rsi + 48]
        pshufb  xmm0, xmm10
        movdqa  xmm6, xmm0              ; MSG3
        paddd   xmm0, [K256 + 3*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm6
        palignr xmm7, xmm5, 4
        paddd   xmm3, xmm7
        sha256msg2 xmm3, xmm6
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm5, xmm6

        ; ---- Rounds 16-19 ----
        movdqa  xmm0, xmm3
        paddd   xmm0, [K256 + 4*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm3
        palignr xmm7, xmm6, 4
        paddd   xmm4, xmm7
        sha256msg2 xmm4, xmm3
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm6, xmm3

        ; ---- Rounds 20-23 ----
        movdqa  xmm0, xmm4
        paddd   xmm0, [K256 + 5*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm4
        palignr xmm7, xmm3, 4
        paddd   xmm5, xmm7
        sha256msg2 xmm5, xmm4
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm3, xmm4

        ; ---- Rounds 24-27 ----
        movdqa  xmm0, xmm5
        paddd   xmm0, [K256 + 6*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm5
        palignr xmm7, xmm4, 4
        paddd   xmm6, xmm7
        sha256msg2 xmm6, xmm5
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm4, xmm5

        ; ---- Rounds 28-31 ----
        movdqa  xmm0, xmm6
        paddd   xmm0, [K256 + 7*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm6
        palignr xmm7, xmm5, 4
        paddd   xmm3, xmm7
        sha256msg2 xmm3, xmm6
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm5, xmm6

        ; ---- Rounds 32-35 ----
        movdqa  xmm0, xmm3
        paddd   xmm0, [K256 + 8*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm3
        palignr xmm7, xmm6, 4
        paddd   xmm4, xmm7
        sha256msg2 xmm4, xmm3
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm6, xmm3

        ; ---- Rounds 36-39 ----
        movdqa  xmm0, xmm4
        paddd   xmm0, [K256 + 9*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm4
        palignr xmm7, xmm3, 4
        paddd   xmm5, xmm7
        sha256msg2 xmm5, xmm4
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm3, xmm4

        ; ---- Rounds 40-43 ----
        movdqa  xmm0, xmm5
        paddd   xmm0, [K256 + 10*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm5
        palignr xmm7, xmm4, 4
        paddd   xmm6, xmm7
        sha256msg2 xmm6, xmm5
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm4, xmm5

        ; ---- Rounds 44-47 ----
        movdqa  xmm0, xmm6
        paddd   xmm0, [K256 + 11*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm6
        palignr xmm7, xmm5, 4
        paddd   xmm3, xmm7
        sha256msg2 xmm3, xmm6
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm5, xmm6

        ; ---- Rounds 48-51 ----
        movdqa  xmm0, xmm3
        paddd   xmm0, [K256 + 12*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm3
        palignr xmm7, xmm6, 4
        paddd   xmm4, xmm7
        sha256msg2 xmm4, xmm3
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2
        sha256msg1 xmm6, xmm3

        ; ---- Rounds 52-55 ----
        movdqa  xmm0, xmm4
        paddd   xmm0, [K256 + 13*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm4
        palignr xmm7, xmm3, 4
        paddd   xmm5, xmm7
        sha256msg2 xmm5, xmm4
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2

        ; ---- Rounds 56-59 ----
        movdqa  xmm0, xmm5
        paddd   xmm0, [K256 + 14*16]
        sha256rnds2 xmm2, xmm1
        movdqa  xmm7, xmm5
        palignr xmm7, xmm4, 4
        paddd   xmm6, xmm7
        sha256msg2 xmm6, xmm5
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2

        ; ---- Rounds 60-63 ----
        movdqa  xmm0, xmm6
        paddd   xmm0, [K256 + 15*16]
        sha256rnds2 xmm2, xmm1
        pshufd  xmm0, xmm0, 0x0E
        sha256rnds2 xmm1, xmm2

        ; --- Block 4: Feed-forward (add saved entry state back) and loop to next 64-byte block ---
        paddd   xmm1, xmm8
        paddd   xmm2, xmm9

        add     rsi, 64                 ; Advance data pointer to next 64-byte block
        dec     rdx                     ; Decrement remaining block count
        jnz     .loop

        ; --- Block 5: Reorder ABEF / CDGH back to normal A..H order and store into state[8] ---
        pshufd  xmm7, xmm1, 0x1B
        pshufd  xmm2, xmm2, 0xB1
        movdqa  xmm1, xmm7
        pblendw xmm1, xmm2, 0xF0        ; state[0..3]
        palignr xmm2, xmm7, 8           ; state[4..7]
        movdqu  [rdi], xmm1
        movdqu  [rdi + 16], xmm2

.done:
        ret

; ----------------------------------------------------------------------------
section .rodata
align 16
; SHA-256 round constants K[0..63] (FIPS 180-4), laid out as native dwords.
; Each group of four is PADDD'd into the corresponding scheduled message words.
K256:
        dd 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
        dd 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
        dd 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
        dd 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
        dd 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
        dd 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
        dd 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
        dd 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
        dd 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
        dd 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
        dd 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
        dd 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
        dd 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
        dd 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
        dd 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
        dd 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

align 16
; Byte-shuffle mask that converts each big-endian 32-bit message word in a
; 16-byte load into the machine's little-endian dword order for the rounds.
BSWAP_MASK:
        db 0x03, 0x02, 0x01, 0x00, 0x07, 0x06, 0x05, 0x04
        db 0x0b, 0x0a, 0x09, 0x08, 0x0f, 0x0e, 0x0d, 0x0c

; Mark the stack as non-executable.
section .note.GNU-stack noalloc noexec nowrite progbits
