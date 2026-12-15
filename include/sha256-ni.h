#ifndef SYSTRAP_SHA256_NI_H
#define SYSTRAP_SHA256_NI_H

#include <stddef.h>
#include <stdint.h>

/*
 * Hardware-accelerated SHA-256 using the Intel SHA Extensions (SHA-NI).
 *
 * systrap_sha256_hw() is a drop-in replacement for systrap_sha256() that uses
 * the SHA-NI instruction path when the CPU supports it, and otherwise falls
 * back to the portable C implementation in src/sha256.c. The digest is always
 * bit-for-bit identical to systrap_sha256().
 */

/*
 * Core block transform (implemented in asm/sha256-ni.asm, SHA-NI). Processes
 * `nblocks` consecutive 64-byte blocks from `data`, updating the eight-word
 * `state` in place. The state is in native uint32_t order {A,B,C,D,E,F,G,H}.
 * Requires a CPU with the SHA extensions; call systrap_sha256_hw_available()
 * first.
 */
void systrap_sha256_ni_transform(uint32_t state[8], const uint8_t *data,
                                 size_t nblocks);

/*
 * Returns non-zero if this CPU supports the SHA extensions (SHA-NI), zero
 * otherwise. The result is detected via CPUID once and cached.
 */
int systrap_sha256_hw_available(void);

/*
 * One-shot SHA-256: hash `len` bytes of `data` into `out` (32 bytes). Uses the
 * SHA-NI path when available, otherwise defers to systrap_sha256(). The output
 * is identical either way.
 */
void systrap_sha256_hw(const uint8_t *data, size_t len, uint8_t out[32]);

#endif /* SYSTRAP_SHA256_NI_H */
