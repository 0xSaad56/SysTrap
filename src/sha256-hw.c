/*
 * sha256_ni.c — SHA-NI accelerated one-shot SHA-256 with runtime detection and
 * a fall back to the portable C implementation (src/sha256.c).
 *
 * The padding and big-endian serialization below deliberately mirror
 * systrap_sha256_final() in src/sha256.c so the digest is bit-for-bit identical
 * to systrap_sha256() on every input.
 */
#include "sha256-ni.h"
#include "sha256.h"

#include <string.h>

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

/* SHA-256 initial hash values (FIPS 180-4, section 5.3.3). */
static const uint32_t SHA256_IV[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

int systrap_sha256_hw_available(void) {
    /* -1 = not yet probed, 0 = unavailable, 1 = available. */
    static int cached = -1;
    if (cached != -1)
        return cached;

    cached = 0;
#if defined(__x86_64__) || defined(__i386__)
    {
        unsigned int eax, ebx, ecx, edx;
        /* Need CPUID leaf 7 to exist before querying it. */
        if (__get_cpuid_max(0, NULL) >= 7) {
            eax = ebx = ecx = edx = 0;
            __cpuid_count(7, 0, eax, ebx, ecx, edx);
            /* Leaf 7, subleaf 0: EBX bit 29 = SHA extensions (SHA-NI). */
            if (ebx & (1u << 29))
                cached = 1;
        }
    }
#endif
    return cached;
}

void systrap_sha256_hw(const uint8_t *data, size_t len, uint8_t out[32]) {
    if (!systrap_sha256_hw_available()) {
        /* No SHA-NI: identical behaviour via the portable implementation. */
        systrap_sha256(data, len, out);
        return;
    }

    uint32_t state[8];
    memcpy(state, SHA256_IV, sizeof state);

    /* Process all complete 64-byte blocks with the SHA-NI transform. */
    size_t nblocks = len / 64;
    if (nblocks)
        systrap_sha256_ni_transform(state, data, nblocks);

    /* Build the final padded block(s), matching systrap_sha256_final(). */
    size_t rem = len - nblocks * 64;             /* bytes left over, 0..63 */
    const uint8_t *tail = data + nblocks * 64;
    uint64_t bitlen = (uint64_t)len * 8;

    uint8_t block[128];
    memcpy(block, tail, rem);
    block[rem] = 0x80;                            /* append the '1' bit */

    size_t padblocks;
    if (rem < 56) {
        memset(block + rem + 1, 0, 56 - (rem + 1));
        padblocks = 1;
    } else {
        memset(block + rem + 1, 0, 128 - (rem + 1));
        padblocks = 2;
    }

    /* 64-bit big-endian message bit length in the last 8 bytes. */
    uint8_t *lenpos = block + padblocks * 64 - 8;
    for (int j = 0; j < 8; j++)
        lenpos[j] = (uint8_t)(bitlen >> ((7 - j) * 8));

    systrap_sha256_ni_transform(state, block, padblocks);

    /* Serialize the state big-endian, exactly like systrap_sha256_final(). */
    for (int j = 0; j < 8; j++) {
        out[j * 4]     = (uint8_t)(state[j] >> 24);
        out[j * 4 + 1] = (uint8_t)(state[j] >> 16);
        out[j * 4 + 2] = (uint8_t)(state[j] >> 8);
        out[j * 4 + 3] = (uint8_t)(state[j]);
    }
}
