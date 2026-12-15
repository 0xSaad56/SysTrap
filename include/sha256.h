#ifndef SYSTRAP_SHA256_H
#define SYSTRAP_SHA256_H

#include <stddef.h>
#include <stdint.h>

/*
 * Minimal, self-contained SHA-256 (FIPS 180-4).
 * Public-domain style implementation vendored to remove the libcrypto/OpenSSL
 * link dependency. Not constant-time; used only for forensic payload hashing.
 */

#define SYSTRAP_SHA256_DIGEST_LEN 32

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buffer[64];
    uint32_t buflen;
} systrap_sha256_ctx;

void systrap_sha256_init(systrap_sha256_ctx *ctx);
void systrap_sha256_update(systrap_sha256_ctx *ctx, const uint8_t *data, size_t len);
void systrap_sha256_final(systrap_sha256_ctx *ctx, uint8_t out[SYSTRAP_SHA256_DIGEST_LEN]);

/* One-shot helper: hash `len` bytes of `data` into `out` (32 bytes). */
void systrap_sha256(const uint8_t *data, size_t len, uint8_t out[SYSTRAP_SHA256_DIGEST_LEN]);

/* Hash a file on disk into a 64-character lowercase hex string + NUL */
int systrap_sha256_file(const char *path, char hex_out[65]);

#endif /* SYSTRAP_SHA256_H */
