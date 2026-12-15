#include "capa.h"
#include "systrap.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* AES Rijndael forward S-box (first 16 bytes) */
static const uint8_t s_aes_sbox[16] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76
};

/* AES Inverse S-box (first 16 bytes) */
static const uint8_t s_aes_inv_sbox[16] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
    0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb
};

/* CRC-32 standard polynomial lookup table prefix */
static const uint8_t s_crc32_table[16] = {
    0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77,
    0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51, 0x09, 0x99
};

/* ROR13 API Hashes commonly used in shellcode loaders */
typedef struct {
    uint32_t hash;
    const char *api_name;
} ror13_entry_t;

static const ror13_entry_t s_ror13_hashes[] = {
    { 0x0726774c, "LoadLibraryA" },
    { 0x7802f749, "GetProcAddress" },
    { 0x0e8afe98, "VirtualAlloc" },
    { 0x160d6838, "VirtualProtect" },
    { 0xec0e4e8e, "ExitProcess" },
    { 0x2e68f5de, "CreateProcessA" },
    { 0x828e8c72, "WinExec" },
    { 0x382c0f97, "WSAStartup" },
    { 0x60e0ce50, "connect" }
};

/* MD5 State Initializers */
static const uint8_t s_md5_init[16] = {
    0x01, 0x23, 0x45, 0x67,  /* A = 0x67452301 */
    0x89, 0xab, 0xcd, 0xef,  /* B = 0xefcdab89 */
    0xfe, 0xdc, 0xba, 0x98,  /* C = 0x98badcfe */
    0x76, 0x54, 0x32, 0x10   /* D = 0x10325476 */
};

/* RC4 KSA identity sequence prefix */
static const uint8_t s_rc4_seq[8] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
};

static void add_hit(capa_report_t *rep, const char *cap, const char *cat, int sev) {
    if (rep->count >= MAX_CAPA_HITS) return;
    for (int i = 0; i < rep->count; i++) {
        if (strcmp(rep->hits[i].capability, cap) == 0) return; /* Deduplicate */
    }
    snprintf(rep->hits[rep->count].capability, sizeof(rep->hits[0].capability), "%s", cap);
    snprintf(rep->hits[rep->count].category, sizeof(rep->hits[0].category), "%s", cat);
    rep->hits[rep->count].severity = sev;
    rep->count++;
    if (sev > rep->max_severity) {
        rep->max_severity = sev;
    }
}

void capa_scan_buffer(const uint8_t *data, size_t len, capa_report_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!data || len < 4) return;

    /* 1. ELF executable header */
    if (len >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') {
        add_hit(out, "Embedded ELF Executable", "INJECTION", 3);
    }

    /* 2. Windows PE executable header */
    if (len >= 2 && data[0] == 'M' && data[1] == 'Z') {
        add_hit(out, "Embedded PE Executable", "INJECTION", 3);
    }

    /* 3. AVX2 SIMD search for cryptographic constants */
    if (len >= 16) {
        if (avx2_memmem(data, len, s_aes_sbox, 16))
            add_hit(out, "AES-128/256 Encryption S-Box", "CRYPTO", 3);
        if (avx2_memmem(data, len, s_aes_inv_sbox, 16))
            add_hit(out, "AES Decryption Inv S-Box", "CRYPTO", 3);
        if (avx2_memmem(data, len, s_crc32_table, 16))
            add_hit(out, "CRC32 Checksum Algorithm", "CRYPTO", 1);
        if (avx2_memmem(data, len, "expand 32-byte k", 16))
            add_hit(out, "ChaCha20 Stream Cipher", "CRYPTO", 3);
    }

    /* 4. AVX2 SIMD search for shell / execution command strings */
    if (avx2_memmem(data, len, "/bin/sh", 7) || avx2_memmem(data, len, "/bin/bash", 9)) {
        add_hit(out, "Spawns Unix Shell (/bin/sh)", "SHELL", 3);
    }
    if (avx2_memmem(data, len, "cmd.exe", 7) || avx2_memmem(data, len, "powershell", 10)) {
        add_hit(out, "Spawns Windows Shell (cmd/ps)", "SHELL", 3);
    }

    /* 5. AVX2 SIMD memory injection / anti-debug string primitives */
    if (avx2_memmem(data, len, "TracerPid", 9)) {
        add_hit(out, "Anti-Debugging (TracerPid Check)", "EVASION", 2);
    }
    if (avx2_memmem(data, len, "PTRACE_TRACEME", 14)) {
        add_hit(out, "Anti-Debugging (Ptrace Check)", "EVASION", 2);
    }
    if (avx2_scan_nop_sled(data, len)) {
        add_hit(out, "x86 NOP Sled Shellcode Padding", "SHELL", 3);
    }

    /* 6. In-Memory ROR13 API Hashes and Cryptographic State Initializers */
    if (len >= 4) {
        for (size_t i = 0; i + 4 <= len; i++) {
            uint32_t val;
            memcpy(&val, data + i, sizeof(val));

            /* Check ROR13 API Hashes */
            for (size_t h = 0; h < sizeof(s_ror13_hashes) / sizeof(s_ror13_hashes[0]); h++) {
                if (val == s_ror13_hashes[h].hash) {
                    char desc[64];
                    snprintf(desc, sizeof(desc), "API Hash: %s", s_ror13_hashes[h].api_name);
                    add_hit(out, desc, "EVASION", 2);
                }
            }

            /* MurmurHash3 constants (0xcc9e2d51, 0x1b873593) */
            if (val == 0xcc9e2d51 || val == 0x1b873593) {
                add_hit(out, "MurmurHash3 Constant", "CRYPTO", 2);
            }
        }
    }

    /* 7. AVX2 MD5 & RC4 constant scans */
    if (len >= 16 && avx2_memmem(data, len, s_md5_init, 16)) {
        add_hit(out, "MD5 Initial State", "CRYPTO", 2);
    }

    if (len >= 8 && avx2_memmem(data, len, s_rc4_seq, 8)) {
        add_hit(out, "RC4 State Sequence", "CRYPTO", 2);
    }
}

void capa_format_summary(const capa_report_t *rep, char *buf, size_t max_len) {
    if (!buf || max_len == 0) return;
    if (!rep || rep->count == 0) {
        snprintf(buf, max_len, "None detected");
        return;
    }

    size_t pos = 0;
    for (int i = 0; i < rep->count && pos + 32 < max_len; i++) {
        int w = snprintf(buf + pos, max_len - pos, "[%s]%s",
                         rep->hits[i].capability,
                         (i < rep->count - 1) ? " " : "");
        if (w <= 0) break;
        pos += (size_t)w;
    }
}
