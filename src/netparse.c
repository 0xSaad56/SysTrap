/*
 * net-parse.c — pure byte-buffer parsers for the SysTrap network forensics path.
 *
 * Two self-contained parsers over payload bytes that a traced process handed to
 * send()/recv(). No sockets, no I/O, no allocation of unbounded size — every byte
 * read is bounds-checked against the supplied buffer length so a hostile or
 * truncated payload can never trigger an out-of-bounds read or an infinite loop.
 *
 *   1. net_parse_dns()  — DNS wire format (RFC 1035) QNAME / RCODE extraction.
 *   2. net_parse_ja4()  — TLS ClientHello -> JA4-style client fingerprint.
 *
 * ---------------------------------------------------------------------------
 * JA4 variant documentation (what net_parse_ja4 actually computes)
 * ---------------------------------------------------------------------------
 * JA4 is FoxIO's modern successor to JA3. The full spec encodes
 *   JA4 = <proto><ver><sni><nciph><next><alpn>_<sha256(ciphers)[:12]>_<sha256(exts+sigalgs)[:12]>
 * This module implements a faithful-enough subset, documented exactly:
 *
 *   output = "t" <ver> <sni> <nciph> <next> "_" <ciphers_hash12> "_" <exts_hash12>
 *
 *   "t"       : fixed protocol marker — TCP transport carrying TLS (we do not
 *               distinguish QUIC 'q'; traced TLS send() payloads are TCP here).
 *   <ver>     : 2 chars. TLS version taken from the supported_versions extension
 *               (0x002b) highest non-GREASE entry if that extension is present,
 *               otherwise from the record/handshake legacy_version. Mapping:
 *               0x0304->"13", 0x0303->"12", 0x0302->"11", 0x0301->"10",
 *               0x0300->"s3"; anything else -> "00".
 *   <sni>     : 'd' if a server_name extension (type 0x0000) is present (domain),
 *               else 'i' (ip / none).
 *   <nciph>   : 2 decimal digits, count of NON-GREASE cipher suites, capped at 99.
 *   <next>    : 2 decimal digits, count of NON-GREASE extensions, capped at 99.
 *   ciphers_hash12 : first 12 hex chars of SHA-256 over the non-GREASE cipher
 *               suites, each formatted "%04x", sorted ascending, comma-joined.
 *   exts_hash12    : first 12 hex chars of SHA-256 over the non-GREASE extension
 *               types, each formatted "%04x", sorted ascending, comma-joined.
 *
 * GREASE values (RFC 8701: 0x0a0a,0x1a1a,...,0xfafa, i.e. (x & 0x0f0f)==0x0a0a)
 * are excluded from counts AND from both hash inputs, per the JA4 spec.
 *
 * Unlike canonical JA4 we deliberately omit the ALPN field and the signature
 * algorithms appended to the extension hash; this keeps the parser dependency
 * free while preserving the discriminating power that matters for sandbox
 * clustering of malware TLS clients.
 */
#include "netparse.h"
#include "sha256.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* ------------------------------------------------------------------ helpers */

static int is_grease(uint16_t v) {
    /* RFC 8701 GREASE: both bytes equal and of the form 0x?a where nibble a. */
    return (v & 0x0f0fu) == 0x0a0au && ((v >> 8) == (v & 0xffu));
}

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

/* Map a 16-bit TLS version to its 2-char JA4 code; writes exactly 2 chars. */
static void ver_code(uint16_t v, char out[3]) {
    const char *s;
    switch (v) {
        case 0x0304: s = "13"; break;
        case 0x0303: s = "12"; break;
        case 0x0302: s = "11"; break;
        case 0x0301: s = "10"; break;
        case 0x0300: s = "s3"; break;
        default:     s = "00"; break;
    }
    out[0] = s[0];
    out[1] = s[1];
    out[2] = '\0';
}

/* Comparator for ascending uint16 sort. */
static int cmp_u16(const void *a, const void *b) {
    uint16_t x = *(const uint16_t *)a, y = *(const uint16_t *)b;
    return (x > y) - (x < y);
}

/* Build the comma-joined "%04x" list of a sorted u16 array, then SHA-256 it and
 * write the first 12 hex chars (lowercase) + NUL into out12 (needs 13 bytes). */
static void hash12_of_list(uint16_t *vals, size_t n, char out12[13]) {
    /* Each value is "xxxx" (4) plus optional comma; worst case 5*n. Values are
     * capped by the parser well below any overflow concern, but size defensively. */
    char list[5 * 256 + 1];
    size_t pos = 0;
    uint8_t digest[32];
    static const char hexd[] = "0123456789abcdef";
    size_t i;

    if (n > 256) n = 256; /* defensive: never overrun the stack list buffer */
    qsort(vals, n, sizeof(uint16_t), cmp_u16);

    for (i = 0; i < n; i++) {
        if (i) list[pos++] = ',';
        pos += (size_t)snprintf(list + pos, sizeof(list) - pos, "%04x", vals[i]);
        if (pos >= sizeof(list) - 6) break; /* safety stop, cannot really hit */
    }
    list[pos] = '\0';

    systrap_sha256((const uint8_t *)list, pos, digest);
    for (i = 0; i < 6; i++) {
        out12[i * 2]     = hexd[digest[i] >> 4];
        out12[i * 2 + 1] = hexd[digest[i] & 0x0f];
    }
    out12[12] = '\0';
}

/* ------------------------------------------------------------------- DNS */

#define DNS_MAX_NAME  253
#define DNS_MAX_LABELS 127

int net_parse_dns(const uint8_t *buf, size_t len, char *domain_out, size_t dsz,
                  int *is_response, int *rcode) {
    size_t pos;
    size_t name_len = 0;
    int label_count = 0;
    char name[DNS_MAX_NAME + 2];

    if (!buf || !domain_out || dsz == 0 || len < 12)
        return 0;

    /* Header flags live in bytes 2 (QR/opcode/..) and 3 (ra/z/rcode). */
    if (is_response) *is_response = (buf[2] & 0x80) != 0;
    if (rcode)       *rcode       = buf[3] & 0x0f;

    /* QDCOUNT (bytes 4-5). Need at least one question to extract a QNAME. */
    if (rd16(buf + 4) == 0)
        return 0;

    /* Question section starts right after the 12-byte header. */
    pos = 12;
    name[0] = '\0';

    for (;;) {
        uint8_t lblen;

        if (pos >= len)          /* ran off the end without a 0x00 terminator */
            return 0;
        lblen = buf[pos];

        if (lblen == 0x00) {     /* normal end of name */
            pos++;
            break;
        }
        if ((lblen & 0xc0) == 0xc0) {
            /* Compression pointer. For safety and to stay loop-free we STOP
             * here and treat whatever we have as the end of the name rather
             * than following the pointer into an arbitrary offset. */
            break;
        }
        if ((lblen & 0xc0) != 0x00) /* reserved 0x40/0x80 forms — malformed */
            return 0;

        pos++;                   /* consume the length byte */

        if (pos + lblen > len)   /* label would read past buffer end */
            return 0;
        if (label_count >= DNS_MAX_LABELS)
            break;
        if (name_len + lblen + 1 > DNS_MAX_NAME)
            break;               /* cap total name length */

        {
            size_t j;
            for (j = 0; j < lblen; j++) {
                uint8_t c = buf[pos + j];
                /* Sanitize: lowercase; replace any non-DNS char with '-'. */
                if (c >= 'A' && c <= 'Z')
                    c = (uint8_t)(c - 'A' + 'a');
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                      c == '-' || c == '_'))
                    c = '-';
                name[name_len++] = (char)c;
            }
        }
        name[name_len++] = '.';  /* label separator */
        label_count++;
        pos += lblen;
    }

    if (name_len == 0)
        return 0;                /* root or empty name — nothing extracted */

    if (name[name_len - 1] == '.')
        name_len--;              /* strip trailing dot */
    name[name_len] = '\0';

    /* Copy out, NUL-terminating within dsz. */
    {
        size_t n = name_len;
        if (n > dsz - 1) n = dsz - 1;
        memcpy(domain_out, name, n);
        domain_out[n] = '\0';
    }
    return 1;
}

/* ------------------------------------------------------------------- JA4 */

int net_parse_ja4(const uint8_t *buf, size_t len, char *out, size_t osz) {
    size_t pos, hs_end, body_end;
    uint32_t hs_len;
    uint16_t legacy_ver, chosen_ver;
    uint8_t sid_len, comp_len;
    uint16_t cslist_len, extlist_len;
    size_t ext_pos, ext_end;
    int have_sni = 0;
    int nciph = 0, next = 0;
    uint16_t ciphers[256];
    size_t ncipher_vals = 0;
    uint16_t exts[256];
    size_t next_vals = 0;
    char verc[3], ch12[13], ex12[13];
    int need;

    if (!buf || !out || osz == 0 || len < 9)
        return 0;

    /* TLS record header: type(1)=0x16 handshake, version(2) major 0x03, len(2). */
    if (buf[0] != 0x16 || buf[1] != 0x03)
        return 0;
    /* record length buf[3..4] — not strictly needed; we bound on `len`. */

    /* Handshake header at offset 5: type(1), length(3). */
    pos = 5;
    if (pos + 4 > len)
        return 0;
    if (buf[pos] != 0x01) /* HandshakeType must be ClientHello */
        return 0;
    hs_len = (uint32_t)((buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3]);
    pos += 4;

    hs_end = pos + hs_len;
    if (hs_end > len)
        hs_end = len;        /* clamp to what we actually have; stay in-bounds */
    body_end = hs_end;

    /* legacy_version(2) + random(32). */
    if (pos + 2 + 32 > body_end)
        return 0;
    legacy_ver = rd16(buf + pos);
    pos += 2 + 32;

    /* session_id: 1-byte len + data. */
    if (pos + 1 > body_end) return 0;
    sid_len = buf[pos++];
    if (pos + sid_len > body_end) return 0;
    pos += sid_len;

    /* cipher_suites: 2-byte len + list of 2-byte suites. */
    if (pos + 2 > body_end) return 0;
    cslist_len = rd16(buf + pos);
    pos += 2;
    if (pos + cslist_len > body_end) return 0;
    {
        size_t cp = pos, ce = pos + cslist_len;
        while (cp + 2 <= ce) {
            uint16_t cs = rd16(buf + cp);
            cp += 2;
            if (is_grease(cs)) continue;
            nciph++;
            if (ncipher_vals < 256) ciphers[ncipher_vals++] = cs;
        }
        pos = ce;
    }

    /* compression_methods: 1-byte len + data. */
    if (pos + 1 > body_end) return 0;
    comp_len = buf[pos++];
    if (pos + comp_len > body_end) return 0;
    pos += comp_len;

    /* extensions: optional. If absent, that's still a valid ClientHello. */
    chosen_ver = legacy_ver;
    if (pos + 2 <= body_end) {
        extlist_len = rd16(buf + pos);
        pos += 2;
        ext_end = pos + extlist_len;
        if (ext_end > body_end) ext_end = body_end;

        ext_pos = pos;
        while (ext_pos + 4 <= ext_end) {
            uint16_t etype = rd16(buf + ext_pos);
            uint16_t elen  = rd16(buf + ext_pos + 2);
            size_t edata = ext_pos + 4;

            if (edata + elen > ext_end)
                break;           /* truncated extension — stop safely */

            if (!is_grease(etype)) {
                next++;
                if (next_vals < 256) exts[next_vals++] = etype;

                if (etype == 0x0000) {
                    have_sni = 1;
                }
                if (etype == 0x002b && elen >= 1) {
                    /* supported_versions: 1-byte list len + 2-byte versions. */
                    uint8_t lv = buf[edata];
                    size_t vp = edata + 1;
                    size_t vend = edata + elen;
                    if (vp + lv <= vend) vend = vp + lv;
                    {
                        uint16_t best = 0;
                        while (vp + 2 <= vend) {
                            uint16_t v = rd16(buf + vp);
                            vp += 2;
                            if (is_grease(v)) continue;
                            if (v > best) best = v;
                        }
                        if (best) chosen_ver = best;
                    }
                }
            }
            ext_pos = edata + elen;
        }
    }

    /* Assemble the fingerprint. */
    ver_code(chosen_ver, verc);
    if (nciph > 99) nciph = 99;
    if (next  > 99) next  = 99;
    hash12_of_list(ciphers, ncipher_vals, ch12);
    hash12_of_list(exts,    next_vals,    ex12);

    need = snprintf(out, osz, "t%s%c%02d%02d_%s_%s",
                    verc, have_sni ? 'd' : 'i', nciph, next, ch12, ex12);
    if (need < 0 || (size_t)need >= osz)
        return 0;                /* output buffer too small */
    return 1;
}
