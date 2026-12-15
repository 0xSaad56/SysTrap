/*
 * payload-scan.c -- lightweight YARA-ish signature scan for the SysTrap sandbox.
 *
 * Scans a raw byte buffer (a dumped payload, or bytes a traced process wrote to
 * a socket) for suspicious indicator strings grouped into categories. Pure and
 * self-contained: no globals, no I/O, no allocation. Binary-safe -- the buffer
 * length is authoritative and embedded NUL bytes are handled; nothing here
 * assumes a NUL-terminated string.
 */
#include "scanner.h"

#include <string.h>
#include <stdio.h>

extern const uint8_t *avx2_memmem(const void *hay, size_t hlen, const void *needle, size_t nlen);

/* Severity levels mirror payload_scan_result_t.max_severity. */
enum { SEV_NONE = 0, SEV_INFO = 1, SEV_SUSPICIOUS = 2, SEV_CRITICAL = 3 };

static int ps_is_printable(uint8_t c)
{
    return c >= 0x20 && c <= 0x7e;
}

static int ps_is_b64(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '+' || c == '/' || c == '=';
}

/*
 * Vectorized binary substring search via NASM AVX2 dual-anchor SIMD scanner.
 */
static const uint8_t *ps_memmem(const uint8_t *hay, size_t hlen,
                                const char *needle, size_t nlen)
{
    return avx2_memmem(hay, hlen, needle, nlen);
}

/* Copy up to n source bytes into dst, mapping non-printables to '.', NUL-term. */
static void ps_sanitize_copy(char *dst, size_t dstsz,
                             const uint8_t *src, size_t n)
{
    size_t i;
    if (dstsz == 0)
        return;
    if (n > dstsz - 1)
        n = dstsz - 1;
    for (i = 0; i < n; i++) {
        uint8_t c = src[i];
        dst[i] = ps_is_printable(c) ? (char)c : '.';
    }
    dst[i] = '\0';
}

/*
 * Record one hit for a category. Dedupes: a category contributes at most one
 * hit (first match wins). The category bit and max_severity are updated even if
 * the hit list is already full, so the summary stays accurate.
 */
static void ps_record(payload_scan_result_t *out, int cat_bit, int sev,
                      const char *catname, const char *snip)
{
    if (out->categories & cat_bit)
        return; /* already fired -- dedupe repeated categories */
    out->categories |= cat_bit;
    if (sev > out->max_severity)
        out->max_severity = sev;
    if (out->n_hits >= PAYLOAD_SCAN_MAX_HITS)
        return;
    snprintf(out->hits[out->n_hits], sizeof(out->hits[0]),
             "%s: %s", catname, snip);
    out->n_hits++;
}

/* Scan a list of literal substring patterns; record the first that matches. */
static void ps_scan_literals(const uint8_t *data, size_t len,
                             payload_scan_result_t *out,
                             int cat_bit, int sev, const char *catname,
                             const char *const *pats, size_t npats)
{
    for (size_t i = 0; i < npats; i++) {
        const uint8_t *m = ps_memmem(data, len, pats[i], strlen(pats[i]));
        if (m) {
            char snip[80];
            ps_sanitize_copy(snip, sizeof(snip),
                             m, strlen(pats[i]));
            ps_record(out, cat_bit, sev, catname, snip);
            return; /* one hit per category */
        }
    }
}

void payload_scan(const uint8_t *data, size_t len, payload_scan_result_t *out)
{
    if (out == NULL)
        return;
    memset(out, 0, sizeof(*out));
    if (data == NULL || len == 0)
        return;

    /* --- PS_CAT_SHELL (critical) ------------------------------------- */
    static const char *const shell_pats[] = {
        "/bin/sh", "/bin/bash", "sh -c", "bash -i", "/bin/dash",
        "nc -e", "ncat", "mkfifo", "exec ", "system("
    };
    ps_scan_literals(data, len, out, PS_CAT_SHELL, SEV_CRITICAL, "SHELL",
                     shell_pats, sizeof(shell_pats) / sizeof(shell_pats[0]));

    /* --- PS_CAT_IRC (critical) --------------------------------------- */
    static const char *const irc_pats[] = {
        "NICK ", "USER ", "JOIN #", "PRIVMSG ", "PING :"
    };
    ps_scan_literals(data, len, out, PS_CAT_IRC, SEV_CRITICAL, "IRC",
                     irc_pats, sizeof(irc_pats) / sizeof(irc_pats[0]));

    /* --- PS_CAT_HTTP (suspicious) ------------------------------------ */
    static const char *const http_pats[] = {
        "GET /", "POST /", "User-Agent:", "Host:", "Authorization:"
    };
    ps_scan_literals(data, len, out, PS_CAT_HTTP, SEV_SUSPICIOUS, "HTTP",
                     http_pats, sizeof(http_pats) / sizeof(http_pats[0]));

    /* --- PS_CAT_URL (suspicious) ------------------------------------- */
    {
        static const char *const schemes[] = {
            "http://", "https://", "ftp://"
        };
        for (size_t i = 0; i < sizeof(schemes) / sizeof(schemes[0]); i++) {
            const uint8_t *p = ps_memmem(data, len, schemes[i],
                                         strlen(schemes[i]));
            if (!p)
                continue;
            size_t off = (size_t)(p - data);
            size_t avail = len - off;
            size_t maxc = avail < 60 ? avail : 60;
            size_t j = 0;
            while (j < maxc) {
                uint8_t c = p[j];
                if (!ps_is_printable(c) || c == ' ' || c == '"' ||
                    c == '\'' || c == '<' || c == '>')
                    break;
                j++;
            }
            char snip[64];
            ps_sanitize_copy(snip, sizeof(snip), p, j);
            ps_record(out, PS_CAT_URL, SEV_SUSPICIOUS, "URL", snip);
            break;
        }
    }

    /* --- PS_CAT_PATH (suspicious) ------------------------------------ */
    static const char *const path_pats[] = {
        "/etc/passwd", "/etc/shadow", "id_rsa", ".ssh/", "/proc/self"
    };
    ps_scan_literals(data, len, out, PS_CAT_PATH, SEV_SUSPICIOUS, "PATH",
                     path_pats, sizeof(path_pats) / sizeof(path_pats[0]));

    /* --- PS_CAT_RECON (info) ----------------------------------------- */
    static const char *const recon_pats[] = {
        "uname", "whoami", "/proc/cpuinfo", "ifconfig", "wget ", "curl "
    };
    ps_scan_literals(data, len, out, PS_CAT_RECON, SEV_INFO, "RECON",
                     recon_pats, sizeof(recon_pats) / sizeof(recon_pats[0]));

    /* --- PS_CAT_B64 (info): first contiguous base64 run >= 40 chars --- */
    {
        size_t i = 0;
        while (i < len) {
            if (!ps_is_b64(data[i])) {
                i++;
                continue;
            }
            size_t start = i;
            while (i < len && ps_is_b64(data[i]))
                i++;
            size_t runlen = i - start;
            if (runlen >= 40) {
                char snip[96];
                snprintf(snip, sizeof(snip),
                         "base64 run @offset=%zu len=%zu",
                         start, runlen);
                ps_record(out, PS_CAT_B64, SEV_INFO, "B64", snip);
                break;
            }
        }
    }
}
