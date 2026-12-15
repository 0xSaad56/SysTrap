#ifndef SYSTRAP_CAPA_ENGINE_H
#define SYSTRAP_CAPA_ENGINE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define MAX_CAPA_HITS 16

typedef struct {
    char capability[64];
    char category[32];      /* CRYPTO, EVASION, INJECTION, C2, SHELL */
    int  severity;          /* 1=Notice, 2=Suspicious, 3=Critical */
} capa_hit_t;

typedef struct {
    capa_hit_t hits[MAX_CAPA_HITS];
    int        count;
    int        max_severity;
} capa_report_t;

/* Scan a memory buffer for malware capabilities and crypt primitives */
void capa_scan_buffer(const uint8_t *data, size_t len, capa_report_t *out);

/* Format a one-line summary string of detected capabilities */
void capa_format_summary(const capa_report_t *rep, char *buf, size_t max_len);

#endif /* SYSTRAP_CAPA_ENGINE_H */
