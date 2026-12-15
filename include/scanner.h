#ifndef SYSTRAP_PAYLOAD_SCAN_H
#define SYSTRAP_PAYLOAD_SCAN_H
#include <stddef.h>
#include <stdint.h>
#define PAYLOAD_SCAN_MAX_HITS 12
typedef struct {
    int  n_hits;
    char hits[PAYLOAD_SCAN_MAX_HITS][112];  /* "<category>: <matched snippet>" */
    int  max_severity;   /* 0=none 1=info 2=suspicious 3=critical */
    int  categories;     /* bitmask of PS_CAT_* that fired */
} payload_scan_result_t;
enum { PS_CAT_URL=1, PS_CAT_SHELL=2, PS_CAT_IRC=4, PS_CAT_HTTP=8, PS_CAT_PATH=16, PS_CAT_B64=32, PS_CAT_RECON=64 };
void payload_scan(const uint8_t *data, size_t len, payload_scan_result_t *out);
#endif
