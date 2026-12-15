#ifndef SYSTRAP_NET_PARSE_H
#define SYSTRAP_NET_PARSE_H
#include <stddef.h>
#include <stdint.h>
/* Parse a DNS message (UDP payload, starting at the 12-byte header).
 * On success fills domain_out (dotted, e.g. "www.example.com"), sets *is_response
 * (0=query,1=response) and *rcode (DNS RCODE, 3=NXDOMAIN). Returns 1 if a QNAME
 * was extracted, 0 otherwise. Must be robust to truncated/garbage buffers and to
 * compression pointers (0xC0) — never read out of bounds, never infinite-loop. */
int net_parse_dns(const uint8_t *buf, size_t len, char *domain_out, size_t dsz,
                  int *is_response, int *rcode);
/* Parse a TLS ClientHello (the bytes written to the socket, starting at the TLS
 * record header 0x16 0x03 ...). On success writes a JA4-style fingerprint string
 * to out and returns 1; returns 0 if the buffer is not a ClientHello. */
int net_parse_ja4(const uint8_t *buf, size_t len, char *out, size_t osz);
#endif
