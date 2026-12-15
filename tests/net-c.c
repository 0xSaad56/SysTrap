// Advanced Benign C Network & Loopback Diagnostic Utility
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(void) {
    printf("[*] [ADV_NORMAL_C] Benign Local Loopback Diagnostic starting...\n");

    /* 1. Create TCP loopback socket */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s >= 0) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(0); // Any free port
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            printf("[*] Successfully bound loopback socket 127.0.0.1 (FAIR / Legitimate traffic).\n");
        }
        close(s);
    }

    /* 2. Standard heap compute */
    void *buf = malloc(16384);
    if (buf) {
        memset(buf, 0xAA, 16384);
        free(buf);
    }

    printf("[+] [ADV_NORMAL_C] Diagnostics finished cleanly. Verdict expected: CLEAN.\n");
    return 0;
}
