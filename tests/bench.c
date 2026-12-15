#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <stdint.h>

#define ITERATIONS 1000

static inline uint64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

int main(void) {
    printf("[*] Executing %d consecutive syscall iterations (getpid)...\n", ITERATIONS);

    uint64_t t0 = get_time_ns();
    for (int i = 0; i < ITERATIONS; i++) {
        pid_t p = getpid();
        (void)p;
    }
    uint64_t t1 = get_time_ns();

    uint64_t total_ns = t1 - t0;
    double avg_us = (double)total_ns / (double)ITERATIONS / 1000.0;

    printf("[+] Total duration       : %10.3f ms\n", (double)total_ns / 1000000.0);
    printf("[+] Average latency/call : %10.3f µs\n", avg_us);

    return 0;
}
