#ifndef SYSTRAP_HPC_MONITOR_H
#define SYSTRAP_HPC_MONITOR_H

#include <stdint.h>
#include <sys/types.h>
#include <stdbool.h>

typedef struct {
    uint64_t instructions;
    uint64_t cycles;
    uint64_t branch_misses;
    uint64_t cache_misses;
    double   ipc;                /* Instructions Per Cycle */
    double   branch_miss_rate;   /* branch_misses / (instructions + 1) * 100 */
    double   cache_miss_rate;    /* cache_misses / (instructions + 1) * 100 */
    bool     crypto_loop_detected; /* Tight loop with anomalous IPC & branch stats */
    bool     available;
} hpc_stats_t;

/* Initialize hardware performance counters for target child PID */
int  hpc_init(pid_t target_pid);

/* Sample current hardware counter values */
void hpc_sample(hpc_stats_t *out);

/* Check if hardware performance counters are available on this CPU */
int  hpc_is_available(void);

/* Format a concise status line for display */
void hpc_format_summary(char *buf, size_t max_len);

/* Close all open counter file descriptors */
void hpc_cleanup(void);

#endif /* SYSTRAP_HPC_MONITOR_H */
