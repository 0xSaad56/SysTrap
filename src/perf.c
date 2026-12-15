#include "perf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <linux/perf_event.h>

static int s_fd_instr  = -1;
static int s_fd_cycles = -1;
static int s_fd_br_miss = -1;
static int s_fd_ca_miss = -1;
static bool s_available = false;
static pid_t s_target_pid = 0;

static int open_counter(uint64_t config, pid_t pid) {
    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(struct perf_event_attr));
    pe.type = PERF_TYPE_HARDWARE;
    pe.size = sizeof(struct perf_event_attr);
    pe.config = config;
    pe.disabled = 0;         /* Start enabled */
    pe.exclude_kernel = 1;   /* Userspace only */
    pe.exclude_hv = 1;       /* Exclude hypervisor */

    int fd = (int)syscall(__NR_perf_event_open, &pe, pid, -1, -1, 0);
    return fd;
}

int hpc_init(pid_t target_pid) {
    hpc_cleanup();
    s_target_pid = target_pid;

    s_fd_instr = open_counter(PERF_COUNT_HW_INSTRUCTIONS, target_pid);
    s_fd_cycles = open_counter(PERF_COUNT_HW_CPU_CYCLES, target_pid);
    s_fd_br_miss = open_counter(PERF_COUNT_HW_BRANCH_MISSES, target_pid);
    s_fd_ca_miss = open_counter(PERF_COUNT_HW_CACHE_MISSES, target_pid);

    if (s_fd_instr >= 0 && s_fd_cycles >= 0) {
        s_available = true;
        return 0;
    }

    /* Fallback: if running on hypervisor/VM where PMU is restricted */
    s_available = false;
    return -1;
}

static uint64_t read_counter(int fd) {
    if (fd < 0) return 0;
    uint64_t val = 0;
    ssize_t n = read(fd, &val, sizeof(val));
    return (n == sizeof(val)) ? val : 0;
}

void hpc_sample(hpc_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));

    if (!s_available) {
        out->available = false;
        return;
    }

    out->available = true;
    out->instructions   = read_counter(s_fd_instr);
    out->cycles         = read_counter(s_fd_cycles);
    out->branch_misses  = read_counter(s_fd_br_miss);
    out->cache_misses   = read_counter(s_fd_ca_miss);

    if (out->cycles > 0) {
        out->ipc = (double)out->instructions / (double)out->cycles;
    } else {
        out->ipc = 0.0;
    }

    if (out->instructions > 0) {
        out->branch_miss_rate = ((double)out->branch_misses / (double)out->instructions) * 100.0;
        out->cache_miss_rate  = ((double)out->cache_misses / (double)out->instructions) * 100.0;
    }

    /* Anomaly detection: High compute density (IPC > 1.2) coupled with elevated
     * branch mispredictions (> 12%) or elevated cache misses characterises
     * tight in-RAM decryption / decompression loops (LoopHPCs). */
    if (out->instructions > 25000 && (out->branch_miss_rate > 12.0 || out->cache_miss_rate > 8.0)) {
        out->crypto_loop_detected = true;
    }
}

int hpc_is_available(void) {
    return s_available ? 1 : 0;
}

void hpc_format_summary(char *buf, size_t max_len) {
    if (!buf || max_len == 0) return;
    if (!s_available) {
        snprintf(buf, max_len, "PMU: Unavailable (Virtual/Restricted CPU)");
        return;
    }

    hpc_stats_t st;
    hpc_sample(&st);
    snprintf(buf, max_len,
             "IPC: %.2f | Cycles: %lu | BrMiss: %.1f%% | CaMiss: %.1f%%%s",
             st.ipc, (unsigned long)st.cycles, st.branch_miss_rate, st.cache_miss_rate,
             st.crypto_loop_detected ? " [DECRYPT LOOP ANOMALY]" : "");
}

void hpc_cleanup(void) {
    if (s_fd_instr >= 0)  { close(s_fd_instr);  s_fd_instr = -1; }
    if (s_fd_cycles >= 0) { close(s_fd_cycles); s_fd_cycles = -1; }
    if (s_fd_br_miss >= 0){ close(s_fd_br_miss);s_fd_br_miss = -1; }
    if (s_fd_ca_miss >= 0){ close(s_fd_ca_miss);s_fd_ca_miss = -1; }
    s_available = false;
    s_target_pid = 0;
}
