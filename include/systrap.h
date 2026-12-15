#ifndef SYSTRAP_H
#define SYSTRAP_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <pthread.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/prctl.h>

/* ANSI Terminal Colors */
#define CLR_RESET       "\033[0m"
#define CLR_BOLD        "\033[1m"
#define CLR_DIM         "\033[2m"
#define CLR_ITALIC      "\033[3m"
#define CLR_UNDERLINE   "\033[4m"
#define CLR_BLINK       "\033[5m"
#define CLR_REVERSE     "\033[7m"

#define CLR_BLACK       "\033[30m"
#define CLR_RED         "\033[31m"
#define CLR_GREEN       "\033[32m"
#define CLR_YELLOW      "\033[33m"
#define CLR_BLUE        "\033[34m"
#define CLR_MAGENTA     "\033[35m"
#define CLR_CYAN        "\033[36m"
#define CLR_WHITE       "\033[37m"

#define CLR_BRIGHT_RED     "\033[91m"
#define CLR_BRIGHT_GREEN   "\033[92m"
#define CLR_BRIGHT_YELLOW  "\033[93m"
#define CLR_BRIGHT_BLUE    "\033[94m"
#define CLR_BRIGHT_MAGENTA "\033[95m"
#define CLR_BRIGHT_CYAN    "\033[96m"
#define CLR_BRIGHT_WHITE   "\033[97m"

#define CLR_BG_BLACK    "\033[40m"
#define CLR_BG_RED      "\033[41m"
#define CLR_BG_GREEN    "\033[42m"
#define CLR_BG_YELLOW   "\033[43m"
#define CLR_BG_BLUE     "\033[44m"
#define CLR_BG_MAGENTA  "\033[45m"
#define CLR_BG_CYAN     "\033[46m"
#define CLR_BG_WHITE    "\033[47m"

/* ── Truecolor palette — the validated data-viz dark reference ─────────────── *
 * Matches the HTML report exactly so the TUI and dashboard read as one system. *
 * A single blue accent carries structure; status hues (good/warn/serious/crit) *
 * are reserved for severity only — no rainbow, no decorative color.            */
#define T_ACCENT  "\033[38;2;57;135;229m"   /* blue   #3987e5 — structure/accent */
#define T_INK     "\033[38;2;240;239;236m"  /* ink    #f0efec */
#define T_MUTE    "\033[38;2;137;135;129m"  /* muted  #898781 — chrome/labels */
#define T_LINE    "\033[38;2;68;68;64m"     /* line   #444440 — separators */
#define T_GOOD    "\033[38;2;12;163;12m"    /* good   #0ca30c */
#define T_WARN    "\033[38;2;250;178;25m"   /* warning#fab219 */
#define T_SERIOUS "\033[38;2;236;131;90m"   /* serious#ec835a */
#define T_CRIT    "\033[38;2;208;59;59m"    /* crit   #d03b3b */

/* Severity Levels */
#define SEV_INFO        "INFO"
#define SEV_NOTICE      "NOTICE"
#define SEV_SUSPICIOUS  "SUSPICIOUS"
#define SEV_CRITICAL    "CRITICAL"

/* Spoofing Codes */
#define SPOOF_NONE             0
#define SPOOF_PTRACE_TRACEME   1
#define SPOOF_STATUS_TRACERPID 2
#define SPOOF_SLEEP_ACCEL      3
#define SPOOF_CPUINFO          4
#define SPOOF_DMI              5
#define SPOOF_CONTAINER_ENOENT 6
#define SPOOF_RDTSC            7
#define SPOOF_NET_DENY         8

/* Sleeps shorter than this (seconds) are accelerated but NOT scored as stalling
 * evasion — normal programs sleep briefly all the time. */
#define SPOOF_SLEEP_STALL_SEC  1

/* Max constants */
#define MAX_THREADS        1024
#define MAX_DESC_LEN       1024
#define MAX_PATH_LEN       1024
#define RING_BUFFER_SIZE   4096

/* Thread State tracking structure */
typedef struct {
    pid_t tid;
    pid_t tgid;
    int active;
    int monitored;
    int target_exec_pending;
    int in_syscall;           /* 0: outside / entering; 1: inside / exiting */
    unsigned long orig_rax;   /* Syscall number */
    unsigned long args[6];    /* RDI, RSI, RDX, R10, R8, R9 */
    uint64_t entry_time_ns;
    int spoof_type;           /* SPOOF_* */
    char temp_file[MAX_PATH_LEN]; /* Path to temporary spoofed file if any */
    char thread_name[32];
    uint64_t simulated_tsc;
    uint64_t syscall_count;
    int open_memfds[16];
    int open_memfd_count;
} thread_state_t;

/* Telemetry Event structure for Ring Buffer */
typedef struct {
    uint64_t timestamp_ns;
    pid_t pid;
    pid_t tid;
    char thread_name[32];
    long syscall_nr;
    char syscall_name[64];
    int is_exit;
    long ret_val;
    struct user_regs_struct regs;
    char severity[16];
    char mitre_id[32];
    char mitre_technique[64];
    char narrative[MAX_DESC_LEN];
    int is_spoof_event;
    int is_dump_event;
    char dumped_payload_path[MAX_PATH_LEN];
    char sha256_hash[65];
    size_t payload_size;
    uint8_t dump_preview[32];
    int dump_preview_len;
    int threat_score;         /* Dynamic 0-100 real-time threat score */
    char threat_level[32];    /* CLEAN, LOW, SUSPICIOUS, MALICIOUS, CRITICAL */
} telemetry_event_t;

/* Global Engine Configuration */
typedef struct {
    int gui_enabled;          /* 1: GTK graphical interface */
    int tui_enabled;
    int benchmark_mode;
    int json_stream;          /* Keep target stdout out of trusted telemetry. */
    int verbose;
    int auto_spoof;
    int isolate;              /* 1: Isolated sandbox container execution (Bubblewrap) */
    char dumps_dir[MAX_PATH_LEN];
    char report_file[MAX_PATH_LEN];
    pid_t root_pid;
    pid_t analysis_pid;       /* Actual target, excluding the sandbox supervisor. */
    int child_argc;
    char **child_argv;
    volatile int running;
    volatile sig_atomic_t is_paused;       /* 1: Analyst froze tracee via [SPACE] */
    volatile sig_atomic_t single_step_req; /* 1: Single-step next instruction via [S] */
    volatile sig_atomic_t ondemand_dump_req;/* 1: Force memory dump via [D] */
    int tui_show_help;                     /* 1: Show interactive hotkey overlay */
    int hex_scroll_offset;                 /* Memory inspector byte scroll offset */
    char tui_status_msg[128];              /* Feedback banner message */
    uint64_t tui_status_time_ns;           /* Timestamp when status msg was posted */
    int child_exit_code;
    uint64_t total_syscalls;
    uint64_t total_spoofs;
    uint64_t total_dumps;
    uint64_t total_threats;
    int current_threat_score;
    char current_threat_level[32];
    uint64_t start_time_ns;
    char target_path[MAX_PATH_LEN];
    char target_basename[128];
    char target_sha256[65];
    volatile sig_atomic_t target_completed; /* 1: Target exited; TUI remains open for analyst review */
    int pause_at_entry;                     /* 1: Start paused at entry point in interactive mode */
    int delay_ms;                           /* Playback delay in milliseconds per syscall stop */
    int auto_run;                           /* 1: Don't pause at entry point */
    int batch_mode;                         /* 1: Non-interactive batch / CI mode */
} systrap_config_t;

extern systrap_config_t g_cfg;

/* High-resolution time helper (nanoseconds) */
static inline uint64_t systrap_get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

/* Hardware Capabilities probed via NASM CPUID */
typedef struct {
    uint32_t has_avx2;
    uint32_t has_sha_ni;
    uint32_t has_bmi2;
    uint32_t has_aes;
    uint32_t has_rdtscp;
    uint32_t has_popcnt;
    char     vendor[16];
    char     brand[52];
} systrap_cpu_caps_t;

/* Assembly Exports */
int avx2_scan_elf_magic(const void *buf, size_t len);
int avx2_scan_shellcode(const void *buf, size_t len);
int avx2_scan_nop_sled(const void *buf, size_t len);
const uint8_t *avx2_memmem(const void *hay, size_t hlen, const void *needle, size_t nlen);
void avx2_byte_histogram(const uint8_t *data, size_t len, uint32_t out_freq[256]);
void fast_u64_to_hex(uint64_t val, char *out_16chars);
void avx2_bytes_to_hex(const uint8_t *in, size_t len, char *out);
uint64_t get_rflags(void);
void set_trap_flag(void);
void clear_trap_flag(void);
void systrap_cpuid_probe(systrap_cpu_caps_t *out);

/* Loader Prototypes */
int loader_launch(int argc, char **argv, pid_t *out_pid);

/* Tracer Prototypes */
int tracer_run(systrap_config_t *cfg);
thread_state_t *tracer_get_thread(pid_t tid);
void tracer_remove_thread(pid_t tid);
void tracer_reset(void);

/* Register Decoder Prototypes */
void regs_get(pid_t tid, struct user_regs_struct *regs);
void regs_set(pid_t tid, const struct user_regs_struct *regs);
void regs_dump_summary(const struct user_regs_struct *regs, char *buf, size_t max_len);

/* Zero-Copy Memory Prototypes */
ssize_t mem_read(pid_t pid, uintptr_t remote_addr, void *local_buf, size_t len);
ssize_t mem_read_string(pid_t pid, uintptr_t remote_addr, char *local_buf, size_t max_len);
ssize_t mem_write(pid_t pid, uintptr_t remote_addr, const void *local_buf, size_t len);
ssize_t mem_write_string(pid_t pid, uintptr_t remote_addr, const char *str);

/* Spoofing Engine Prototypes */
int spoof_handle_entry(pid_t tid, struct user_regs_struct *regs, thread_state_t *tstate);
int spoof_handle_exit(pid_t tid, struct user_regs_struct *regs, thread_state_t *tstate);
void spoof_cleanup_all(void);

/* Dynamic Payload Dumper Prototypes */
void dumper_init(const char *dumps_dir);
int dumper_inspect_mprotect(pid_t tid, const struct user_regs_struct *regs, thread_state_t *tstate, telemetry_event_t *out_event);
int dumper_inspect_fileless_execveat(pid_t tid, const struct user_regs_struct *regs, thread_state_t *tstate, telemetry_event_t *out_event);
int dumper_dump_anonymous_maps(pid_t pid, telemetry_event_t *out_event);
void dumper_sha256(const uint8_t *data, size_t len, char *hex_out);

/* Limon Monitor Prototypes */
typedef struct {
    pid_t pid;
    pid_t ppid;
    pid_t tgid;
    int is_thread;
    int active;
    uint64_t start_ns;
    char name[32];
    uint64_t syscall_count;
} proc_node_t;

typedef struct {
    uint64_t timestamp_ns;
    pid_t pid;
    char endpoint[64];
    char protocol[16];
    char state[16];
} c2_socket_entry_t;

void limon_init(void);
void limon_register_root(pid_t root_pid);
void limon_on_fork(pid_t parent_pid, pid_t child_pid);
void limon_on_thread_name(pid_t tid, const char *name);
void limon_on_exit(pid_t pid);
int limon_inspect_connect(pid_t pid, const struct user_regs_struct *regs, char *out_c2, size_t max_len);
int limon_get_process_count(void);
void limon_format_tree(char *buf, size_t max_len);
size_t limon_get_tree_copy(proc_node_t *out_nodes, size_t max_nodes);
size_t limon_get_c2_copy(c2_socket_entry_t *out_c2, size_t max_c2);

/* Threat Engine Prototypes */
void threat_engine_init(const char *report_path);
void threat_engine_process(telemetry_event_t *ev);
void threat_engine_get_score(int *out_score, char *out_level, size_t max_level_len);
void threat_engine_syscall_hist(uint32_t *out, size_t n);
void threat_engine_on_exit(pid_t pid);
void threat_engine_finish(void);

/* Graphical UI Prototype */
int gui_init_and_run(systrap_config_t *cfg);

/* Ring Buffer Prototypes */
void ring_buffer_init(void);
void ring_buffer_push(const telemetry_event_t *ev);
int ring_buffer_pop(telemetry_event_t *ev);
void ring_buffer_destroy(void);

#endif /* SYSTRAP_H */
