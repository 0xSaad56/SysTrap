#include "systrap.h"
#include "syscalls.h"
#include "evasion.h"
#include "threats.h"
#include "ringbuf.h"
#include "netpol.h"
#include <dirent.h>

static void create_sanitized_status_file(pid_t tid, char *out_path, size_t max_path) {
    snprintf(out_path, max_path, "/tmp/.systrap_status_%d", tid);

    char real_path[128];
    snprintf(real_path, sizeof(real_path), "/proc/%d/status", tid);

    FILE *in = fopen(real_path, "r");
    if (!in) {
        in = fopen("/proc/self/status", "r");
    }

    FILE *out = fopen(out_path, "w");
    if (!out) {
        if (in) fclose(in);
        return;
    }

    if (in) {
        char line[256];
        while (fgets(line, sizeof(line), in)) {
            if (strncmp(line, "TracerPid:", 10) == 0) {
                fputs("TracerPid:\t0\n", out);
            } else {
                fputs(line, out);
            }
        }
        fclose(in);
    } else {
        /* Fallback synthetic status */
        fputs("Name:\ttarget\n", out);
        fputs("State:\tR (running)\n", out);
        fputs("Tgid:\t1000\n", out);
        fputs("Pid:\t1000\n", out);
        fputs("PPid:\t1\n", out);
        fputs("TracerPid:\t0\n", out);
    }

    fclose(out);
}

static void create_sanitized_cpuinfo_file(pid_t tid, char *out_path, size_t max_path) {
    snprintf(out_path, max_path, "/tmp/.systrap_cpuinfo_%d", tid);

    FILE *in = fopen("/proc/cpuinfo", "r");
    FILE *out = fopen(out_path, "w");
    if (!out) {
        if (in) fclose(in);
        return;
    }

    if (in) {
        char line[512];
        while (fgets(line, sizeof(line), in)) {
            /* Strip hypervisor flag from cpu flags line */
            if (strncmp(line, "flags\t", 6) == 0 || strncmp(line, "flags ", 6) == 0) {
                char clean_flags[512] = {0};
                char *token = strtok(line, " \t\n");
                size_t offset = 0;
                while (token) {
                    if (strcmp(token, "hypervisor") != 0) {
                        offset += snprintf(clean_flags + offset, sizeof(clean_flags) - offset, "%s ", token);
                    }
                    token = strtok(NULL, " \t\n");
                }
                fprintf(out, "%s\n", clean_flags);
            } else if (strncmp(line, "model name", 10) == 0) {
                /* Replace any QEMU / KVM / VirtualBox strings with bare metal string */
                if (strstr(line, "QEMU") || strstr(line, "KVM") || strstr(line, "Virtual") || strstr(line, "VMware")) {
                    fputs("model name\t: 13th Gen Intel(R) Core(TM) i9-13900K\n", out);
                } else {
                    fputs(line, out);
                }
            } else if (strstr(line, "hypervisor")) {
                /* Skip hypervisor vendor line completely */
                continue;
            } else {
                fputs(line, out);
            }
        }
        fclose(in);
    } else {
        fputs("processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 158\nmodel name\t: 13th Gen Intel(R) Core(TM) i9-13900K\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor_free\n", out);
    }

    fclose(out);
}

static void create_sanitized_dmi_file(pid_t tid, const char *orig_path, char *out_path, size_t max_path) {
    static unsigned int s_dmi_seq = 0;
    snprintf(out_path, max_path, "/tmp/.systrap_dmi_%d_%u", tid, ++s_dmi_seq);

    FILE *out = fopen(out_path, "w");
    if (!out) return;

    if (strstr(orig_path, "product_name") || strstr(orig_path, "product_version")) {
        fputs("ROG STRIX B550-F GAMING\n", out);
    } else if (strstr(orig_path, "sys_vendor") || strstr(orig_path, "board_vendor") || strstr(orig_path, "chassis_vendor")) {
        fputs("ASUSTeK COMPUTER INC.\n", out);
    } else if (strstr(orig_path, "bios_vendor")) {
        fputs("American Megatrends Inc.\n", out);
    } else {
        fputs("Default string\n", out);
    }

    fclose(out);
}

int spoof_handle_entry(pid_t tid, struct user_regs_struct *regs, thread_state_t *tstate) {
    if (!regs || !tstate) return 0;
    long syscall_nr = (long)regs->orig_rax;

    /* 0. Active Network Denial if --net=none */
    if (net_policy_get_mode() == NET_MODE_NONE) {
        if (syscall_nr == __NR_connect || syscall_nr == 44 /* sendto */ ||
            syscall_nr == 46 /* sendmsg */ || syscall_nr == 49 /* bind */ ||
            syscall_nr == 50 /* listen */) {
            regs->orig_rax = -1UL;
            regs_set(tid, regs);
            tstate->spoof_type = SPOOF_NET_DENY;
            g_cfg.total_spoofs++;

            telemetry_event_t ev = {
                .timestamp_ns = systrap_get_time_ns(),
                .pid = tid,
                .tid = tid,
                .syscall_nr = syscall_nr,
                .is_exit = 0,
                .ret_val = 0,
                .regs = *regs,
                .is_spoof_event = 1,
                .is_dump_event = 0
            };
            strncpy(ev.syscall_name, syscall_get_name(syscall_nr), sizeof(ev.syscall_name) - 1);
            strncpy(ev.severity, SEV_SUSPICIOUS, sizeof(ev.severity) - 1);
            strncpy(ev.mitre_id, MITRE_T1071, sizeof(ev.mitre_id) - 1);
            strncpy(ev.mitre_technique, "Network Egress Prohibited (--net=none)", sizeof(ev.mitre_technique) - 1);
            snprintf(ev.narrative, sizeof(ev.narrative),
                     "Target network syscall '%s' actively blocked by policy (--net=none). Injected -ENETUNREACH.",
                     syscall_get_name(syscall_nr));
            threat_engine_process(&ev);
            ring_buffer_push(&ev);
            return 1;
        }
    }

    /* 1. Neutralize ptrace(PTRACE_TRACEME) */
    if (is_anti_debug_ptrace(syscall_nr, regs->rdi)) {
        regs->orig_rax = -1UL; /* Skip kernel syscall execution */
        regs_set(tid, regs);
        tstate->spoof_type = SPOOF_PTRACE_TRACEME;
        g_cfg.total_spoofs++;

        telemetry_event_t ev = {
            .timestamp_ns = systrap_get_time_ns(),
            .pid = tid,
            .tid = tid,
            .syscall_nr = syscall_nr,
            .is_exit = 0,
            .ret_val = 0,
            .regs = *regs,
            .is_spoof_event = 1,
            .is_dump_event = 0
        };
        strncpy(ev.syscall_name, "sys_ptrace", sizeof(ev.syscall_name) - 1);
        strncpy(ev.severity, SEV_CRITICAL, sizeof(ev.severity) - 1);
        strncpy(ev.mitre_id, MITRE_T1497_001, sizeof(ev.mitre_id) - 1);
        strncpy(ev.mitre_technique, "Anti-Debugging Defeat: Ptrace Evasion", sizeof(ev.mitre_technique) - 1);
        snprintf(ev.narrative, sizeof(ev.narrative),
                 "Intercepted ptrace(PTRACE_TRACEME). Skipped kernel dispatch (orig_rax=-1UL) to spoof unmonitored execution.");
        threat_engine_process(&ev);
        ring_buffer_push(&ev);
        return 1;
    }

    /* 2. Container Probes (e.g. access/open of /.dockerenv, /.containerenv) -> Return -ENOENT */
    if (syscall_nr == __NR_openat || syscall_nr == __NR_open ||
        syscall_nr == __NR_access || syscall_nr == __NR_faccessat || syscall_nr == 439 /* faccessat2 */ ||
        syscall_nr == __NR_stat || syscall_nr == __NR_lstat || syscall_nr == __NR_newfstatat) {
        uintptr_t path_addr = (syscall_nr == __NR_openat || syscall_nr == __NR_faccessat || syscall_nr == 439 || syscall_nr == __NR_newfstatat)
                              ? (uintptr_t)regs->rsi : (uintptr_t)regs->rdi;
        char path_buf[256];
        if (mem_read_string(tid, path_addr, path_buf, sizeof(path_buf)) > 0) {
            if (is_container_indicator_path(path_buf)) {
                regs->orig_rax = -1UL;
                regs_set(tid, regs);
                tstate->spoof_type = SPOOF_CONTAINER_ENOENT;
                g_cfg.total_spoofs++;

                telemetry_event_t ev = {
                    .timestamp_ns = systrap_get_time_ns(),
                    .pid = tid,
                    .tid = tid,
                    .syscall_nr = syscall_nr,
                    .is_exit = 0,
                    .ret_val = 0,
                    .regs = *regs,
                    .is_spoof_event = 1,
                    .is_dump_event = 0
                };
                strncpy(ev.syscall_name, syscall_get_name(syscall_nr), sizeof(ev.syscall_name) - 1);
                strncpy(ev.severity, SEV_SUSPICIOUS, sizeof(ev.severity) - 1);
                strncpy(ev.mitre_id, MITRE_T1610, sizeof(ev.mitre_id) - 1);
                strncpy(ev.mitre_technique, "Container Discovery & Evasion Cloaked", sizeof(ev.mitre_technique) - 1);
                snprintf(ev.narrative, sizeof(ev.narrative),
                         "Target probed container indicator '%s'. Injected -ENOENT to cloak containerized execution.", path_buf);
                threat_engine_process(&ev);
                ring_buffer_push(&ev);
                return 1;
            }
        }
    }

    /* 3. Neutralize TracerPid & Anti-VM artifacts in openat/open */
    if (syscall_nr == __NR_openat || syscall_nr == __NR_open) {
        uintptr_t path_addr = (syscall_nr == __NR_openat) ? (uintptr_t)regs->rsi : (uintptr_t)regs->rdi;
        char path_buf[256];
        if (mem_read_string(tid, path_addr, path_buf, sizeof(path_buf)) > 0) {
            if (is_anti_debug_path(path_buf)) {
                char fake_path[MAX_PATH_LEN];
                create_sanitized_status_file(tid, fake_path, sizeof(fake_path));
                snprintf(tstate->temp_file, sizeof(tstate->temp_file), "%s", fake_path);

                /* Write sanitized path into child stack memory below RSP */
                uintptr_t injected_addr = regs->rsp - 256;
                mem_write_string(tid, injected_addr, fake_path);

                /* Redirect argument pointer to child stack memory */
                if (syscall_nr == __NR_openat) {
                    regs->rsi = injected_addr;
                } else {
                    regs->rdi = injected_addr;
                }
                regs_set(tid, regs);
                tstate->spoof_type = SPOOF_STATUS_TRACERPID;
                g_cfg.total_spoofs++;

                telemetry_event_t ev = {
                    .timestamp_ns = systrap_get_time_ns(),
                    .pid = tid,
                    .tid = tid,
                    .syscall_nr = syscall_nr,
                    .is_exit = 0,
                    .ret_val = 0,
                    .regs = *regs,
                    .is_spoof_event = 1,
                    .is_dump_event = 0
                };
                strncpy(ev.syscall_name, (syscall_nr == __NR_openat) ? "sys_openat" : "sys_open", sizeof(ev.syscall_name) - 1);
                strncpy(ev.severity, SEV_CRITICAL, sizeof(ev.severity) - 1);
                strncpy(ev.mitre_id, MITRE_T1497_001, sizeof(ev.mitre_id) - 1);
                strncpy(ev.mitre_technique, "TracerPid Cloaking: VFS Path Injection", sizeof(ev.mitre_technique) - 1);
                snprintf(ev.narrative, sizeof(ev.narrative),
                         "Target inspected '%s'. Injected sanitized VFS path into child stack (TracerPid: 0).", path_buf);
                threat_engine_process(&ev);
                ring_buffer_push(&ev);
                return 1;
            } else if (is_anti_vm_path(path_buf)) {
                char fake_path[MAX_PATH_LEN];
                int is_cpuinfo = (strstr(path_buf, "/proc/cpuinfo") != NULL);
                if (is_cpuinfo) {
                    create_sanitized_cpuinfo_file(tid, fake_path, sizeof(fake_path));
                    tstate->spoof_type = SPOOF_CPUINFO;
                } else {
                    create_sanitized_dmi_file(tid, path_buf, fake_path, sizeof(fake_path));
                    tstate->spoof_type = SPOOF_DMI;
                }
                snprintf(tstate->temp_file, sizeof(tstate->temp_file), "%s", fake_path);

                uintptr_t injected_addr = regs->rsp - 256;
                mem_write_string(tid, injected_addr, fake_path);

                if (syscall_nr == __NR_openat) {
                    regs->rsi = injected_addr;
                } else {
                    regs->rdi = injected_addr;
                }
                regs_set(tid, regs);
                g_cfg.total_spoofs++;

                telemetry_event_t ev = {
                    .timestamp_ns = systrap_get_time_ns(),
                    .pid = tid,
                    .tid = tid,
                    .syscall_nr = syscall_nr,
                    .is_exit = 0,
                    .ret_val = 0,
                    .regs = *regs,
                    .is_spoof_event = 1,
                    .is_dump_event = 0
                };
                strncpy(ev.syscall_name, (syscall_nr == __NR_openat) ? "sys_openat" : "sys_open", sizeof(ev.syscall_name) - 1);
                strncpy(ev.severity, SEV_CRITICAL, sizeof(ev.severity) - 1);
                strncpy(ev.mitre_id, MITRE_T1497_002, sizeof(ev.mitre_id) - 1);
                strncpy(ev.mitre_technique, "Hypervisor & Anti-VM Cloaking", sizeof(ev.mitre_technique) - 1);
                snprintf(ev.narrative, sizeof(ev.narrative),
                         "Target queried VM artifact '%s'. Injected sanitized bare-metal hardware table.", path_buf);
                threat_engine_process(&ev);
                ring_buffer_push(&ev);
                return 1;
            }
        }
    }

    /* 4. Sleep Stalling Acceleration (collapse delays to 0 µs).
     *    Only a LONG sleep is treated (and scored) as stalling evasion — normal
     *    programs sleep briefly all the time (schedulers, pollers, Go runtime),
     *    so flagging every sleep produced false positives. Short sleeps are still
     *    accelerated, but recorded as an unscored INFO event. */
    if (is_sleep_stalling(syscall_nr)) {
        /* read the requested timespec: nanosleep(req=rdi), clock_nanosleep(req=rdx) */
        uintptr_t req_ptr = (syscall_nr == __NR_nanosleep)
                            ? (uintptr_t)regs->rdi : (uintptr_t)regs->rdx;
        long req_sec = 0;
        if (req_ptr) {
            struct timespec ts;
            if (mem_read(tid, req_ptr, &ts, sizeof(ts)) > 0) req_sec = (long)ts.tv_sec;
        }
        int is_stall = (req_sec >= SPOOF_SLEEP_STALL_SEC);

        regs->orig_rax = -1UL; /* Skip kernel sleep execution */
        regs_set(tid, regs);
        tstate->spoof_type = SPOOF_SLEEP_ACCEL;
        g_cfg.total_spoofs++;

        telemetry_event_t ev = {
            .timestamp_ns = systrap_get_time_ns(),
            .pid = tid,
            .tid = tid,
            .syscall_nr = syscall_nr,
            .is_exit = 0,
            .ret_val = 0,
            .regs = *regs,
            .is_spoof_event = 1,
            .is_dump_event = 0
        };
        strncpy(ev.syscall_name, (syscall_nr == __NR_nanosleep) ? "sys_nanosleep" : "sys_clock_nanosleep", sizeof(ev.syscall_name) - 1);
        if (is_stall) {
            strncpy(ev.severity, SEV_SUSPICIOUS, sizeof(ev.severity) - 1);
            strncpy(ev.mitre_id, MITRE_T1497_001, sizeof(ev.mitre_id) - 1);
            strncpy(ev.mitre_technique, "Sleep Bomb Acceleration: 0µs Bypass", sizeof(ev.mitre_technique) - 1);
            snprintf(ev.narrative, sizeof(ev.narrative),
                     "Intercepted %lds stalling sleep. Collapsed delay to 0 µs to defeat sandbox evasion.", req_sec);
        } else {
            /* Short sleep: accelerate silently, record as unscored INFO (empty
             * mitre_id => not scored, not written to the JSON threat log). */
            strncpy(ev.severity, SEV_INFO, sizeof(ev.severity) - 1);
            snprintf(ev.narrative, sizeof(ev.narrative),
                     "Accelerated short sleep (<%ds) to 0 µs.", SPOOF_SLEEP_STALL_SEC);
        }
        threat_engine_process(&ev);
        ring_buffer_push(&ev);
        return 1;
    }

    /* 5. Anti-Forensics & Self-Deletion Interception (unlink / unlinkat) */
    if (syscall_nr == __NR_unlink || syscall_nr == __NR_unlinkat) {
        uintptr_t path_addr = (syscall_nr == __NR_unlinkat) ? (uintptr_t)regs->rsi : (uintptr_t)regs->rdi;
        char path_buf[256];
        if (mem_read_string(tid, path_addr, path_buf, sizeof(path_buf)) > 0) {
            if (is_self_deletion_path(path_buf, g_cfg.child_argv ? g_cfg.child_argv[0] : NULL)) {
                telemetry_event_t ev = {
                    .timestamp_ns = systrap_get_time_ns(),
                    .pid = tid,
                    .tid = tid,
                    .syscall_nr = syscall_nr,
                    .is_exit = 0,
                    .ret_val = 0,
                    .regs = *regs,
                    .is_spoof_event = 1,
                    .is_dump_event = 0
                };
                strncpy(ev.syscall_name, (syscall_nr == __NR_unlinkat) ? "sys_unlinkat" : "sys_unlink", sizeof(ev.syscall_name) - 1);
                strncpy(ev.severity, SEV_CRITICAL, sizeof(ev.severity) - 1);
                strncpy(ev.mitre_id, MITRE_T1070_004, sizeof(ev.mitre_id) - 1);
                strncpy(ev.mitre_technique, "Indicator Removal: Binary Self-Deletion", sizeof(ev.mitre_technique) - 1);
                snprintf(ev.narrative, sizeof(ev.narrative),
                         "Target attempted binary self-deletion anti-forensics on '%s'. Intercepted and logged.", path_buf);
                threat_engine_process(&ev);
                ring_buffer_push(&ev);
            }
        }
    }

    /* 6. Anti-Forensics: File Timestomping Interception (utimensat / futimesat) */
    if (syscall_nr == 280 /* utimensat */ || syscall_nr == 261 /* futimesat */) {
        telemetry_event_t ev = {
            .timestamp_ns = systrap_get_time_ns(),
            .pid = tid,
            .tid = tid,
            .syscall_nr = syscall_nr,
            .is_exit = 0,
            .ret_val = 0,
            .regs = *regs,
            .is_spoof_event = 1,
            .is_dump_event = 0
        };
        strncpy(ev.syscall_name, (syscall_nr == 280) ? "sys_utimensat" : "sys_futimesat", sizeof(ev.syscall_name) - 1);
        strncpy(ev.severity, SEV_SUSPICIOUS, sizeof(ev.severity) - 1);
        strncpy(ev.mitre_id, MITRE_T1070_006, sizeof(ev.mitre_id) - 1);
        strncpy(ev.mitre_technique, "Indicator Removal: File Timestomping", sizeof(ev.mitre_technique) - 1);
        snprintf(ev.narrative, sizeof(ev.narrative),
                 "Target invoked utimensat to modify file timestamp metadata (anti-forensics timestomping).");
        threat_engine_process(&ev);
        ring_buffer_push(&ev);
    }

    return 0;
}

int spoof_handle_exit(pid_t tid, struct user_regs_struct *regs, thread_state_t *tstate) {
    if (!regs || !tstate) return 0;

    if (tstate->spoof_type == SPOOF_PTRACE_TRACEME) {
        regs->rax = 0; /* Inject 0 (success) return value */
        regs_set(tid, regs);
        tstate->spoof_type = SPOOF_NONE;
        return 1;
    }

    if (tstate->spoof_type == SPOOF_SLEEP_ACCEL) {
        regs->rax = 0; /* Return 0 for sleep */
        regs_set(tid, regs);
        tstate->spoof_type = SPOOF_NONE;
        return 1;
    }

    if (tstate->spoof_type == SPOOF_CONTAINER_ENOENT) {
        regs->rax = -ENOENT; /* Return -ENOENT */
        regs_set(tid, regs);
        tstate->spoof_type = SPOOF_NONE;
        return 1;
    }

    if (tstate->spoof_type == SPOOF_NET_DENY) {
        regs->rax = -ENETUNREACH; /* Return -ENETUNREACH to child */
        regs_set(tid, regs);
        tstate->spoof_type = SPOOF_NONE;
        return 1;
    }

    if (tstate->spoof_type == SPOOF_STATUS_TRACERPID ||
        tstate->spoof_type == SPOOF_CPUINFO ||
        tstate->spoof_type == SPOOF_DMI) {
        tstate->spoof_type = SPOOF_NONE;
        return 1;
    }

    return 0;
}

void spoof_cleanup_all(void) {
    /* Cleanup any temporary status / cpuinfo / dmi files */
    DIR *d = opendir("/tmp");
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, ".systrap_", 9) == 0) {
            char path[MAX_PATH_LEN];
            snprintf(path, sizeof(path), "/tmp/%s", de->d_name);
            unlink(path);
        }
    }
    closedir(d);
}