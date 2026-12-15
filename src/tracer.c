#include "systrap.h"
#include <limits.h>
#include "syscalls.h"
#include "threats.h"
#include "ringbuf.h"
#include "netpol.h"
#include "perf.h"
#include "graph.h"

static thread_state_t s_threads[MAX_THREADS];
static int s_active_threads_count = 0;

static inline size_t tid_hash(pid_t tid) {
    return ((size_t)tid * 2654435761U) & (MAX_THREADS - 1);
}

thread_state_t *tracer_get_thread(pid_t tid) {
    if (tid <= 0) return NULL;
    size_t start = tid_hash(tid);
    int empty_slot = -1;

    for (size_t i = 0; i < MAX_THREADS; i++) {
        size_t idx = (start + i) & (MAX_THREADS - 1);
        if (s_threads[idx].active && s_threads[idx].tid == tid) {
            return &s_threads[idx];
        }
        if (!s_threads[idx].active && empty_slot < 0) {
            empty_slot = (int)idx;
        }
    }

    if (empty_slot >= 0) {
        memset(&s_threads[empty_slot], 0, sizeof(thread_state_t));
        s_threads[empty_slot].tid = tid;
        s_threads[empty_slot].active = 1;
        s_threads[empty_slot].monitored = !g_cfg.isolate;
        s_threads[empty_slot].in_syscall = 0;
        s_active_threads_count++;
        return &s_threads[empty_slot];
    }
    return NULL;
}

void tracer_remove_thread(pid_t tid) {
    if (tid <= 0) return;
    size_t start = tid_hash(tid);
    for (size_t i = 0; i < MAX_THREADS; i++) {
        size_t idx = (start + i) & (MAX_THREADS - 1);
        if (s_threads[idx].active && s_threads[idx].tid == tid) {
            if (s_threads[idx].temp_file[0] != '\0') {
                unlink(s_threads[idx].temp_file);
                s_threads[idx].temp_file[0] = '\0';
            }
            s_threads[idx].active = 0;
            if (s_active_threads_count > 0) {
                s_active_threads_count--;
            }
            break;
        }
    }
}

static inline int tracer_has_active_threads(void) {
    return s_active_threads_count;
}

void tracer_reset(void) {
    for (size_t i = 0; i < MAX_THREADS; i++) {
        if (s_threads[i].active && s_threads[i].temp_file[0] != '\0') {
            unlink(s_threads[i].temp_file);
        }
    }
    memset(s_threads, 0, sizeof(s_threads));
    s_active_threads_count = 0;
}


static void tracer_handle_interactive_pause(systrap_config_t *cfg, pid_t tid) {
    if (!cfg) return;

    if (cfg->ondemand_dump_req) {
        cfg->ondemand_dump_req = 0;
        dumper_dump_anonymous_maps(tid, NULL);
    }

    while (cfg->running && cfg->is_paused) {
        if (cfg->ondemand_dump_req) {
            cfg->ondemand_dump_req = 0;
            dumper_dump_anonymous_maps(tid, NULL);
        }

        if (cfg->single_step_req) {
            cfg->single_step_req = 0;
            /* Hardware single-step: PTRACE_SINGLESTEP uses x86-64 RFLAGS.TF */
            if (ptrace(PTRACE_SINGLESTEP, tid, 0, 0) == 0) {
                int step_status = 0;
                pid_t stid = waitpid(tid, &step_status, __WALL);
                if (stid > 0 && WIFSTOPPED(step_status)) {
                    struct user_regs_struct step_regs;
                    regs_get(tid, &step_regs);

                    telemetry_event_t ev = {
                        .timestamp_ns = systrap_get_time_ns(),
                        .pid = tid,
                        .tid = tid,
                        .syscall_nr = -1,
                        .is_exit = 0,
                        .ret_val = 0,
                        .regs = step_regs,
                        .is_spoof_event = 0,
                        .is_dump_event = 0
                    };
                    snprintf(ev.syscall_name, sizeof(ev.syscall_name), "SINGLE_STEP");
                    snprintf(ev.severity, sizeof(ev.severity), "%s", SEV_NOTICE);
                    snprintf(ev.mitre_id, sizeof(ev.mitre_id), "TF_SINGLESTEP");
                    snprintf(ev.mitre_technique, sizeof(ev.mitre_technique), "Hardware RFLAGS.TF Trap");
                    snprintf(ev.narrative, sizeof(ev.narrative),
                             "Analyst single-step execution: RIP=0x%016lx | RFLAGS=0x%016lx",
                             (unsigned long)step_regs.rip, (unsigned long)step_regs.eflags);
                    ring_buffer_push(&ev);
                }
            }
        }
        usleep(10000); /* 10 ms pause loop */
    }
}

int tracer_run(systrap_config_t *cfg) {
    if (!cfg) return -1;

    /* If in interactive TUI mode and auto_run is not requested, pause at entry point */
    if (cfg->pause_at_entry && cfg->tui_enabled && !cfg->auto_run) {
        cfg->is_paused = 1;
        snprintf(cfg->tui_status_msg, sizeof(cfg->tui_status_msg),
                 "PAUSED AT ENTRY (PID %d) - Press [SPACE] to Run, [S] to Step", cfg->root_pid);
        cfg->tui_status_time_ns = systrap_get_time_ns();
    }

    /* Initialize root thread in state table */
    thread_state_t *root_th = tracer_get_thread(cfg->root_pid);
    if (root_th) {
        root_th->tgid = cfg->root_pid;
        if (!cfg->isolate) forensic_graph_on_process_spawn(0, cfg->root_pid, "main");
    }

    /* Initialize hardware performance counters for root process */
    hpc_init(cfg->root_pid);
    int hpc_anomaly_reported = 0;

    int status = 0;
    int root_exited = 0;

    while (cfg->running && tracer_has_active_threads() > 0) {
        pid_t tid = waitpid(-1, &status, __WALL);
        if (tid < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) break; /* No more children */
            perror("[-] waitpid error");
            break;
        }

        /* 1. Process / Thread Exited */
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (tid == cfg->root_pid) {
                root_exited = 1;
                cfg->child_exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : (128 + WTERMSIG(status));
            }
            thread_state_t *exiting = tracer_get_thread(tid);
            int monitored = exiting && exiting->monitored;
            if (!monitored) {
                tracer_remove_thread(tid);
                continue;
            }
            limon_on_exit(tid);
            net_policy_on_exit(tid);
            threat_engine_on_exit(tid);
            forensic_graph_on_process_exit(tid, WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
            tracer_remove_thread(tid);

            telemetry_event_t ev = {
                .timestamp_ns = systrap_get_time_ns(),
                .pid = tid,
                .tid = tid,
                .syscall_nr = -1,
                .is_exit = 1,
                .ret_val = WIFEXITED(status) ? WEXITSTATUS(status) : -1,
                .is_spoof_event = 0,
                .is_dump_event = 0
            };
            snprintf(ev.syscall_name, sizeof(ev.syscall_name), "process_exit");
            snprintf(ev.severity, sizeof(ev.severity), "%s", SEV_INFO);
            snprintf(ev.narrative, sizeof(ev.narrative),
                     "Process TID %d terminated with exit code %d", tid, cfg->child_exit_code);
            ring_buffer_push(&ev);
            continue;
        }

        /* 2. Ptrace Event Trapping (fork, vfork, clone, exec, exit) */
        if (WIFSTOPPED(status)) {
            int ptrace_event = (status >> 16);

            if (ptrace_event == PTRACE_EVENT_FORK ||
                ptrace_event == PTRACE_EVENT_VFORK ||
                ptrace_event == PTRACE_EVENT_CLONE) {
                unsigned long new_pid = 0;
                ptrace(PTRACE_GETEVENTMSG, tid, 0, &new_pid);
                if (new_pid > 0) {
                    thread_state_t *parent = tracer_get_thread(tid);
                    int monitored = parent && parent->monitored;
                    if (monitored) {
                        limon_on_fork(tid, (pid_t)new_pid);
                        forensic_graph_on_process_spawn(tid, (pid_t)new_pid, "worker");
                    }
                    thread_state_t *new_th = tracer_get_thread((pid_t)new_pid);
                    if (new_th) {
                        new_th->monitored = monitored;
                        new_th->tgid = tid;
                        new_th->in_syscall = 0;
                    }
                }
                ptrace(PTRACE_SYSCALL, tid, 0, 0);
                continue;
            }

            if (ptrace_event == PTRACE_EVENT_EXEC) {
                thread_state_t *executing = tracer_get_thread(tid);
                if (!cfg->isolate && !cfg->analysis_pid && tid == cfg->root_pid)
                    cfg->analysis_pid = tid;
                if (executing && executing->target_exec_pending) {
                    executing->target_exec_pending = 0;
                    executing->monitored = 1;
                    executing->in_syscall = 1; /* exec syscall exit follows this event */
                    cfg->analysis_pid = tid;
                    limon_register_root(tid);
                    forensic_graph_on_process_spawn(0, tid, cfg->target_basename);
                    hpc_init(tid);
                    telemetry_event_t started = {
                        .timestamp_ns = systrap_get_time_ns(), .pid = tid, .tid = tid,
                        .syscall_nr = -1
                    };
                    snprintf(started.syscall_name, sizeof(started.syscall_name), "target_start");
                    snprintf(started.severity, sizeof(started.severity), "%s", SEV_INFO);
                    snprintf(started.narrative, sizeof(started.narrative), "Target execution started inside sandbox");
                    ring_buffer_push(&started);
                }
            }
            if (ptrace_event == PTRACE_EVENT_EXEC || ptrace_event == PTRACE_EVENT_EXIT) {
                ptrace(PTRACE_SYSCALL, tid, 0, 0);
                continue;
            }

            /* 3. Syscall Stops (Guaranteed by PTRACE_O_TRACESYSGOOD) */
            if (WSTOPSIG(status) == (SIGTRAP | 0x80)) {
                thread_state_t *tstate = tracer_get_thread(tid);
                if (!tstate) {
                    ptrace(PTRACE_SYSCALL, tid, 0, 0);
                    continue;
                }

                struct user_regs_struct regs;
                regs_get(tid, &regs);

                /* Self-healing desynchronization prevention:
                 * If in_syscall is marked active but the kernel delivers a stop where
                 * orig_rax != tstate->orig_rax and rax == -ENOSYS, a previous syscall
                 * exit was aborted or skipped.
                 * NOTE: Intentionally spoofed/skipped syscalls have orig_rax == -1UL and
                 * spoof_type != SPOOF_NONE; they are legitimate exit stops and must not be reset.
                 */
                if (!tstate->spoof_type && regs.orig_rax != (unsigned long)-1UL &&
                    tstate->in_syscall == 1 && regs.orig_rax != tstate->orig_rax && (long)regs.rax == -ENOSYS) {
                    tstate->in_syscall = 0;
                }

                if (!tstate->monitored) {
                    /* Trace sandbox setup for lifecycle control, but do not score,
                     * spoof, dump, or publish it as target behavior. Activate only
                     * after a successful exec of the requested target. */
                    if ((long)regs.orig_rax == __NR_execve && (long)regs.rax == -ENOSYS && !cfg->analysis_pid) {
                        char candidate[MAX_PATH_LEN] = {0};
                        char resolved_candidate[PATH_MAX], resolved_target[PATH_MAX];
                        mem_read_string(tid, regs.rdi, candidate, sizeof(candidate));
                        const char *requested = cfg->child_argv[0];
                        int match = strcmp(candidate, requested) == 0;
                        if (!match && realpath(candidate, resolved_candidate) && realpath(requested, resolved_target))
                            match = strcmp(resolved_candidate, resolved_target) == 0;
                        if (!match && !strchr(requested, '/')) {
                            const char *base = strrchr(candidate, '/');
                            match = strcmp(base ? base + 1 : candidate, requested) == 0;
                        }
                        tstate->target_exec_pending = match;
                        tstate->orig_rax = regs.orig_rax;
                    }
                    ptrace(PTRACE_SYSCALL, tid, 0, 0);
                    continue;
                }

                if (tstate->in_syscall == 0) {
                    /* --- SYSCALL ENTRY --- */
                    tstate->orig_rax = regs.orig_rax;
                    tstate->args[0] = regs.rdi;
                    tstate->args[1] = regs.rsi;
                    tstate->args[2] = regs.rdx;
                    tstate->args[3] = regs.r10;
                    tstate->args[4] = regs.r8;
                    tstate->args[5] = regs.r9;
                    tstate->entry_time_ns = systrap_get_time_ns();
                    cfg->total_syscalls++;

                    /* Check Anti-Debugging & Stalling Spoofing */
                    int spoofed = 0;
                    if (cfg->auto_spoof) {
                        spoofed = spoof_handle_entry(tid, &regs, tstate);
                    }

                    /* Check Dynamic W^X Memory Unpacking (mprotect PROT_EXEC) */
                    telemetry_event_t dump_ev;
                    int dumped = dumper_inspect_mprotect(tid, &regs, tstate, &dump_ev);

                    /* Check Fileless In-RAM Execution (execveat / memfd exec) */
                    int fileless_dumped = 0;
                    if (!dumped) {
                        fileless_dumped = dumper_inspect_fileless_execveat(tid, &regs, tstate, &dump_ev);
                    }

                    /* Sample Hardware Performance Counters for microarchitectural loop anomalies */
                    if (!hpc_anomaly_reported && (cfg->total_syscalls % 32 == 0)) {
                        hpc_stats_t st;
                        hpc_sample(&st);
                        if (st.crypto_loop_detected) {
                            hpc_anomaly_reported = 1;
                            telemetry_event_t ev = {
                                .timestamp_ns = systrap_get_time_ns(),
                                .pid = tid,
                                .tid = tid,
                                .syscall_nr = -1,
                                .is_exit = 0,
                                .ret_val = 0,
                                .regs = regs,
                                .is_spoof_event = 0,
                                .is_dump_event = 0
                            };
                            snprintf(ev.thread_name, sizeof(ev.thread_name), "%s", tstate->thread_name);
                            snprintf(ev.syscall_name, sizeof(ev.syscall_name), "hpc_pmu");
                            strncpy(ev.severity, SEV_SUSPICIOUS, sizeof(ev.severity) - 1);
                            strncpy(ev.mitre_id, MITRE_T1027, sizeof(ev.mitre_id) - 1);
                            strncpy(ev.mitre_technique, "Microarchitectural Decryption Anomaly", sizeof(ev.mitre_technique) - 1);
                            snprintf(ev.narrative, sizeof(ev.narrative),
                                     "Hardware PMU anomaly: IPC=%.2f, BranchMiss=%.1f%%, CacheMiss=%.1f%% (In-RAM Decryption/Unpacking Loop)",
                                     st.ipc, st.branch_miss_rate, st.cache_miss_rate);
                            threat_engine_process(&ev);
                            ring_buffer_push(&ev);
                        }
                    }

                    /* If not already pushed by spoof or dumper, evaluate standard threat matrix */
                    if (!spoofed && !dumped && !fileless_dumped) {
                        telemetry_event_t ev = {
                            .timestamp_ns = tstate->entry_time_ns,
                            .pid = tid,
                            .tid = tid,
                            .syscall_nr = (long)tstate->orig_rax,
                            .is_exit = 0,
                            .ret_val = 0,
                            .regs = regs,
                            .is_spoof_event = 0,
                            .is_dump_event = 0
                        };
                        snprintf(ev.thread_name, sizeof(ev.thread_name), "%s", tstate->thread_name);
                        const char *name = syscall_get_name((long)tstate->orig_rax);
                        strncpy(ev.syscall_name, name, sizeof(ev.syscall_name) - 1);

                        threat_engine_process(&ev);
                        ring_buffer_push(&ev);
                    }

                    tstate->in_syscall = 1;
                    tracer_handle_interactive_pause(cfg, tid);
                    if (cfg->delay_ms > 0 && !cfg->is_paused) {
                        usleep((useconds_t)cfg->delay_ms * 1000);
                    }
                    ptrace(PTRACE_SYSCALL, tid, 0, 0);
                } else {
                    /* --- SYSCALL EXIT --- */
                    if (cfg->auto_spoof) {
                        spoof_handle_exit(tid, &regs, tstate);
                    }

                    telemetry_event_t ev = {
                        .timestamp_ns = systrap_get_time_ns(),
                        .pid = tid,
                        .tid = tid,
                        .syscall_nr = (long)tstate->orig_rax,
                        .is_exit = 1,
                        .ret_val = (long)regs.rax,
                        .regs = regs,
                        .is_spoof_event = 0,
                        .is_dump_event = 0
                    };
                    const char *name = syscall_get_name((long)tstate->orig_rax);
                    strncpy(ev.syscall_name, name, sizeof(ev.syscall_name) - 1);

                    ring_buffer_push(&ev);

                    tstate->in_syscall = 0;
                    tracer_handle_interactive_pause(cfg, tid);
                    if (cfg->delay_ms > 0 && !cfg->is_paused) {
                        usleep((useconds_t)cfg->delay_ms * 1000);
                    }
                    ptrace(PTRACE_SYSCALL, tid, 0, 0);
                }
                continue;
            }

            /* 4. Target Signal Delivery */
            int sig = WSTOPSIG(status);
            /* Check if SIGSEGV was caused by RDTSC hardware trapping */
            if (sig == SIGSEGV && cfg->auto_spoof) {
                struct user_regs_struct regs;
                regs_get(tid, &regs);
                unsigned char code[4] = {0};
                if (mem_read(tid, regs.rip, code, 3) >= 2) {
                    if (code[0] == 0x0f && code[1] == 0x31) {
                        /* RDTSC instruction */
                        thread_state_t *tstate = tracer_get_thread(tid);
                        if (tstate) {
                            if (tstate->simulated_tsc == 0) {
                                tstate->simulated_tsc = 5000000000ULL;
                            }
                            regs.rax = tstate->simulated_tsc & 0xffffffff;
                            regs.rdx = (tstate->simulated_tsc >> 32) & 0xffffffff;
                            tstate->simulated_tsc += 20;
                            regs.rip += 2;
                            regs_set(tid, &regs);
                            if (tstate->monitored) cfg->total_spoofs++;

                            telemetry_event_t ev = {
                                .timestamp_ns = systrap_get_time_ns(),
                                .pid = tid,
                                .tid = tid,
                                .syscall_nr = -1,
                                .is_exit = 0,
                                .ret_val = 0,
                                .regs = regs,
                                .is_spoof_event = 1,
                                .is_dump_event = 0
                            };
                            snprintf(ev.thread_name, sizeof(ev.thread_name), "%s", tstate->thread_name);
                            snprintf(ev.syscall_name, sizeof(ev.syscall_name), "rdtsc");
                            strncpy(ev.severity, SEV_SUSPICIOUS, sizeof(ev.severity) - 1);
                            strncpy(ev.mitre_id, MITRE_T1497_003, sizeof(ev.mitre_id) - 1);
                            strncpy(ev.mitre_technique, "RDTSC Timing Attack Defeated", sizeof(ev.mitre_technique) - 1);
                            snprintf(ev.narrative, sizeof(ev.narrative),
                                     "RDTSC hardware trap intercepted. Spoofed normalized delta (+20 cycles) to defeat timing analysis.");
                            if (tstate->monitored) {
                                threat_engine_process(&ev);
                                ring_buffer_push(&ev);
                            }

                            ptrace(PTRACE_SYSCALL, tid, 0, 0);
                            continue;
                        }
                    } else if (code[0] == 0x0f && code[1] == 0x01 && code[2] == 0xf9) {
                        /* RDTSCP instruction */
                        thread_state_t *tstate = tracer_get_thread(tid);
                        if (tstate) {
                            if (tstate->simulated_tsc == 0) {
                                tstate->simulated_tsc = 5000000000ULL;
                            }
                            regs.rax = tstate->simulated_tsc & 0xffffffff;
                            regs.rdx = (tstate->simulated_tsc >> 32) & 0xffffffff;
                            regs.rcx = 0;
                            tstate->simulated_tsc += 20;
                            regs.rip += 3;
                            regs_set(tid, &regs);
                            if (tstate->monitored) cfg->total_spoofs++;

                            telemetry_event_t ev = {
                                .timestamp_ns = systrap_get_time_ns(),
                                .pid = tid,
                                .tid = tid,
                                .syscall_nr = -1,
                                .is_exit = 0,
                                .ret_val = 0,
                                .regs = regs,
                                .is_spoof_event = 1,
                                .is_dump_event = 0
                            };
                            snprintf(ev.thread_name, sizeof(ev.thread_name), "%s", tstate->thread_name);
                            snprintf(ev.syscall_name, sizeof(ev.syscall_name), "rdtscp");
                            strncpy(ev.severity, SEV_SUSPICIOUS, sizeof(ev.severity) - 1);
                            strncpy(ev.mitre_id, MITRE_T1497_003, sizeof(ev.mitre_id) - 1);
                            strncpy(ev.mitre_technique, "RDTSCP Timing Attack Defeated", sizeof(ev.mitre_technique) - 1);
                            snprintf(ev.narrative, sizeof(ev.narrative),
                                     "RDTSCP hardware trap intercepted. Spoofed normalized delta (+20 cycles) to defeat timing analysis.");
                            if (tstate->monitored) {
                                threat_engine_process(&ev);
                                ring_buffer_push(&ev);
                            }

                            ptrace(PTRACE_SYSCALL, tid, 0, 0);
                            continue;
                        }
                    }
                }
            }
            /* Discard internal SIGSTOP from initialization or pause toggle */
            if (sig == SIGSTOP) {
                tracer_handle_interactive_pause(cfg, tid);
                ptrace(PTRACE_SYSCALL, tid, 0, 0);
            } else {
                /* Forward legitimate signals to target */
                ptrace(PTRACE_SYSCALL, tid, 0, (void *)(long)sig);
            }
        }
    }

    /* A stop request must not leave traced descendants running after detach. */
    if (!cfg->running) {
        for (size_t i = 0; i < MAX_THREADS; i++) {
            if (s_threads[i].active) kill(s_threads[i].tid, SIGKILL);
        }
        while (1) {
            pid_t dead = waitpid(-1, &status, __WALL);
            if (dead < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (WIFSTOPPED(status)) ptrace(PTRACE_CONT, dead, 0, (void *)(long)SIGKILL);
        }
        tracer_reset();
    }
    hpc_cleanup();

    if (cfg->tui_enabled && !cfg->batch_mode) {
        cfg->target_completed = 1;
        snprintf(cfg->tui_status_msg, sizeof(cfg->tui_status_msg),
                 "FINISHED: EXIT %d (Risk: %d/100 %s)",
                 cfg->child_exit_code, cfg->current_threat_score, cfg->current_threat_level);
        cfg->tui_status_time_ns = systrap_get_time_ns();
    }

    (void)root_exited;
    return 0;
}
