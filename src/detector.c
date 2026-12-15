#include "systrap.h"
#include "threats.h"
#include "syscalls.h"
#include "ringbuf.h"
#include "netpol.h"
#include "netparse.h"
#include "scanner.h"
#include "graph.h"

static char s_report_path[MAX_PATH_LEN] = "systrap_report.json";
static FILE *s_report_file = NULL;
static pthread_mutex_t s_report_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t s_reported_events = 0;

static struct {
    int recon_seen;
    int anti_debug_seen;
    int anti_vm_seen;
    int timing_seen;
    int cred_seen;
    int wx_dump_seen;
    int fileless_seen;
    int injection_seen;
    int c2_seen;
    int exfil_seen;
    int dga_seen;
    int revshell_seen;
    int shell_exec_seen;
    int codegen_seen;
    int anti_forensics_seen;
    int current_score;
    char current_level[32];
} s_threat_state;

/* ── Per-process behavioural correlation (reverse shell / stager kill chain) ── */
#define MAX_CORR 256
typedef struct {
    pid_t pid;
    int   used;
    int   networked;        /* did connect()/socket() */
    int   wrote_file;       /* created/opened a file for writing */
    int   dup_stdio;        /* redirected a fd onto stdin/out/err */
    int   reported_revshell;
    int   reported_stager;
} proc_corr_t;
static proc_corr_t s_corr[MAX_CORR];
static size_t s_corr_count = 0;

static proc_corr_t *corr_get(pid_t pid) {
    int free_slot = -1;
    for (size_t i = 0; i < s_corr_count; i++) {
        if (s_corr[i].used && s_corr[i].pid == pid) return &s_corr[i];
        if (!s_corr[i].used && free_slot < 0) free_slot = (int)i;
    }
    /* Reuse a slot freed by threat_engine_on_exit before growing — prevents the
     * table from saturating on fork-heavy targets and stops a reused PID from
     * inheriting a dead process's networked/wrote_file flags (false stager). */
    if (free_slot >= 0) {
        proc_corr_t *c = &s_corr[free_slot];
        memset(c, 0, sizeof(*c));
        c->used = 1; c->pid = pid;
        return c;
    }
    if (s_corr_count < MAX_CORR) {
        proc_corr_t *c = &s_corr[s_corr_count++];
        memset(c, 0, sizeof(*c));
        c->used = 1; c->pid = pid;
        return c;
    }
    return NULL;
}

/* Called from the tracer when a traced task exits; frees its correlation slot.
 * (corr state is tracer-thread-only, so no lock is needed.) */
void threat_engine_on_exit(pid_t pid) {
    for (size_t i = 0; i < s_corr_count; i++)
        if (s_corr[i].used && s_corr[i].pid == pid) { s_corr[i].used = 0; break; }
}

/* ── Syscall-frequency histogram (surfaced in the report) ──────────────────── */
#define SYSCALL_HIST_SIZE 512
static uint32_t s_syscall_hist[SYSCALL_HIST_SIZE];

/* Snapshot the per-syscall counters. The histogram is written (unlocked) only by
 * the tracer thread; call this ONLY after tracing has finished (tracer_run
 * returned and the render thread joined), i.e. single-threaded — so no lock is
 * needed and none is taken (the previous lock protected nothing against the
 * unlocked writer and was misleading). */
void threat_engine_syscall_hist(uint32_t *out, size_t n) {
    if (!out) return;
    size_t m = n < SYSCALL_HIST_SIZE ? n : SYSCALL_HIST_SIZE;
    memcpy(out, s_syscall_hist, m * sizeof(uint32_t));
}

static void json_escape(const char *in, char *out, size_t max_out) {
    if (!in || !out || max_out == 0) return;
    size_t j = 0;
    for (size_t i = 0; in[i] != '\0'; i++) {
        if (j + 7 >= max_out) break;   /* reserve room for the longest escape (\u00xx) + NUL */
        unsigned char c = (unsigned char)in[i];
        if (c == '"') {
            out[j++] = '\\';
            out[j++] = '"';
        } else if (c == '\\') {
            out[j++] = '\\';
            out[j++] = '\\';
        } else if (c == '\n') {
            out[j++] = '\\';
            out[j++] = 'n';
        } else if (c == '\r') {
            out[j++] = '\\';
            out[j++] = 'r';
        } else if (c == '\t') {
            out[j++] = '\\';
            out[j++] = 't';
        } else if (c == '<' || c == '>') {
            /* Escape as </> so a malware-controlled narrative can never
             * form a literal </script> that breaks out when embedded in HTML. */
            out[j++] = '\\'; out[j++] = 'u'; out[j++] = '0'; out[j++] = '0';
            out[j++] = '3'; out[j++] = (c == '<') ? 'c' : 'e';
        } else if (c >= 32) {
            out[j++] = c;
        }
    }
    out[j] = '\0';
}

void threat_engine_init(const char *report_path) {
    pthread_mutex_lock(&s_report_lock);
    if (report_path && report_path[0] != '\0') {
        strncpy(s_report_path, report_path, sizeof(s_report_path) - 1);
        s_report_path[sizeof(s_report_path) - 1] = '\0';
    }

    memset(&s_threat_state, 0, sizeof(s_threat_state));
    strncpy(s_threat_state.current_level, "CLEAN", sizeof(s_threat_state.current_level) - 1);
    g_cfg.current_threat_score = 0;
    strncpy(g_cfg.current_threat_level, "CLEAN", sizeof(g_cfg.current_threat_level) - 1);

    s_report_file = fopen(s_report_path, "we");
    if (s_report_file) {
        fputs("[\n", s_report_file);
        fflush(s_report_file);
    }
    s_reported_events = 0;
    pthread_mutex_unlock(&s_report_lock);
}

void threat_engine_get_score(int *out_score, char *out_level, size_t max_level_len) {
    pthread_mutex_lock(&s_report_lock);
    if (out_score) *out_score = s_threat_state.current_score;
    if (out_level && max_level_len > 0) {
        strncpy(out_level, s_threat_state.current_level, max_level_len - 1);
        out_level[max_level_len - 1] = '\0';
    }
    pthread_mutex_unlock(&s_report_lock);
}

static void update_risk_score(const char *mitre_id) {
    if (!mitre_id || mitre_id[0] == '\0') return;

    if (strcmp(mitre_id, MITRE_T1082) == 0 || strcmp(mitre_id, MITRE_T1057) == 0 || strcmp(mitre_id, MITRE_T1106) == 0) {
        s_threat_state.recon_seen++;
    } else if (strcmp(mitre_id, MITRE_T1497_001) == 0) {
        s_threat_state.anti_debug_seen++;
    } else if (strcmp(mitre_id, MITRE_T1497_002) == 0 || strcmp(mitre_id, MITRE_T1610) == 0) {
        s_threat_state.anti_vm_seen++;
    } else if (strcmp(mitre_id, MITRE_T1497_003) == 0) {
        s_threat_state.timing_seen++;
    } else if (strcmp(mitre_id, MITRE_T1003_008) == 0) {
        s_threat_state.cred_seen++;
    } else if (strcmp(mitre_id, MITRE_T1027_002) == 0) {
        s_threat_state.wx_dump_seen++;
    } else if (strcmp(mitre_id, MITRE_T1027) == 0) {
        s_threat_state.codegen_seen++;
    } else if (strcmp(mitre_id, MITRE_T1620) == 0) {
        s_threat_state.fileless_seen++;
    } else if (strcmp(mitre_id, MITRE_T1055) == 0 || strcmp(mitre_id, MITRE_T1055_008) == 0) {
        s_threat_state.injection_seen++;
    } else if (strcmp(mitre_id, MITRE_T1071_001) == 0) {
        s_threat_state.c2_seen++;
    } else if (strcmp(mitre_id, MITRE_T1041) == 0 || strcmp(mitre_id, MITRE_T1048) == 0) {
        s_threat_state.exfil_seen++;
    } else if (strcmp(mitre_id, MITRE_T1568_002) == 0) {
        s_threat_state.dga_seen++;
    } else if (strcmp(mitre_id, MITRE_T1059) == 0) {
        s_threat_state.revshell_seen++;
    } else if (strcmp(mitre_id, MITRE_T1059_004) == 0) {
        s_threat_state.shell_exec_seen++;
    } else if (strcmp(mitre_id, MITRE_T1070_004) == 0 || strcmp(mitre_id, MITRE_T1070_006) == 0) {
        s_threat_state.anti_forensics_seen++;
    }

    int score = 0;
    if (s_threat_state.recon_seen > 0) score += 5;
    if (s_threat_state.anti_debug_seen > 0) score += 25;
    if (s_threat_state.anti_vm_seen > 0) score += 25;
    /* RDTSC timing alone is weak: glibc/CRT use it routinely, so a stray read is
     * not evasion. Give it a light standalone weight; it becomes significant only
     * via the evasion-combo bonus below (RDTSC + anti-debug/anti-VM = real
     * sandbox-detection). This keeps benign binaries (e.g. /bin/true) CLEAN. */
    if (s_threat_state.timing_seen > 0) score += 10;
    if (s_threat_state.cred_seen > 0) score += 30;
    if (s_threat_state.wx_dump_seen > 0) score += 30;
    if (s_threat_state.fileless_seen > 0) score += 35;
    if (s_threat_state.injection_seen > 0) score += 35;
    if (s_threat_state.c2_seen > 0) score += 20;
    if (s_threat_state.exfil_seen > 0) score += 30;
    if (s_threat_state.dga_seen > 0) score += 20;
    if (s_threat_state.revshell_seen > 0) score += 35;
    /* Shell/interpreter execution is notable but common in benign tooling, so a
     * modest standalone weight (not part of the combos). */
    if (s_threat_state.shell_exec_seen > 0) score += 10;
    /* JIT-style dynamic code generation (W^X without ELF/shellcode): noted, not alarming. */
    if (s_threat_state.codegen_seen > 0) score += 5;
    if (s_threat_state.anti_forensics_seen > 0) score += 20;

    /* RDTSC timing is deliberately excluded from the evasion-combo trigger:
     * JIT runtimes (V8/Node, Go) and glibc read the TSC constantly, so letting a
     * timer read satisfy "evasion" turned hello-world JITs into MALICIOUS. Real
     * evasion needs anti-debug or anti-VM behaviour. */
    int has_evasion = (s_threat_state.anti_debug_seen || s_threat_state.anti_vm_seen);
    int has_exec = (s_threat_state.wx_dump_seen || s_threat_state.fileless_seen || s_threat_state.injection_seen || s_threat_state.revshell_seen);
    int has_impact = (s_threat_state.c2_seen || s_threat_state.exfil_seen || s_threat_state.revshell_seen || s_threat_state.cred_seen || s_threat_state.anti_forensics_seen);

    if (has_evasion && has_exec) score += 15;
    if (has_exec && has_impact) score += 15;
    if (score > 100) score = 100;

    s_threat_state.current_score = score;
    if (score == 0) {
        strncpy(s_threat_state.current_level, "CLEAN", sizeof(s_threat_state.current_level) - 1);
    } else if (score < 25) {
        strncpy(s_threat_state.current_level, "LOW", sizeof(s_threat_state.current_level) - 1);
    } else if (score < 50) {
        strncpy(s_threat_state.current_level, "SUSPICIOUS", sizeof(s_threat_state.current_level) - 1);
    } else if (score < 75) {
        strncpy(s_threat_state.current_level, "MALICIOUS", sizeof(s_threat_state.current_level) - 1);
    } else {
        strncpy(s_threat_state.current_level, "CRITICAL", sizeof(s_threat_state.current_level) - 1);
    }

    g_cfg.current_threat_score = score;
    snprintf(g_cfg.current_threat_level, sizeof(g_cfg.current_threat_level), "%s", s_threat_state.current_level);
}

/* Track network/file/dup behaviour and emit reverse-shell / stager verdicts.
 * Runs BEFORE the main categorization switch; if it sets a verdict, the switch
 * (gated on empty mitre_id) defers to it. */
static void update_correlation(telemetry_event_t *ev) {
    long nr = ev->syscall_nr;
    proc_corr_t *c = corr_get(ev->pid);
    if (!c) return;

    if (nr == __NR_connect || nr == 41 /* socket */) {
        c->networked = 1;
    } else if (nr == __NR_open || nr == __NR_openat) {
        unsigned long flags = (nr == __NR_openat) ? (unsigned long)ev->regs.rdx
                                                  : (unsigned long)ev->regs.rsi;
        if (flags & (O_WRONLY | O_RDWR | O_CREAT)) c->wrote_file = 1;
    } else if (nr == 33 /* dup2 */ || nr == 292 /* dup3 */) {
        unsigned long newfd = (unsigned long)ev->regs.rsi;  /* dup2(old,new)/dup3(old,new,flags) */
        if (newfd <= 2) {
            c->dup_stdio = 1;
            if (c->networked && !c->reported_revshell && ev->mitre_id[0] == '\0') {
                c->reported_revshell = 1;
                strncpy(ev->severity, SEV_CRITICAL, sizeof(ev->severity) - 1);
                strncpy(ev->mitre_id, MITRE_T1059, sizeof(ev->mitre_id) - 1);
                strncpy(ev->mitre_technique, "Reverse Shell: Socket-to-StdIO Redirection",
                        sizeof(ev->mitre_technique) - 1);
                snprintf(ev->narrative, sizeof(ev->narrative),
                         "Reverse-shell signature: fd %lu duplicated onto %s after network activity "
                         "(dup%s redirecting I/O to a socket)",
                         (unsigned long)ev->regs.rdi,
                         newfd == 0 ? "STDIN" : newfd == 1 ? "STDOUT" : "STDERR",
                         nr == 292 ? "3" : "2");
            }
        }
    } else if (nr == __NR_execve || nr == 322 /* execveat */) {
        if (c->networked && c->wrote_file && !c->reported_stager && ev->mitre_id[0] == '\0') {
            c->reported_stager = 1;
            strncpy(ev->severity, SEV_CRITICAL, sizeof(ev->severity) - 1);
            strncpy(ev->mitre_id, MITRE_T1059, sizeof(ev->mitre_id) - 1);
            strncpy(ev->mitre_technique, "Stager Kill-Chain: Download-Drop-Execute",
                    sizeof(ev->mitre_technique) - 1);
            snprintf(ev->narrative, sizeof(ev->narrative),
                     "Stager pattern: process networked, wrote a file to disk, then invoked exec "
                     "(classic download -> drop -> execute chain)");
        }
    }
}

void threat_engine_process(telemetry_event_t *ev) {
    if (!ev) return;

    /* Syscall-frequency histogram (entry events only). */
    if (ev->is_exit == 0 && ev->syscall_nr >= 0 && ev->syscall_nr < SYSCALL_HIST_SIZE)
        s_syscall_hist[ev->syscall_nr]++;

    /* Behavioural correlation (may set a reverse-shell / stager verdict). */
    if (ev->is_exit == 0)
        update_correlation(ev);

    /* Handle thread name configuration via prctl(PR_SET_NAME) */
    if (ev->syscall_nr == 157 /* prctl */ && ev->regs.rdi == 15 /* PR_SET_NAME */) {
        char thread_name_buf[32] = {0};
        if (mem_read_string(ev->pid, (uintptr_t)ev->regs.rsi, thread_name_buf, sizeof(thread_name_buf)) > 0) {
            limon_on_thread_name(ev->tid, thread_name_buf);
            snprintf(ev->thread_name, sizeof(ev->thread_name), "%s", thread_name_buf);
        }
    }

    /* If not already categorized by spoof or dumper */
    if (ev->mitre_id[0] == '\0') {
        long nr = ev->syscall_nr;

        if (nr == __NR_execve || nr == 322 /* execveat */) {
            uintptr_t path_addr = (nr == __NR_execve) ? (uintptr_t)ev->regs.rdi : (uintptr_t)ev->regs.rsi;
            char path_buf[256];
            if (mem_read_string(ev->pid, path_addr, path_buf, sizeof(path_buf)) > 0) {
                if (nr == 322 || strstr(path_buf, "/proc/self/fd/") || strstr(path_buf, "/fd/")) {
                    strncpy(ev->severity, SEV_CRITICAL, sizeof(ev->severity) - 1);
                    strncpy(ev->mitre_id, MITRE_T1620, sizeof(ev->mitre_id) - 1);
                    strncpy(ev->mitre_technique, "Fileless In-RAM Execution", sizeof(ev->mitre_technique) - 1);
                    snprintf(ev->narrative, sizeof(ev->narrative),
                             "Target invoked %s on fileless descriptor: '%s'", (nr == 322) ? "execveat" : "execve", path_buf);
                } else {
                    /* If this is the initial launch of the root target binary itself by the loader, ignore it */
                    if (g_cfg.child_argv && g_cfg.child_argv[0] &&
                        (strcmp(path_buf, g_cfg.child_argv[0]) == 0 || strstr(g_cfg.child_argv[0], path_buf) != NULL) &&
                        s_reported_events == 0) {
                        return;
                    }
                    strncpy(ev->severity, SEV_SUSPICIOUS, sizeof(ev->severity) - 1);
                    strncpy(ev->mitre_id, MITRE_T1059_004, sizeof(ev->mitre_id) - 1);
                    strncpy(ev->mitre_technique, "Unix Shell & Command Execution", sizeof(ev->mitre_technique) - 1);
                    snprintf(ev->narrative, sizeof(ev->narrative),
                             "Target invoked execve on binary: '%s'", path_buf);
                }
            }
        } else if (nr == __NR_openat || nr == __NR_open) {
            uintptr_t path_addr = (nr == __NR_openat) ? (uintptr_t)ev->regs.rsi : (uintptr_t)ev->regs.rdi;
            char path_buf[256];
            if (mem_read_string(ev->pid, path_addr, path_buf, sizeof(path_buf)) > 0) {
                if (strstr(path_buf, "/etc/shadow") || strstr(path_buf, "id_rsa") || strstr(path_buf, "id_ed25519")) {
                    strncpy(ev->severity, SEV_CRITICAL, sizeof(ev->severity) - 1);
                    strncpy(ev->mitre_id, MITRE_T1003_008, sizeof(ev->mitre_id) - 1);
                    strncpy(ev->mitre_technique, "OS Credential Dumping: Sensitive Files", sizeof(ev->mitre_technique) - 1);
                    snprintf(ev->narrative, sizeof(ev->narrative),
                             "Unauthorized access to sensitive credential store: '%s'", path_buf);
                } else if (strstr(path_buf, "/etc/passwd")) {
                    strncpy(ev->severity, SEV_SUSPICIOUS, sizeof(ev->severity) - 1);
                    strncpy(ev->mitre_id, MITRE_T1003_008, sizeof(ev->mitre_id) - 1);
                    strncpy(ev->mitre_technique, "User Account Discovery", sizeof(ev->mitre_technique) - 1);
                    snprintf(ev->narrative, sizeof(ev->narrative),
                             "Target opened account registry: '%s'", path_buf);
                }
            }
        } else if (nr == __NR_connect) {
            /* Keep the process-tree C2 endpoint log (display) ... */
            char c2_buf[64];
            int decoded = limon_inspect_connect(ev->pid, &ev->regs, c2_buf, sizeof(c2_buf));

            /* ... but let the connection-legitimacy engine decide if it's FAIR. */
            net_assessment_t na;
            if (net_policy_assess_connect(ev->pid, &ev->regs, &na)) {
                const char *verdict_str =
                    (na.verdict == NET_VERDICT_MALICIOUS)  ? "MALICIOUS" :
                    (na.verdict == NET_VERDICT_SUSPICIOUS) ? "SUSPICIOUS" :
                    (na.verdict == NET_VERDICT_BENIGN)     ? "FAIR" : "INFO";

                snprintf(ev->severity, sizeof(ev->severity), "%s", na.severity);

                if (na.verdict == NET_VERDICT_BENIGN || na.verdict == NET_VERDICT_INFO) {
                    /* Fair/benign traffic is recorded for forensics but scores 0:
                     * generic T1071 is deliberately NOT a scored category. */
                    strncpy(ev->mitre_id, MITRE_T1071, sizeof(ev->mitre_id) - 1);
                    snprintf(ev->mitre_technique, sizeof(ev->mitre_technique),
                             "Network Connection (%s)", verdict_str);
                } else {
                    snprintf(ev->mitre_id, sizeof(ev->mitre_id), "%s",
                             na.mitre_id[0] ? na.mitre_id : MITRE_T1071_001);
                    snprintf(ev->mitre_technique, sizeof(ev->mitre_technique),
                             "%s", na.technique[0] ? na.technique : "C2 Network Communication");
                }

                snprintf(ev->narrative, sizeof(ev->narrative),
                         "[%s L%d/S%d] %s:%u %s — %s",
                         verdict_str, na.legitimacy, na.suspicion,
                         na.ip, na.port, na.ip_class_str, na.reason);
            } else if (decoded && net_policy_get_mode() != NET_MODE_NONE) {
                /* Engine could not assess (e.g. AF_UNIX) but an endpoint decoded. */
                strncpy(ev->severity, SEV_NOTICE, sizeof(ev->severity) - 1);
                strncpy(ev->mitre_id, MITRE_T1071, sizeof(ev->mitre_id) - 1);
                strncpy(ev->mitre_technique, "Network Connection", sizeof(ev->mitre_technique) - 1);
                snprintf(ev->narrative, sizeof(ev->narrative),
                         "Network socket connection to endpoint: %s", c2_buf);
            }
        } else if (nr == 44 /* sendto */) {
            /* sendto(fd, buf=rsi, len=rdx, ...): len is authoritative here.
             * (write()/sendmsg() are excluded — write() also hits files, and
             * sendmsg()'s length lives in the msghdr, not a register.) */
            net_policy_on_send(ev->pid, (size_t)ev->regs.rdx);
            /* --net=full: deep-parse the cleartext send buffer (readable before
             * the kernel/TLS encrypts it) for DNS names, a TLS JA4 fingerprint,
             * and C2 indicator strings. */
            if (net_policy_get_mode() == NET_MODE_FULL) {
                uint8_t pbuf[1024];
                size_t plen = (size_t)ev->regs.rdx;
                if (plen > sizeof(pbuf)) plen = sizeof(pbuf);
                ssize_t got = (plen > 0)
                    ? mem_read(ev->pid, (uintptr_t)ev->regs.rsi, pbuf, plen) : 0;
                if (got > 0) {
                    size_t n = (size_t)got;
                    char dom[256]; int is_resp = 0, rc = 0;
                    if (net_parse_dns(pbuf, n, dom, sizeof(dom), &is_resp, &rc) && !is_resp)
                        net_policy_note_domain(ev->pid, dom);

                    char ja4[64];
                    int has_ja4 = net_parse_ja4(pbuf, n, ja4, sizeof(ja4));

                    payload_scan_result_t ps;
                    payload_scan(pbuf, n, &ps);

                    if (ps.max_severity >= 2 && ev->mitre_id[0] == '\0') {
                        strncpy(ev->severity,
                                ps.max_severity >= 3 ? SEV_CRITICAL : SEV_SUSPICIOUS,
                                sizeof(ev->severity) - 1);
                        strncpy(ev->mitre_id, MITRE_T1071_001, sizeof(ev->mitre_id) - 1);
                        strncpy(ev->mitre_technique, "C2 Cleartext Indicators in Payload",
                                sizeof(ev->mitre_technique) - 1);
                        snprintf(ev->narrative, sizeof(ev->narrative),
                                 "Suspicious strings in socket payload: %s%s%s",
                                 ps.n_hits > 0 ? ps.hits[0] : "(indicator)",
                                 ps.n_hits > 1 ? " | " : "",
                                 ps.n_hits > 1 ? ps.hits[1] : "");
                    } else if (has_ja4 && ev->mitre_id[0] == '\0') {
                        strncpy(ev->severity, SEV_NOTICE, sizeof(ev->severity) - 1);
                        strncpy(ev->mitre_id, MITRE_T1071, sizeof(ev->mitre_id) - 1);
                        strncpy(ev->mitre_technique, "TLS ClientHello Fingerprint (JA4)",
                                sizeof(ev->mitre_technique) - 1);
                        snprintf(ev->narrative, sizeof(ev->narrative),
                                 "TLS handshake observed — JA4 client fingerprint: %s", ja4);
                    }
                }
            }
        } else if (nr == 45 /* recvfrom */) {
            /* recvfrom(fd, buf, len=rdx, ...): rdx is the buffer capacity. */
            net_policy_on_recv(ev->pid, (size_t)ev->regs.rdx);
        } else if (nr == __NR_unlink || nr == __NR_unlinkat) {
            uintptr_t path_addr = (nr == __NR_unlinkat) ? (uintptr_t)ev->regs.rsi : (uintptr_t)ev->regs.rdi;
            char path_buf[256];
            if (mem_read_string(ev->pid, path_addr, path_buf, sizeof(path_buf)) > 0) {
                strncpy(ev->severity, SEV_SUSPICIOUS, sizeof(ev->severity) - 1);
                strncpy(ev->mitre_id, MITRE_T1070_004, sizeof(ev->mitre_id) - 1);
                strncpy(ev->mitre_technique, "Indicator Removal: File Deletion", sizeof(ev->mitre_technique) - 1);
                snprintf(ev->narrative, sizeof(ev->narrative),
                         "Target deleted file from storage: '%s'", path_buf);
            }
        } else if (nr == __NR_uname) {
            strncpy(ev->severity, SEV_INFO, sizeof(ev->severity) - 1);
            strncpy(ev->mitre_id, MITRE_T1082, sizeof(ev->mitre_id) - 1);
            strncpy(ev->mitre_technique, "System Information Discovery", sizeof(ev->mitre_technique) - 1);
            snprintf(ev->narrative, sizeof(ev->narrative),
                     "Target probed kernel version and host system architecture via uname");
        } else if (nr == __NR_ptrace) {
            unsigned long cmd = (unsigned long)ev->regs.rdi;
            if (cmd == 4 /* POKETEXT */ || cmd == 5 /* POKEDATA */ || cmd == 13 /* SETREGS */) {
                strncpy(ev->severity, SEV_CRITICAL, sizeof(ev->severity) - 1);
                strncpy(ev->mitre_id, MITRE_T1055_008, sizeof(ev->mitre_id) - 1);
                strncpy(ev->mitre_technique, "Process Injection: Ptrace Tampering", sizeof(ev->mitre_technique) - 1);
                snprintf(ev->narrative, sizeof(ev->narrative),
                         "Target injected memory or registers via ptrace (cmd: %lu, target_pid: %ld)",
                         cmd, (long)ev->regs.rsi);
            } else {
                strncpy(ev->severity, SEV_CRITICAL, sizeof(ev->severity) - 1);
                strncpy(ev->mitre_id, MITRE_T1055_008, sizeof(ev->mitre_id) - 1);
                strncpy(ev->mitre_technique, "Process Injection: Ptrace Invocation", sizeof(ev->mitre_technique) - 1);
                snprintf(ev->narrative, sizeof(ev->narrative),
                         "Target invoked ptrace (cmd: %lu, pid: %ld)", cmd, (long)ev->regs.rsi);
            }
        } else if (nr == 319 /* memfd_create */) {
            char name_buf[128];
            if (mem_read_string(ev->pid, (uintptr_t)ev->regs.rdi, name_buf, sizeof(name_buf)) <= 0) {
                strncpy(name_buf, "<anonymous>", sizeof(name_buf) - 1);
            }
            strncpy(ev->severity, SEV_SUSPICIOUS, sizeof(ev->severity) - 1);
            strncpy(ev->mitre_id, MITRE_T1620, sizeof(ev->mitre_id) - 1);
            strncpy(ev->mitre_technique, "Reflective Code Loading: memfd_create", sizeof(ev->mitre_technique) - 1);
            snprintf(ev->narrative, sizeof(ev->narrative),
                     "Created anonymous in-memory file descriptor via memfd_create: '%s'", name_buf);
        } else if (nr == 25 /* mremap */) {
            strncpy(ev->severity, SEV_NOTICE, sizeof(ev->severity) - 1);
            strncpy(ev->mitre_id, MITRE_T1055, sizeof(ev->mitre_id) - 1);
            strncpy(ev->mitre_technique, "Process Injection: Memory Remapping", sizeof(ev->mitre_technique) - 1);
            snprintf(ev->narrative, sizeof(ev->narrative),
                     "Remapped memory region at 0x%lx (old_size: %lu, new_size: %lu)",
                     (unsigned long)ev->regs.rdi, (unsigned long)ev->regs.rsi, (unsigned long)ev->regs.rdx);
        } else if (nr == 311 /* process_vm_writev */) {
            pid_t target_pid = (pid_t)ev->regs.rdi;
            strncpy(ev->severity, SEV_CRITICAL, sizeof(ev->severity) - 1);
            strncpy(ev->mitre_id, MITRE_T1055, sizeof(ev->mitre_id) - 1);
            strncpy(ev->mitre_technique, "Process Injection: Direct Cross-Process Write", sizeof(ev->mitre_technique) - 1);
            snprintf(ev->narrative, sizeof(ev->narrative),
                     "Direct cross-process memory injection via process_vm_writev to PID %d", target_pid);
        } else if (nr == 280 /* utimensat */) {
            strncpy(ev->severity, SEV_SUSPICIOUS, sizeof(ev->severity) - 1);
            strncpy(ev->mitre_id, MITRE_T1070_006, sizeof(ev->mitre_id) - 1);
            strncpy(ev->mitre_technique, "Indicator Removal: File Timestomping", sizeof(ev->mitre_technique) - 1);
            snprintf(ev->narrative, sizeof(ev->narrative),
                     "Target invoked utimensat to modify file timestamp metadata (anti-forensics timestomping)");
        }
    }

    /* Update cumulative dynamic risk score */
    if (ev->mitre_id[0] != '\0') {
        pthread_mutex_lock(&s_report_lock);
        update_risk_score(ev->mitre_id);
        ev->threat_score = s_threat_state.current_score;
        snprintf(ev->threat_level, sizeof(ev->threat_level), "%s", s_threat_state.current_level);
        g_cfg.total_threats++;
        forensic_graph_on_threat_event(ev->pid, ev->severity, ev->mitre_id, ev->mitre_technique, ev->narrative, ev->threat_score);

        char escaped_desc[MAX_DESC_LEN * 2];
        json_escape(ev->narrative, escaped_desc, sizeof(escaped_desc));

        /* thread_name can come from an attacker-controlled prctl(PR_SET_NAME);
         * escape it so it can neither corrupt the JSON nor carry a breakout. */
        char escaped_tname[96];
        json_escape(ev->thread_name[0] ? ev->thread_name : "main",
                    escaped_tname, sizeof(escaped_tname));

        if (s_report_file) {
            if (s_reported_events > 0) {
                fputs(",\n", s_report_file);
            }
            fprintf(s_report_file,
                    "  {\n"
                    "    \"timestamp_ns\": %lu,\n"
                    "    \"pid\": %d,\n"
                    "    \"tid\": %d,\n"
                    "    \"thread_name\": \"%s\",\n"
                    "    \"syscall\": \"%s\",\n"
                    "    \"syscall_nr\": %ld,\n"
                    "    \"severity\": \"%s\",\n"
                    "    \"mitre_id\": \"%s\",\n"
                    "    \"technique\": \"%s\",\n"
                    "    \"description\": \"%s\",\n"
                    "    \"threat_score\": %d,\n"
                    "    \"threat_level\": \"%s\",\n"
                    "    \"is_dump_event\": %s,\n"
                    "    \"dumped_payload_path\": \"%s\",\n"
                    "    \"sha256_hash\": \"%s\",\n"
                    "    \"payload_size\": %zu,\n"
                    "    \"registers\": {\n"
                    "      \"orig_rax\": %lu,\n"
                    "      \"rdi\": \"0x%lx\",\n"
                    "      \"rsi\": \"0x%lx\",\n"
                    "      \"rdx\": \"0x%lx\",\n"
                    "      \"r10\": \"0x%lx\",\n"
                    "      \"r8\":  \"0x%lx\",\n"
                    "      \"r9\":  \"0x%lx\",\n"
                    "      \"rflags\": \"0x%lx\"\n"
                    "    }\n"
                    "  }",
                    (unsigned long)ev->timestamp_ns,
                    ev->pid,
                    ev->tid,
                    escaped_tname,
                    ev->syscall_name,
                    ev->syscall_nr,
                    ev->severity,
                    ev->mitre_id,
                    ev->mitre_technique,
                    escaped_desc,
                    ev->threat_score,
                    ev->threat_level,
                    ev->is_dump_event ? "true" : "false",
                    ev->dumped_payload_path,
                    ev->sha256_hash,
                    ev->payload_size,
                    (unsigned long)ev->regs.orig_rax,
                    (unsigned long)ev->regs.rdi,
                    (unsigned long)ev->regs.rsi,
                    (unsigned long)ev->regs.rdx,
                    (unsigned long)ev->regs.r10,
                    (unsigned long)ev->regs.r8,
                    (unsigned long)ev->regs.r9,
                    (unsigned long)ev->regs.eflags);
            fflush(s_report_file);
            s_reported_events++;
        }
        pthread_mutex_unlock(&s_report_lock);
    }
}

void threat_engine_finish(void) {
    pthread_mutex_lock(&s_report_lock);
    if (s_report_file) {
        fputs("\n]\n", s_report_file);
        fclose(s_report_file);
        s_report_file = NULL;
    }
    pthread_mutex_unlock(&s_report_lock);
}