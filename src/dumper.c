#include "systrap.h"
#include "threats.h"
#include "ringbuf.h"
#include "sha256.h"
#include "sha256-ni.h"   /* hardware SHA-NI path (8.4x), falls back to sha256.c */
#include "scanner.h"
#include "entropy.h"
#include "capa.h"
#include "graph.h"
#include "elfaudit.h"

/* Append a one-line summary of indicator strings found in a payload buffer. */
static void append_scan_summary(const uint8_t *buf, size_t len, char *out, size_t osz) {
    payload_scan_result_t ps;
    payload_scan(buf, len, &ps);
    if (ps.n_hits <= 0) { snprintf(out, osz, "none"); return; }
    size_t pos = 0;
    for (int i = 0; i < ps.n_hits && pos < osz - 1; i++) {
        int w = snprintf(out + pos, osz - pos, "%s%s", i ? " | " : "", ps.hits[i]);
        if (w <= 0) break;
        pos += (size_t)w;
        if (pos >= osz) { pos = osz - 1; break; }   /* clamp: snprintf ret can exceed space */
    }
}

static char s_dumps_dir[256] = "dumps";

void dumper_init(const char *dumps_dir) {
    if (dumps_dir && dumps_dir[0] != '\0') {
        snprintf(s_dumps_dir, sizeof(s_dumps_dir), "%s", dumps_dir);
    }
    struct stat st;
    if (stat(s_dumps_dir, &st) != 0) {
        mkdir(s_dumps_dir, 0755);
    }
}

void dumper_sha256(const uint8_t *data, size_t len, char *hex_out) {
    if (!data || !hex_out) return;
    uint8_t hash[SYSTRAP_SHA256_DIGEST_LEN];
    systrap_sha256_hw(data, len, hash);  /* SHA-NI when available, else C fallback */
    avx2_bytes_to_hex(hash, SYSTRAP_SHA256_DIGEST_LEN, hex_out); /* SIMD pshufb hex */
}

int dumper_inspect_mprotect(pid_t tid, const struct user_regs_struct *regs, thread_state_t *tstate, telemetry_event_t *out_event) {
    (void)tstate;
    if (!regs) return 0;
    if (regs->orig_rax != __NR_mprotect) return 0;

    unsigned long prot = regs->rdx;
    if (!(prot & PROT_EXEC)) {
        return 0;
    }

    uintptr_t addr = (uintptr_t)regs->rdi;
    size_t len = (size_t)regs->rsi;
    if (len == 0) len = 4096;
    if (len > 32 * 1024 * 1024) len = 32 * 1024 * 1024; /* Cap at 32MB */

    uint8_t *buffer = malloc(len);
    if (!buffer) return 0;

    ssize_t bytes_read = mem_read(tid, addr, buffer, len);
    if (bytes_read <= 0) {
        free(buffer);
        return 0;
    }

    /* AVX2 SIMD checks + Rust Memory-Safe Structural Audit */
    int is_elf = avx2_scan_elf_magic(buffer, (size_t)bytes_read);
    int is_sc = avx2_scan_shellcode(buffer, (size_t)bytes_read);
    int is_nop = avx2_scan_nop_sled(buffer, (size_t)bytes_read);

    systrap_elf_audit_t rust_audit;
    systrap_rust_audit_elf(buffer, (size_t)bytes_read, &rust_audit);

    char scan_str[256];
    append_scan_summary(buffer, (size_t)bytes_read, scan_str, sizeof(scan_str));

    double ent = entropy_calculate(buffer, (size_t)bytes_read);
    const char *ent_class = entropy_classify(ent);

    capa_report_t capa_rep;
    capa_scan_buffer(buffer, (size_t)bytes_read, &capa_rep);
    char capa_str[256];
    capa_format_summary(&capa_rep, capa_str, sizeof(capa_str));

    char hash_str[65];
    dumper_sha256(buffer, (size_t)bytes_read, hash_str);

    uint64_t now_ns = systrap_get_time_ns();
    char bin_path[MAX_PATH_LEN];
    char meta_path[MAX_PATH_LEN];

    const char *prog = g_cfg.target_basename[0] ? g_cfg.target_basename : "target";
    const char *ext = is_elf ? "elf" : "bin";
    snprintf(bin_path, sizeof(bin_path), "%s/%s_pid%d_mprotect_exec_0x%lx.%s",
             s_dumps_dir, prog, tid, (unsigned long)addr, ext);
    snprintf(meta_path, sizeof(meta_path), "%s/%s_pid%d_mprotect_exec_0x%lx.meta.json",
             s_dumps_dir, prog, tid, (unsigned long)addr);

    FILE *fbin = fopen(bin_path, "wb");
    if (fbin) {
        fwrite(buffer, 1, bytes_read, fbin);
        fclose(fbin);
    }

    FILE *fmeta = fopen(meta_path, "w");
    if (fmeta) {
        fprintf(fmeta, "{\n");
        fprintf(fmeta, "  \"pid\": %d,\n", tid);
        fprintf(fmeta, "  \"timestamp_ns\": %lu,\n", (unsigned long)now_ns);
        fprintf(fmeta, "  \"sha256\": \"%s\",\n", hash_str);
        fprintf(fmeta, "  \"base_address\": \"0x%lx\",\n", (unsigned long)addr);
        fprintf(fmeta, "  \"size_bytes\": %ld,\n", (long)bytes_read);
        fprintf(fmeta, "  \"prot_flags\": %lu,\n", prot);
        fprintf(fmeta, "  \"avx2_elf_magic_detected\": %s,\n", is_elf ? "true" : "false");
        fprintf(fmeta, "  \"avx2_shellcode_detected\": %s,\n", is_sc ? "true" : "false");
        fprintf(fmeta, "  \"avx2_nop_sled_detected\": %s,\n", is_nop ? "true" : "false");
        fprintf(fmeta, "  \"rust_elf_audit\": \"%s\",\n", rust_audit.summary);
        fprintf(fmeta, "  \"rust_wx_violation\": %s,\n", rust_audit.wx_violation ? "true" : "false");
        fprintf(fmeta, "  \"shannon_entropy\": %.2f,\n", ent);
        fprintf(fmeta, "  \"entropy_class\": \"%s\",\n", ent_class);
        fprintf(fmeta, "  \"capa_capabilities\": \"%s\",\n", capa_str);
        fprintf(fmeta, "  \"indicator_strings\": \"%s\"\n", scan_str);
        fprintf(fmeta, "}\n");
        fclose(fmeta);
    }

    g_cfg.total_dumps++;
    forensic_graph_on_payload_dump(tid, bin_path, bytes_read, ent, hash_str);

    if (out_event) {
        memset(out_event, 0, sizeof(*out_event));
        out_event->timestamp_ns = now_ns;
        out_event->pid = tid;
        out_event->tid = tid;
        out_event->syscall_nr = __NR_mprotect;
        snprintf(out_event->syscall_name, sizeof(out_event->syscall_name), "sys_mprotect");
        out_event->is_exit = 0;
        out_event->ret_val = 0;
        out_event->regs = *regs;
        /* Content-aware severity: revealing a full ELF in unbacked memory is
         * characteristic malware unpacking -> CRITICAL. Otherwise it is almost
         * always a legitimate JIT (V8/Node, LuaJIT, ...) generating code -> record
         * it as a low-score NOTICE so hello-world JITs don't read as MALICIOUS.
         * (The shellcode-opcode scan is deliberately NOT used to gate severity: a
         * 2-byte 0F05/CD80 sequence occurs by chance in almost any KB-sized code
         * blob, so it would re-flag every JIT.) The payload is captured either way
         * and the AVX2 ELF/shellcode flags are preserved in the narrative/meta. */
        if (is_elf) {
            snprintf(out_event->severity, sizeof(out_event->severity), "%s", SEV_CRITICAL);
            snprintf(out_event->mitre_id, sizeof(out_event->mitre_id), "%s", MITRE_T1027_002);
            snprintf(out_event->mitre_technique, sizeof(out_event->mitre_technique), "Dynamic W^X Unpacking");
        } else {
            snprintf(out_event->severity, sizeof(out_event->severity), "%s", SEV_NOTICE);
            snprintf(out_event->mitre_id, sizeof(out_event->mitre_id), "%s", MITRE_T1027);
            snprintf(out_event->mitre_technique, sizeof(out_event->mitre_technique), "Dynamic Code Generation (JIT)");
        }
        snprintf(out_event->narrative, sizeof(out_event->narrative),
                 "Pre-execution dump: [0x%lx, +%ld bytes] transitioning to PROT_EXEC (SHA-256: %s | H: %.2f %s | AVX2: ELF=%s Shellcode=%s | Capa: %s)",
                 (unsigned long)addr, (long)bytes_read, hash_str,
                 ent, ent_class,
                 is_elf ? "DETECTED" : "NONE",
                 is_sc ? "DETECTED" : "NONE",
                 capa_str);
        out_event->is_spoof_event = 0;
        out_event->is_dump_event = 1;
        snprintf(out_event->dumped_payload_path, sizeof(out_event->dumped_payload_path), "%s", bin_path);
        snprintf(out_event->sha256_hash, sizeof(out_event->sha256_hash), "%s", hash_str);
        out_event->payload_size = (size_t)bytes_read;
        int prev_len = (bytes_read > 32) ? 32 : (int)bytes_read;
        memcpy(out_event->dump_preview, buffer, prev_len);
        out_event->dump_preview_len = prev_len;

        threat_engine_process(out_event);
        ring_buffer_push(out_event);
    }

    free(buffer);
    return 1;
}

int dumper_inspect_fileless_execveat(pid_t tid, const struct user_regs_struct *regs, thread_state_t *tstate, telemetry_event_t *out_event) {
    (void)tstate;
    if (!regs) return 0;

    int fd = -1;
    long syscall_nr = (long)regs->orig_rax;

    if (syscall_nr == 322 /* execveat */) {
        fd = (int)regs->rdi;
    } else if (syscall_nr == __NR_execve) {
        char path_buf[256];
        if (mem_read_string(tid, (uintptr_t)regs->rdi, path_buf, sizeof(path_buf)) > 0) {
            if (strncmp(path_buf, "/proc/self/fd/", 14) == 0) {
                fd = atoi(path_buf + 14);
            } else if (strstr(path_buf, "/fd/") != NULL) {
                char *slash = strrchr(path_buf, '/');
                if (slash) fd = atoi(slash + 1);
            }
        }
    }

    if (fd < 0) return 0;

    char proc_fd_path[64];
    snprintf(proc_fd_path, sizeof(proc_fd_path), "/proc/%d/fd/%d", tid, fd);

    FILE *f_in = fopen(proc_fd_path, "rb");
    if (!f_in) return 0;

    /* Read up to 32MB payload directly from RAM file descriptor */
    size_t max_alloc = 32 * 1024 * 1024;
    uint8_t *buffer = malloc(max_alloc);
    if (!buffer) {
        fclose(f_in);
        return 0;
    }

    size_t bytes_read = fread(buffer, 1, max_alloc, f_in);
    fclose(f_in);

    if (bytes_read == 0) {
        free(buffer);
        return 0;
    }

    int is_elf = avx2_scan_elf_magic(buffer, bytes_read);
    int is_sc = avx2_scan_shellcode(buffer, bytes_read);

    double ent = entropy_calculate(buffer, bytes_read);
    const char *ent_class = entropy_classify(ent);

    capa_report_t capa_rep;
    capa_scan_buffer(buffer, bytes_read, &capa_rep);
    char capa_str[256];
    capa_format_summary(&capa_rep, capa_str, sizeof(capa_str));

    char hash_str[65];
    dumper_sha256(buffer, bytes_read, hash_str);

    uint64_t now_ns = systrap_get_time_ns();
    char bin_path[MAX_PATH_LEN];
    char meta_path[MAX_PATH_LEN];

    const char *prog = g_cfg.target_basename[0] ? g_cfg.target_basename : "target";
    const char *ext = is_elf ? "elf" : "bin";
    snprintf(bin_path, sizeof(bin_path), "%s/%s_pid%d_fileless_memfd_fd%d.%s",
             s_dumps_dir, prog, tid, fd, ext);
    snprintf(meta_path, sizeof(meta_path), "%s/%s_pid%d_fileless_memfd_fd%d.meta.json",
             s_dumps_dir, prog, tid, fd);

    FILE *fbin = fopen(bin_path, "wb");
    if (fbin) {
        fwrite(buffer, 1, bytes_read, fbin);
        fclose(fbin);
    }

    FILE *fmeta = fopen(meta_path, "w");
    if (fmeta) {
        fprintf(fmeta, "{\n");
        fprintf(fmeta, "  \"pid\": %d,\n", tid);
        fprintf(fmeta, "  \"memfd_descriptor\": %d,\n", fd);
        fprintf(fmeta, "  \"timestamp_ns\": %lu,\n", (unsigned long)now_ns);
        fprintf(fmeta, "  \"sha256\": \"%s\",\n", hash_str);
        fprintf(fmeta, "  \"size_bytes\": %zu,\n", bytes_read);
        fprintf(fmeta, "  \"avx2_elf_magic_detected\": %s,\n", is_elf ? "true" : "false");
        fprintf(fmeta, "  \"avx2_shellcode_detected\": %s,\n", is_sc ? "true" : "false");
        fprintf(fmeta, "  \"shannon_entropy\": %.2f,\n", ent);
        fprintf(fmeta, "  \"entropy_class\": \"%s\",\n", ent_class);
        fprintf(fmeta, "  \"capa_capabilities\": \"%s\"\n", capa_str);
        fprintf(fmeta, "}\n");
        fclose(fmeta);
    }

    g_cfg.total_dumps++;
    forensic_graph_on_payload_dump(tid, bin_path, bytes_read, ent, hash_str);

    if (out_event) {
        memset(out_event, 0, sizeof(*out_event));
        out_event->timestamp_ns = now_ns;
        out_event->pid = tid;
        out_event->tid = tid;
        out_event->syscall_nr = syscall_nr;
        snprintf(out_event->syscall_name, sizeof(out_event->syscall_name),
                 (syscall_nr == 322) ? "sys_execveat" : "sys_execve");
        out_event->is_exit = 0;
        out_event->ret_val = 0;
        out_event->regs = *regs;
        snprintf(out_event->severity, sizeof(out_event->severity), "%s", SEV_CRITICAL);
        snprintf(out_event->mitre_id, sizeof(out_event->mitre_id), "%s", MITRE_T1620);
        snprintf(out_event->mitre_technique, sizeof(out_event->mitre_technique), "Fileless In-RAM Execution");
        snprintf(out_event->narrative, sizeof(out_event->narrative),
                 "Fileless in-memory execution intercepted: RAM descriptor fd %d (%zu bytes captured, SHA-256: %s | H: %.2f %s | AVX2: ELF=%s Shellcode=%s | Capa: %s)",
                 fd, bytes_read, hash_str,
                 ent, ent_class,
                 is_elf ? "DETECTED" : "NONE",
                 is_sc ? "DETECTED" : "NONE",
                 capa_str);
        out_event->is_spoof_event = 0;
        out_event->is_dump_event = 1;
        snprintf(out_event->dumped_payload_path, sizeof(out_event->dumped_payload_path), "%s", bin_path);
        snprintf(out_event->sha256_hash, sizeof(out_event->sha256_hash), "%s", hash_str);
        out_event->payload_size = bytes_read;
        int prev_len = (bytes_read > 32) ? 32 : (int)bytes_read;
        memcpy(out_event->dump_preview, buffer, prev_len);
        out_event->dump_preview_len = prev_len;

        threat_engine_process(out_event);
        ring_buffer_push(out_event);
    }

    free(buffer);
    return 1;
}

int dumper_dump_anonymous_maps(pid_t pid, telemetry_event_t *out_event) {
    if (pid <= 0) return 0;

    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
    FILE *fmaps = fopen(maps_path, "r");
    if (!fmaps) return 0;

    char line[512];
    int dumps_created = 0;
    telemetry_event_t local_ev;
    memset(&local_ev, 0, sizeof(local_ev));

    while (fgets(line, sizeof(line), fmaps)) {
        uintptr_t start = 0, end = 0;
        char perms[16] = {0};
        unsigned long offset = 0;
        unsigned int dev_major = 0, dev_minor = 0;
        unsigned long inode = 0;
        char path[256] = {0};

        int fields = sscanf(line, "%lx-%lx %15s %lx %x:%x %lu %255s",
                            &start, &end, perms, &offset, &dev_major, &dev_minor, &inode, path);
        if (fields < 3) continue;

        int is_x = (perms[2] == 'x');
        int is_w = (perms[1] == 'w');
        int is_anon = (inode == 0 || path[0] == '\0' || path[0] == '[');

        /* Target anonymous executable, RWX, or unbacked heap/stack memory */
        if (!((is_x && is_anon) || (is_w && is_x))) {
            continue;
        }

        size_t len = (size_t)(end - start);
        if (len == 0) continue;
        if (len > 4 * 1024 * 1024) len = 4 * 1024 * 1024; /* Cap each region at 4MB */

        uint8_t *buffer = malloc(len);
        if (!buffer) continue;

        ssize_t bytes_read = mem_read(pid, start, buffer, len);
        if (bytes_read <= 0) {
            free(buffer);
            continue;
        }

        int is_elf = avx2_scan_elf_magic(buffer, (size_t)bytes_read);
        int is_sc  = avx2_scan_shellcode(buffer, (size_t)bytes_read);
        double ent = entropy_calculate(buffer, (size_t)bytes_read);
        const char *ent_class = entropy_classify(ent);

        capa_report_t capa_rep;
        capa_scan_buffer(buffer, (size_t)bytes_read, &capa_rep);
        char capa_str[256];
        capa_format_summary(&capa_rep, capa_str, sizeof(capa_str));

        char hash_str[65];
        dumper_sha256(buffer, (size_t)bytes_read, hash_str);

        uint64_t now_ns = systrap_get_time_ns();
        char bin_path[MAX_PATH_LEN];
        char meta_path[MAX_PATH_LEN];

        const char *prog = g_cfg.target_basename[0] ? g_cfg.target_basename : "target";
        const char *ext = is_elf ? "elf" : "bin";
        snprintf(bin_path, sizeof(bin_path), "%s/%s_pid%d_ondemand_0x%lx.%s",
                 s_dumps_dir, prog, pid, (unsigned long)start, ext);
        snprintf(meta_path, sizeof(meta_path), "%s/%s_pid%d_ondemand_0x%lx.meta.json",
                 s_dumps_dir, prog, pid, (unsigned long)start);

        FILE *fbin = fopen(bin_path, "wb");
        if (fbin) {
            fwrite(buffer, 1, (size_t)bytes_read, fbin);
            fclose(fbin);
        }

        FILE *fmeta = fopen(meta_path, "w");
        if (fmeta) {
            fprintf(fmeta, "{\n");
            fprintf(fmeta, "  \"pid\": %d,\n", pid);
            fprintf(fmeta, "  \"type\": \"analyst_ondemand_dump\",\n");
            fprintf(fmeta, "  \"timestamp_ns\": %lu,\n", (unsigned long)now_ns);
            fprintf(fmeta, "  \"sha256\": \"%s\",\n", hash_str);
            fprintf(fmeta, "  \"base_address\": \"0x%lx\",\n", (unsigned long)start);
            fprintf(fmeta, "  \"size_bytes\": %ld,\n", (long)bytes_read);
            fprintf(fmeta, "  \"permissions\": \"%s\",\n", perms);
            fprintf(fmeta, "  \"avx2_elf_magic_detected\": %s,\n", is_elf ? "true" : "false");
            fprintf(fmeta, "  \"avx2_shellcode_detected\": %s,\n", is_sc ? "true" : "false");
            fprintf(fmeta, "  \"shannon_entropy\": %.2f,\n", ent);
            fprintf(fmeta, "  \"entropy_class\": \"%s\",\n", ent_class);
            fprintf(fmeta, "  \"capa_capabilities\": \"%s\"\n", capa_str);
            fprintf(fmeta, "}\n");
            fclose(fmeta);
        }

        g_cfg.total_dumps++;
        forensic_graph_on_payload_dump(pid, bin_path, bytes_read, ent, hash_str);

        memset(&local_ev, 0, sizeof(local_ev));
        local_ev.timestamp_ns = now_ns;
        local_ev.pid = pid;
        local_ev.tid = pid;
        local_ev.syscall_nr = -1;
        snprintf(local_ev.syscall_name, sizeof(local_ev.syscall_name), "ondemand_dump");
        local_ev.is_exit = 0;
        local_ev.ret_val = 0;
        snprintf(local_ev.severity, sizeof(local_ev.severity), "%s",
                 (is_elf || (is_w && is_x)) ? SEV_CRITICAL : (ent >= 6.0 ? SEV_SUSPICIOUS : SEV_NOTICE));
        snprintf(local_ev.mitre_id, sizeof(local_ev.mitre_id), "%s", MITRE_T1027_002);
        snprintf(local_ev.mitre_technique, sizeof(local_ev.mitre_technique), "Analyst Memory Extraction");
        snprintf(local_ev.narrative, sizeof(local_ev.narrative),
                 "On-demand memory dump: [0x%lx, +%ld bytes, %s] captured (SHA-256: %s | H: %.2f %s | AVX2: ELF=%s Shellcode=%s | Capa: %s)",
                 (unsigned long)start, (long)bytes_read, perms, hash_str,
                 ent, ent_class,
                 is_elf ? "DETECTED" : "NONE",
                 is_sc ? "DETECTED" : "NONE",
                 capa_str);
        local_ev.is_spoof_event = 0;
        local_ev.is_dump_event = 1;
        snprintf(local_ev.dumped_payload_path, sizeof(local_ev.dumped_payload_path), "%s", bin_path);
        snprintf(local_ev.sha256_hash, sizeof(local_ev.sha256_hash), "%s", hash_str);
        local_ev.payload_size = (size_t)bytes_read;
        int prev_len = (bytes_read > 32) ? 32 : (int)bytes_read;
        memcpy(local_ev.dump_preview, buffer, prev_len);
        local_ev.dump_preview_len = prev_len;

        threat_engine_process(&local_ev);
        ring_buffer_push(&local_ev);

        free(buffer);
        dumps_created++;
        if (dumps_created >= 4) break; /* Limit to 4 regions per on-demand snapshot */
    }

    fclose(fmaps);

    if (dumps_created > 0 && out_event) {
        *out_event = local_ev;
    }
    return dumps_created;
}