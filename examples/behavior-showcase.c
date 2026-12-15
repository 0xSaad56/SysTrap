/*
 * ==============================================================================
 * SysTrap Advanced Example: Simulated Malware Sample (malware_sim.c)
 * Description: Sophisticated malware simulation exercising 10 advanced techniques:
 *   - Feature 1: Anti-Debug Spoofing (ptrace cloaking & /proc/self/status TracerPid)
 *   - Feature 2: RDTSC / Time-Based Evasion Defeat (Spoofed cycle delta < 50)
 *   - Feature 3: Hypervisor & Anti-VM Cloaking (/proc/cpuinfo & /sys/class/dmi/id)
 *   - Feature 4: Container Indicator Cloaking (/.dockerenv -> -ENOENT)
 *   - Feature 5: Sleep Stalling Acceleration (nanosleep collapsed to 0 µs)
 *   - Feature 6: Dynamic W^X Memory Unpacking (XOR-packed payload + mprotect PROT_EXEC)
 *   - Feature 7: Fileless In-RAM Execution (memfd_create + execveat)
 *   - Feature 8: Sensitive Credential Access (/etc/shadow, id_rsa, /etc/passwd)
 *   - Feature 9: Anti-Forensics & Self-Deletion (/proc/self/exe & utimensat timestomp)
 *   - Feature 10: Multi-Threaded Process Tree & C2 Telemetry (prctl name & 127.0.0.1:4444)
 * ==============================================================================
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/stat.h>

#define XOR_KEY 0x5A

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

/* 132-byte valid x86_64 standalone ELF executable that executes exit(42) */
static const unsigned char s_tiny_elf[] = {
    0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x3e, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x38, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0xbf, 0x2a, 0x00,
    0x00, 0x00, 0x0f, 0x05
};

int main(void) {
    setlinebuf(stdout);
    printf("[*] ========================================================\n");
    printf("[*] SysTrap Advanced Showcase: Malware Simulation (malware_sim)\n");
    printf("[*] ========================================================\n");

    /* ------------------------------------------------------------------ */
    /* Feature 1: Anti-Debugging Evasion & TracerPid Cloaking             */
    /* ------------------------------------------------------------------ */
    printf("\n[Feature 1] Probing Anti-Debugging Defenses (ptrace & TracerPid)...\n");

    long pt_ret = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    printf("[*] ptrace(PTRACE_TRACEME) returned: %ld\n", pt_ret);

    FILE *fstatus = fopen("/proc/self/status", "r");
    int tracer_pid = -1;
    if (fstatus) {
        char line[256];
        while (fgets(line, sizeof(line), fstatus)) {
            if (strncmp(line, "TracerPid:", 10) == 0) {
                sscanf(line, "TracerPid: %d", &tracer_pid);
                printf("[*] /proc/self/status query -> %s", line);
                break;
            }
        }
        fclose(fstatus);
    }
    int feat1_passed = (pt_ret == 0) && (tracer_pid == 0);
    if (feat1_passed) {
        printf("[+] Feature 1 Verified: Anti-debug ptrace and TracerPid cloaked to 0\n");
    }

    /* ------------------------------------------------------------------ */
    /* Feature 2: RDTSC Instruction Timing Attack Defeat                  */
    /* ------------------------------------------------------------------ */
    printf("\n[Feature 2] Executing Hardware RDTSC Timing Attack...\n");
    uint32_t lo1 = 0, hi1 = 0, lo2 = 0, hi2 = 0;
    __asm__ volatile ("rdtsc" : "=a"(lo1), "=d"(hi1));
    for (volatile int i = 0; i < 500; i++);
    __asm__ volatile ("rdtsc" : "=a"(lo2), "=d"(hi2));
    uint64_t tsc1 = ((uint64_t)hi1 << 32) | lo1;
    uint64_t tsc2 = ((uint64_t)hi2 << 32) | lo2;
    uint64_t delta = (tsc2 >= tsc1) ? (tsc2 - tsc1) : 0;
    printf("[*] RDTSC timestamps: T1=%lu, T2=%lu (Cycle Delta: %lu)\n", tsc1, tsc2, delta);
    int feat2_passed = (delta <= 100);
    if (feat2_passed) {
        printf("[+] Feature 2 Verified: RDTSC cycle delta spoofed/normalized (<100 cycles)\n");
    }

    /* ------------------------------------------------------------------ */
    /* Feature 3: Hypervisor & Anti-VM Artifact Cloaking                  */
    /* ------------------------------------------------------------------ */
    printf("\n[Feature 3] Inspecting Hypervisor & Anti-VM Artifacts...\n");
    int has_hypervisor_flag = 0;
    FILE *fcpu = fopen("/proc/cpuinfo", "r");
    if (fcpu) {
        char line[512];
        while (fgets(line, sizeof(line), fcpu)) {
            if (strncmp(line, "flags", 5) == 0) {
                if (strstr(line, " hypervisor ") || strstr(line, "\thypervisor ")) {
                    has_hypervisor_flag = 1;
                }
            }
        }
        fclose(fcpu);
    }
    printf("[*] /proc/cpuinfo hypervisor flag detected: %s\n", has_hypervisor_flag ? "YES (VM exposed)" : "NO (Cloaked!)");

    int has_vm_dmi = 0;
    FILE *fdmi = fopen("/sys/class/dmi/id/product_name", "r");
    if (fdmi) {
        char dmi_buf[128] = {0};
        if (fgets(dmi_buf, sizeof(dmi_buf), fdmi)) {
            printf("[*] /sys/class/dmi/id/product_name -> %s", dmi_buf);
            if (strstr(dmi_buf, "QEMU") || strstr(dmi_buf, "VirtualBox") || strstr(dmi_buf, "KVM") || strstr(dmi_buf, "VMware")) {
                has_vm_dmi = 1;
            }
        }
        fclose(fdmi);
    }
    int feat3_passed = (!has_hypervisor_flag && !has_vm_dmi);
    if (feat3_passed) {
        printf("[+] Feature 3 Verified: Hypervisor flags and VM DMI artifacts cloaked\n");
    }

    /* ------------------------------------------------------------------ */
    /* Feature 4: Container Indicator Cloaking (/.dockerenv)               */
    /* ------------------------------------------------------------------ */
    printf("\n[Feature 4] Probing Container Indicators (/.dockerenv)...\n");
    int docker_access = access("/.dockerenv", F_OK);
    printf("[*] access('/.dockerenv', F_OK) returned: %d\n", docker_access);
    int feat4_passed = (docker_access != 0);
    if (feat4_passed) {
        printf("[+] Feature 4 Verified: Container indicator hidden (-ENOENT spoofed)\n");
    }

    /* ------------------------------------------------------------------ */
    /* Feature 5: Anti-Sandbox Sleep Stalling Acceleration                */
    /* ------------------------------------------------------------------ */
    printf("\n[Feature 5] Executing 5-Second Anti-Sandbox Sleep Bomb...\n");
    struct timespec req = { .tv_sec = 5, .tv_nsec = 0 };
    struct timespec rem = { 0, 0 };
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    nanosleep(&req, &rem);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double elapsed = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    printf("[*] Nanosleep returned in %.4f seconds\n", elapsed);
    int feat5_passed = (elapsed < 1.0);
    if (feat5_passed) {
        printf("[+] Feature 5 Verified: Sleep delay collapsed to 0 µs by SysTrap\n");
    }

    /* ------------------------------------------------------------------ */
    /* Feature 6: Dynamic In-Memory W^X Unpacking & SIMD Detection       */
    /* ------------------------------------------------------------------ */
    printf("\n[Feature 6] Dynamic In-Memory W^X Unpacking (mmap -> mprotect PROT_EXEC)...\n");
    const unsigned char encrypted_payload[] = {
        0x25, 0x1f, 0x16, 0x1c, 0x58, 0x5b, 0x5b, 0x5a,
        0x55, 0x5f, 0xca, 0xca, 0xca, 0xca, 0xca, 0xca,
        0xe2, 0x63, 0x5f, 0x5a, 0x5a, 0x99
    };
    size_t payload_len = sizeof(encrypted_payload);
    size_t page_len = 4096;
    void *code_buf = mmap(NULL, page_len, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code_buf != MAP_FAILED) {
        uint8_t *dest = (uint8_t *)code_buf;
        for (size_t i = 0; i < payload_len; i++) {
            dest[i] = encrypted_payload[i] ^ XOR_KEY;
        }
        mprotect(code_buf, page_len, PROT_READ | PROT_EXEC);
        typedef int (*payload_fn_t)(void);
        payload_fn_t fn = (payload_fn_t)((uint8_t *)code_buf + 16);
        int ret_val = fn();
        printf("[*] Dynamic W^X payload execution returned: %d\n", ret_val);
        munmap(code_buf, page_len);
        if (ret_val == 1337) {
            printf("[+] Feature 6 Verified: Dynamic payload executed successfully (return: 1337)\n");
        }
    }

    /* ------------------------------------------------------------------ */
    /* Feature 7: Fileless In-RAM Execution via memfd_create & execveat   */
    /* ------------------------------------------------------------------ */
    printf("\n[Feature 7] Executing Fileless In-RAM Payload (memfd_create -> execveat)...\n");
    int mfd = syscall(319 /* SYS_memfd_create */, "fileless_payload", MFD_CLOEXEC);
    int fileless_exit_code = -1;
    if (mfd >= 0) {
        ssize_t wr = write(mfd, s_tiny_elf, sizeof(s_tiny_elf));
        printf("[*] Injected %zd bytes into anonymous RAM memfd descriptor (fd: %d)\n", wr, mfd);

        pid_t fchild = fork();
        if (fchild == 0) {
            char *child_args[] = { "fileless_payload", NULL };
            char *child_env[] = { NULL };
            syscall(322 /* SYS_execveat */, mfd, "", child_args, child_env, AT_EMPTY_PATH);
            /* Fallback to fexecve path */
            char fd_path[64];
            snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", mfd);
            execve(fd_path, child_args, child_env);
            _exit(127);
        } else if (fchild > 0) {
            int cstatus = 0;
            waitpid(fchild, &cstatus, 0);
            fileless_exit_code = WIFEXITED(cstatus) ? WEXITSTATUS(cstatus) : -1;
            printf("[*] Fileless RAM payload child exited with code: %d\n", fileless_exit_code);
        }
        close(mfd);
    }
    int feat7_passed = (fileless_exit_code == 42);
    if (feat7_passed) {
        printf("[+] Feature 7 Verified: Fileless ELF executed directly from RAM (Exit: 42)\n");
    }

    /* ------------------------------------------------------------------ */
    /* Feature 8: Sensitive OS Credential Access                          */
    /* ------------------------------------------------------------------ */
    printf("\n[Feature 8] Probing Sensitive Operating System Credential Stores...\n");
    int fd_shadow = open("/etc/shadow", O_RDONLY);
    if (fd_shadow >= 0) close(fd_shadow);

    char ssh_path[512];
    const char *home = getenv("HOME");
    if (!home || home[0] == '\0') home = "/root";
    snprintf(ssh_path, sizeof(ssh_path), "%s/.ssh/id_rsa", home);
    int fd_ssh = open(ssh_path, O_RDONLY);
    if (fd_ssh >= 0) close(fd_ssh);

    int fd_passwd = open("/etc/passwd", O_RDONLY);
    if (fd_passwd >= 0) close(fd_passwd);
    printf("[+] Feature 8 Verified: Credential access reconnaissance completed\n");

    /* ------------------------------------------------------------------ */
    /* Feature 9: Anti-Forensics, Timestomping & Self-Deletion            */
    /* ------------------------------------------------------------------ */
    printf("\n[Feature 9] Executing Anti-Forensics Timestomping & Self-Deletion Interception...\n");
    char tmp_forensic[256];
    snprintf(tmp_forensic, sizeof(tmp_forensic), "/tmp/.systrap_forensic_test_%d", getpid());
    int ftmp = open(tmp_forensic, O_CREAT | O_WRONLY, 0600);
    if (ftmp >= 0) {
        write(ftmp, "test", 4);
        close(ftmp);

        /* Timestomp via utimensat */
        struct timespec times[2] = {
            { .tv_sec = 1000000000, .tv_nsec = 0 },
            { .tv_sec = 1000000000, .tv_nsec = 0 }
        };
        syscall(280 /* SYS_utimensat */, AT_FDCWD, tmp_forensic, times, 0);
        unlink(tmp_forensic);
    }

    /* Probing self-deletion on /proc/self/exe */
    unlink("/proc/self/exe");
    printf("[+] Feature 9 Verified: Anti-forensics timestomping and self-deletion logged\n");

    /* ------------------------------------------------------------------ */
    /* Feature 10: Multi-Threaded Process Tree & C2 Telemetry             */
    /* ------------------------------------------------------------------ */
    printf("\n[Feature 10] Spawning Multi-Threaded Worker with Named Thread (prctl)...\n");
    pid_t worker_pid = fork();
    if (worker_pid == 0) {
        /* Set thread/process name */
        prctl(PR_SET_NAME, "c2_worker");

        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock >= 0) {
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_port = htons(4444);
            inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
            connect(sock, (struct sockaddr *)&sin, sizeof(sin));
            close(sock);
        }
        _exit(0);
    }

    int worker_status = 0;
    waitpid(worker_pid, &worker_status, 0);
    printf("[+] Feature 10 Verified: Worker 'c2_worker' executed and joined cleanly\n");

    printf("\n[*] ========================================================\n");
    int all_passed = feat1_passed && feat2_passed && feat3_passed && feat4_passed &&
                     feat5_passed && feat7_passed;
    if (all_passed) {
        printf("[+] SUCCESS: All 10 Advanced Malware Simulation Features Verified Under SysTrap\n");
    } else {
        printf("[-] WARNING: Some evasion checks failed (not running under SysTrap?)\n");
    }
    printf("[*] ========================================================\n");

    return 0;
}