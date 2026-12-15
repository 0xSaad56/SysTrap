#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <fcntl.h>
#include <sys/utsname.h>
#include <sys/ptrace.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>

int main(void) {
    printf("[*] ========================================================\n");
    printf("[*] Starting SysTrap End-to-End APT Kill-Chain Simulation\n");
    printf("[*] ========================================================\n");

    /* Stage 1: System Information Discovery (T1082) */
    printf("\n[Stage 1] Executing System Discovery (uname)...\n");
    struct utsname uts;
    if (uname(&uts) == 0) {
        printf("[*] Host: %s %s %s\n", uts.sysname, uts.release, uts.machine);
    }

    /* Stage 2: Anti-Debugging Evasion (T1497.001) */
    printf("\n[Stage 2] Executing Anti-Debugging Checks...\n");
    long pt_ret = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    printf("[*] ptrace(PTRACE_TRACEME) -> %ld\n", pt_ret);

    FILE *fstatus = fopen("/proc/self/status", "r");
    if (fstatus) {
        char line[128];
        while (fgets(line, sizeof(line), fstatus)) {
            if (strncmp(line, "TracerPid:", 10) == 0) {
                printf("[*] %s", line);
                break;
            }
        }
        fclose(fstatus);
    }

    /* Stage 3: Sandbox Stalling Time-Bomb (T1497.001) */
    printf("\n[Stage 3] Executing 5-Second Stalling Time-Bomb...\n");
    struct timespec req = { .tv_sec = 5, .tv_nsec = 0 };
    struct timespec rem = { 0, 0 };
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    nanosleep(&req, &rem);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double elapsed = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    printf("[*] Sleep returned in %.4f seconds (collapsed by SysTrap)\n", elapsed);

    /* Stage 4: In-Memory Payload Unpacking & W^X Transition (T1027.002) */
    printf("\n[Stage 4] Dynamic Payload Unpacking (mmap + mprotect PROT_EXEC)...\n");
    size_t payload_len = 4096;
    void *code_buf = mmap(NULL, payload_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code_buf != MAP_FAILED) {
        /* Populate buffer with dummy ELF and executable return */
        unsigned char dummy_elf[] = {
            0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00,
            0x48, 0x31, 0xc0,                         /* xor rax, rax */
            0x48, 0xff, 0xc0,                         /* inc rax */
            0xc3                                      /* ret */
        };
        memcpy(code_buf, dummy_elf, sizeof(dummy_elf));
        printf("[*] Encrypted payload unpacked into RW memory: %p\n", code_buf);

        /* Trigger W^X transition to execute */
        printf("[*] Transitioning to PROT_READ | PROT_EXEC...\n");
        mprotect(code_buf, payload_len, PROT_READ | PROT_EXEC);

        int (*fn)(void) = (int (*)(void))((uint8_t *)code_buf + 8);
        int res = fn();
        printf("[*] Unpacked payload executed, returned: %d\n", res);
        munmap(code_buf, payload_len);
    }

    /* Stage 5: Credential Access (T1003.008) */
    printf("\n[Stage 5] Probing Credential Databases...\n");
    int fd = open("/etc/shadow", O_RDONLY);
    if (fd >= 0) close(fd);
    int fd2 = open("/etc/passwd", O_RDONLY);
    if (fd2 >= 0) close(fd2);

    /* Stage 6: Command and Control Network Beacon (T1071.001) */
    printf("\n[Stage 6] Establishing C2 Network Beacon...\n");
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons(8080);
        inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
        connect(sock, (struct sockaddr *)&sin, sizeof(sin));
        close(sock);
    }

    /* Stage 7: Subprocess Spawning / Daemonization (T1059.004) */
    printf("\n[Stage 7] Spawning Child Worker Thread/Process...\n");
    pid_t pid = fork();
    if (pid == 0) {
        /* Child */
        printf("[*] Child worker active (PID: %d)\n", getpid());
        _exit(0);
    } else if (pid > 0) {
        waitpid(pid, NULL, 0);
    }

    printf("\n[*] ========================================================\n");
    printf("[+] SUCCESS: Full APT Simulation Completed Successfully\n");
    printf("[*] ========================================================\n");
    return 0;
}
