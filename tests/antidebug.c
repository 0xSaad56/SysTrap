#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <errno.h>

int main(void) {
    printf("[*] Running Anti-Debugging Verification...\n");

    /* Check 1: ptrace(PTRACE_TRACEME) */
    errno = 0;
    long ptrace_ret = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    printf("[*] ptrace(PTRACE_TRACEME) returned: %ld (errno=%d)\n", ptrace_ret, errno);

    if (ptrace_ret != 0) {
        fprintf(stderr, "[-] FAILURE: ptrace(PTRACE_TRACEME) was not spoofed to 0! (ret=%ld, errno=%d)\n",
                ptrace_ret, errno);
        return 1;
    }

    /* Check 2: /proc/self/status TracerPid query */
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) {
        perror("[-] fopen(/proc/self/status) failed");
        return 1;
    }

    char line[256];
    int tracer_pid = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            tracer_pid = atoi(line + 10);
            printf("[*] Detected %s", line);
            break;
        }
    }
    fclose(f);

    if (tracer_pid != 0) {
        fprintf(stderr, "[-] FAILURE: TracerPid was not cloaked! (detected TracerPid=%d)\n", tracer_pid);
        return 2;
    }

    printf("[+] SUCCESS: All anti-debugging checks defeated! (ptrace=0, TracerPid=0)\n");
    return 0;
}
