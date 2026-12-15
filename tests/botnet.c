#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>

int main(void) {
    printf("[*] Running Botnet / C2 Simulation...\n");

    /* 1. Fork daemon process */
    pid_t pid = fork();
    if (pid < 0) {
        perror("[-] fork failed");
        return 1;
    }

    if (pid > 0) {
        /* Parent waits for child daemon */
        int status = 0;
        waitpid(pid, &status, 0);
        printf("[+] SUCCESS: Botnet simulation parent completed.\n");
        return WEXITSTATUS(status);
    }

    /* Child Process */
    printf("[*] Daemonized worker PID: %d\n", getpid());

    /* 2. C2 Socket Connection */
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons(4444);
        inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);

        printf("[*] Connecting to C2 server at 127.0.0.1:4444...\n");
        connect(sock, (struct sockaddr *)&sin, sizeof(sin));
        close(sock);
    }

    /* 3. Sleep Stalling (10 seconds) - SysTrap must accelerate to 0 µs */
    printf("[*] Entering 10-second sandbox sleep bomb...\n");
    struct timespec req = { .tv_sec = 10, .tv_nsec = 0 };
    struct timespec rem = { 0, 0 };

    struct timespec t_start, t_end;
    clock_gettime(CLOCK_MONOTONIC, &t_start);

    nanosleep(&req, &rem);

    clock_gettime(CLOCK_MONOTONIC, &t_end);
    double elapsed = (t_end.tv_sec - t_start.tv_sec) + (t_end.tv_nsec - t_start.tv_nsec) / 1e9;
    printf("[*] Sleep returned in %.4f seconds\n", elapsed);

    if (elapsed > 2.0) {
        fprintf(stderr, "[-] FAILURE: Sleep stalling was not accelerated! Took %.4fs\n", elapsed);
        return 1;
    }

    printf("[+] SUCCESS: Sleep bomb successfully collapsed!\n");
    return 0;
}
