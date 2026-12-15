/*
 * netfair.c — Connection-Legitimacy (net_policy) demonstration
 * ---------------------------------------------------------------------------
 * Exercises SysTrap's net_policy engine so it emits BOTH classes of verdict:
 *
 *   1. FAIR scenario  — the program first talks to a DNS resolver (:53) and
 *      then to a web server (:80). Because it now has DNS context and is using
 *      a well-known-good port, net_policy should read the :80 connection as
 *      FAIR / INFO (low suspicion).
 *
 *   2. MALICIOUS scenario — the program connects to a raw public IP on a
 *      known-bad C2 port (4444) repeatedly at a fixed interval, with NO prior
 *      DNS context. That trips the known-bad-port, raw-IP-literal and
 *      beaconing detectors, so net_policy should read it as SUSPICIOUS /
 *      MALICIOUS (ideally flagging BEACONING).
 *
 * SAFETY: every destination is inside RFC5737 TEST-NET-3 (203.0.113.0/24),
 * which is unroutable documentation space — no packets reach any real host.
 * All sockets are non-blocking (O_NONBLOCK), so connect() returns immediately
 * (typically EINPROGRESS) and the program never hangs; we only care that the
 * connect() SYSCALL fires, because SysTrap intercepts it at the syscall
 * boundary. Each attempt uses a fresh socket that is closed right after.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* Fire one non-blocking connect() to ip:port on a fresh socket, then close it.
 * Returns 0 on "syscall fired" (success or EINPROGRESS), -1 on setup failure. */
static int fire_connect(const char *ip, uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        /* fall back if the kernel/libc lacks SOCK_NONBLOCK on this path */
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { perror("[-] socket"); return -1; }
        int fl = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &sin.sin_addr) != 1) {
        fprintf(stderr, "[-] inet_pton failed for %s\n", ip);
        close(fd);
        return -1;
    }

    int rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    if (rc == 0) {
        fprintf(stderr, "    connect() to %s:%u returned immediately (0)\n", ip, port);
    } else if (errno == EINPROGRESS) {
        fprintf(stderr, "    connect() to %s:%u fired (EINPROGRESS, non-blocking)\n", ip, port);
    } else {
        /* unroutable TEST-NET-3 may yield ENETUNREACH/EHOSTUNREACH etc.;
         * the syscall still fired and SysTrap already intercepted it. */
        fprintf(stderr, "    connect() to %s:%u fired (errno=%d: %s)\n",
                ip, port, errno, strerror(errno));
    }

    close(fd);
    return 0;
}

int main(void) {
    fprintf(stderr, "======================================================================\n");
    fprintf(stderr, "[*] net_policy demonstration: FAIR vs MALICIOUS connections\n");
    fprintf(stderr, "    (all destinations are RFC5737 TEST-NET-3, non-blocking, unrouted)\n");
    fprintf(stderr, "======================================================================\n");

    /* ---------------------------------------------------------------- */
    /* SCENARIO 1 — FAIR: resolver first (DNS context), then web server */
    /* ---------------------------------------------------------------- */
    fprintf(stderr, "\n[SCENARIO 1] FAIR traffic: DNS resolver then web server\n");
    fprintf(stderr, "  -> establishing DNS context via resolver 203.0.113.53:53\n");
    fire_connect("203.0.113.53", 53);

    fprintf(stderr, "  -> web request to 203.0.113.80:80 (well-known port, has DNS context)\n");
    fprintf(stderr, "     EXPECT: net_policy verdict FAIR / INFO (low suspicion)\n");
    fire_connect("203.0.113.80", 80);

    /* ---------------------------------------------------------------- */
    /* SCENARIO 2 — MALICIOUS: raw public IP, bad C2 port, beaconing    */
    /* ---------------------------------------------------------------- */
    /* Run the beacon in a forked child so it starts with a FRESH process
     * context (no DNS history inherited from scenario 1). net_policy keys
     * DNS context per-PID, so this cleanly trips the "raw IP literal, no
     * prior DNS" driver in addition to the bad-port and beaconing ones. */
    fprintf(stderr, "\n[SCENARIO 2] MALICIOUS traffic: raw-IP C2 beacon on bad port 4444\n");
    fprintf(stderr, "  -> 6 connects to 203.0.113.66:4444, ~150ms apart, NO DNS context\n");
    fprintf(stderr, "     EXPECT: net_policy verdict SUSPICIOUS / MALICIOUS (BEACONING)\n");

    pid_t pid = fork();
    if (pid < 0) {
        perror("[-] fork");
        return 1;
    }
    if (pid == 0) {
        /* child: the "C2 implant" process with no DNS context */
        for (int i = 0; i < 6; i++) {
            fprintf(stderr, "  beacon #%d (pid %d)\n", i + 1, (int)getpid());
            fire_connect("203.0.113.66", 4444);
            usleep(150000); /* ~150ms fixed interval -> low CV -> beaconing */
        }
        _exit(0);
    }

    int status = 0;
    waitpid(pid, &status, 0);

    fprintf(stderr, "\n======================================================================\n");
    fprintf(stderr, "[+] net_policy demonstration complete.\n");
    fprintf(stderr, "======================================================================\n");
    return 0;
}
