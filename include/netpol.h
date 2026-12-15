#ifndef SYSTRAP_NET_POLICY_H
#define SYSTRAP_NET_POLICY_H

#include <stdint.h>
#include <sys/types.h>
#include <sys/user.h>

/*
 * net_policy — Connection Legitimacy Engine
 * ------------------------------------------------------------------
 * The core question this module answers: a traced program opened a network
 * connection — is it FAIR (a normal app talking to a CDN, a DNS resolver, an
 * update server) or MALICIOUS (C2 beaconing, exfiltration, a hardcoded raw-IP
 * backdoor)?  A naive sandbox flags every connect() as "C2". net_policy adds
 * context so benign traffic scores low and only genuinely suspicious behaviour
 * escalates, driving down false positives.
 *
 * All inputs are available from ptrace-level syscall interception:
 *   connect()  -> sockaddr (destination ip/port, family)
 *   sendto()/write() / recvfrom()/read() on sockets -> byte volume
 *   connect timestamps -> beaconing periodicity
 *   a resolver connecting to :53, or a noted domain -> DNS context
 */

typedef enum {
    NET_MODE_NONE = 0,   /* ignore network entirely */
    NET_MODE_MONITOR,    /* observe + classify (default) */
    NET_MODE_FULL        /* observe + classify + deep payload heuristics (TLS SNI/JA4, DGA) */
} net_mode_t;

typedef enum {
    NET_VERDICT_BENIGN = 0,  /* fair connection — do not alarm */
    NET_VERDICT_INFO,        /* normal but worth recording */
    NET_VERDICT_SUSPICIOUS,  /* anomalous context, needs a human look */
    NET_VERDICT_MALICIOUS    /* strong C2 / exfil / backdoor signal */
} net_verdict_t;

typedef enum {
    IPC_UNKNOWN = 0,
    IPC_LOOPBACK,     /* 127/8, ::1            — local, inherently fair     */
    IPC_PRIVATE,      /* RFC1918, fc00::/7     — internal network           */
    IPC_LINKLOCAL,    /* 169.254/16, fe80::/10                              */
    IPC_CGNAT,        /* 100.64/10                                          */
    IPC_MULTICAST,    /* 224/4, ff00::/8                                    */
    IPC_PUBLIC        /* routable internet — the interesting case          */
} ip_class_t;

typedef struct {
    int           valid;             /* 1 if a destination was decoded */
    int           family;            /* AF_INET / AF_INET6 */
    char          ip[64];            /* printable address */
    uint16_t      port;
    ip_class_t    ip_class;
    char          ip_class_str[16];

    net_verdict_t verdict;
    int           legitimacy;        /* 0..100 — higher = more clearly fair */
    int           suspicion;         /* 0..100 — higher = more clearly bad  */
    char          severity[16];      /* maps to SEV_* for the threat engine */
    char          mitre_id[32];      /* set when suspicion warrants it      */
    char          technique[64];
    char          reason[256];       /* human-readable justification        */

    /* behavioural context */
    int           connect_count;     /* times this process hit this endpoint */
    int           is_beaconing;
    double        beacon_interval_s; /* mean inter-connection interval */
    double        beacon_jitter;     /* coefficient of variation (0=metronome) */
    int           dns_resolved;      /* destination was reached via a resolved name */
    int           well_known_port;
    int           raw_ip_literal;    /* public IP with no DNS context */
} net_assessment_t;

/* lifecycle */
void        net_policy_init(net_mode_t mode, pid_t root_pid);
void        net_policy_set_mode_str(const char *mode_str);  /* "none|monitor|full" */
net_mode_t  net_policy_get_mode(void);
const char *net_policy_mode_str(void);
void        net_policy_cleanup(void);

/* Free a task's accumulated per-process/per-endpoint state when it exits. */
void        net_policy_on_exit(pid_t pid);

/* optionally load a newline-separated blof CIDR/IP reputation entries, e.g.
 *   1.2.3.4/32 bad known-c2
 * Returns number of entries loaded, or -1 on error. Safe to never call. */
int         net_policy_load_reputation(const char *path);

/* main entry: assess a connect() syscall. Returns 1 if a destination was
 * decoded and *out filled, 0 otherwise. */
int         net_policy_assess_connect(pid_t pid, const struct user_regs_struct *regs,
                                      net_assessment_t *out);

/* volume tracking from socket send/recv syscalls (bytes actually moved) */
void        net_policy_on_send(pid_t pid, size_t bytes);
void        net_policy_on_recv(pid_t pid, size_t bytes);

/* record that `pid` resolved/intends `domain` (gives connects DNS context and
 * enables DGA scoring in FULL mode) */
void        net_policy_note_domain(pid_t pid, const char *domain);

/* aggregate snapshot for the TUI / final report */
typedef struct {
    int      total_connections;
    int      benign;
    int      info;
    int      suspicious;
    int      malicious;
    uint64_t bytes_out;
    uint64_t bytes_in;
    int      beaconing_endpoints;
    int      distinct_public_dests;
} net_summary_t;

void        net_policy_get_summary(net_summary_t *out);

/* copy up to max recent assessments (newest-biased) for display */
size_t      net_policy_get_recent(net_assessment_t *out, size_t max);

/* Shannon entropy over a domain label — exposed for tests (DGA scoring). */
double      net_policy_domain_entropy(const char *domain);

#endif /* SYSTRAP_NET_POLICY_H */
