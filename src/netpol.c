/*
 * net-policy.c — Connection Legitimacy Engine
 * ---------------------------------------------------------------------------
 * Decides whether a traced program's network activity is FAIR or MALICIOUS,
 * using only data reconstructable from ptrace syscall interception:
 *
 *   1. Destination IP classification (loopback/private/.../public/bogon)
 *   2. Port reputation (well-known-good vs known-bad C2 ports)
 *   3. Raw-IP-without-DNS detection (hardcoded C2 skips name resolution)
 *   4. Beaconing via connection-timing regularity:  CV = stddev/mean
 *   5. Exfiltration via directional byte asymmetry:  bytes_out >> bytes_in
 *   6. Optional offline IP reputation blocklist (CIDR / exact)
 *   7. DGA domain scoring via Shannon entropy
 *
 * Thresholds are taken from the surveyed detection literature (Feodo/FireHOL,
 * beaconwatch, Zeek exfil-detect, DGA entropy studies) and are deliberately
 * tunable in one place (the NP_* macros below).
 */
#include "netpol.h"
#include "systrap.h"
#include "threats.h"

#include <math.h>

/* ── Tunable thresholds ─────────────────────────────────────────────────── */
#define NP_MAX_ENDPOINTS      256
#define NP_MAX_TS             64     /* connection timestamps kept per endpoint */
#define NP_MAX_PROCS          256
#define NP_MAX_REP            1024   /* reputation entries */
#define NP_MAX_RECENT         64

#define NP_BEACON_MIN_SAMPLES 4      /* need >=4 connects (3 intervals) to judge */
#define NP_BEACON_CV_STRONG   0.15   /* CV below this => metronomic C2 beacon    */
#define NP_BEACON_CV_WEAK      0.35   /* CV below this (>=strong) => likely beacon */

#define NP_EXFIL_MIN_BYTES    (64 * 1024)  /* ignore tiny flows */
#define NP_EXFIL_RATIO        8.0          /* out/in ratio flagged as exfil */

#define NP_DGA_ENTROPY        3.4    /* bits/char above this => DGA-like label */
#define NP_DGA_MIN_LEN        8

/* ── State ──────────────────────────────────────────────────────────────── */
typedef struct {
    int        used;
    pid_t      pid;
    int        family;
    char       ip[64];
    uint16_t   port;
    ip_class_t cls;
    int        count;
    uint64_t   ts[NP_MAX_TS];
    int        ts_count;
    int        ts_head;
    int        dns_context;      /* process had resolved a name before this    */
    net_verdict_t last_verdict;
} np_endpoint_t;

typedef struct {
    int      used;
    pid_t    pid;
    int      used_dns;           /* connected to a resolver (:53/:853/:5353)    */
    uint64_t bytes_out;
    uint64_t bytes_in;
    int      high_entropy_domains;
} np_proc_t;

typedef struct {
    uint32_t net;    /* network address, host order */
    uint32_t mask;   /* netmask, host order */
    char     tag[48];
} np_rep_entry_t;

static net_mode_t      s_mode = NET_MODE_MONITOR;
static pid_t           s_root_pid = 0;
static pthread_mutex_t s_lock = PTHREAD_MUTEX_INITIALIZER;

static np_endpoint_t   s_eps[NP_MAX_ENDPOINTS];
static size_t          s_ep_count = 0;
static np_proc_t       s_procs[NP_MAX_PROCS];
static size_t          s_proc_count = 0;
static np_rep_entry_t  s_rep[NP_MAX_REP];
static size_t          s_rep_count = 0;

static net_assessment_t s_recent[NP_MAX_RECENT];
static int             s_recent_head = 0;
static int             s_recent_count = 0;

/* ── Small helpers ──────────────────────────────────────────────────────── */
static np_proc_t *proc_get(pid_t pid) {
    int free_slot = -1;
    for (size_t i = 0; i < s_proc_count; i++) {
        if (s_procs[i].used && s_procs[i].pid == pid) return &s_procs[i];
        if (!s_procs[i].used && free_slot < 0) free_slot = (int)i;
    }
    if (free_slot >= 0) {
        np_proc_t *p = &s_procs[free_slot];
        memset(p, 0, sizeof(*p));
        p->used = 1; p->pid = pid;
        return p;
    }
    if (s_proc_count < NP_MAX_PROCS) {
        np_proc_t *p = &s_procs[s_proc_count++];
        memset(p, 0, sizeof(*p));
        p->used = 1; p->pid = pid;
        return p;
    }
    return NULL;
}

static np_endpoint_t *endpoint_get(pid_t pid, const char *ip, uint16_t port, int family) {
    int free_slot = -1;
    for (size_t i = 0; i < s_ep_count; i++) {
        np_endpoint_t *e = &s_eps[i];
        if (e->used && e->pid == pid && e->port == port &&
            e->family == family && strcmp(e->ip, ip) == 0)
            return e;
        if (!e->used && free_slot < 0) free_slot = (int)i;
    }
    if (free_slot >= 0) {
        np_endpoint_t *e = &s_eps[free_slot];
        memset(e, 0, sizeof(*e));
        e->used = 1; e->pid = pid; e->port = port; e->family = family;
        snprintf(e->ip, sizeof(e->ip), "%s", ip);
        return e;
    }
    if (s_ep_count < NP_MAX_ENDPOINTS) {
        np_endpoint_t *e = &s_eps[s_ep_count++];
        memset(e, 0, sizeof(*e));
        e->used = 1; e->pid = pid; e->port = port; e->family = family;
        snprintf(e->ip, sizeof(e->ip), "%s", ip);
        return e;
    }
    return NULL;
}

/* Free a task's per-process + per-endpoint records when it exits, so slots are
 * reclaimed and a reused PID starts with clean network state. */
void net_policy_on_exit(pid_t pid) {
    pthread_mutex_lock(&s_lock);
    for (size_t i = 0; i < s_proc_count; i++)
        if (s_procs[i].used && s_procs[i].pid == pid) s_procs[i].used = 0;
    for (size_t i = 0; i < s_ep_count; i++)
        if (s_eps[i].used && s_eps[i].pid == pid) s_eps[i].used = 0;
    pthread_mutex_unlock(&s_lock);
}

/* ── IPv4 classification (host-order address) ───────────────────────────── */
static int in_cidr(uint32_t addr, uint32_t net, int prefix) {
    if (prefix == 0) return 1;
    uint32_t mask = (prefix >= 32) ? 0xFFFFFFFFu : ~((1u << (32 - prefix)) - 1);
    return (addr & mask) == (net & mask);
}

static ip_class_t classify_v4(uint32_t a, int *is_bogon) {
    *is_bogon = 0;
    if (in_cidr(a, 0x7F000000u, 8))  return IPC_LOOPBACK;     /* 127/8 */
    if (in_cidr(a, 0x0A000000u, 8)  ||
        in_cidr(a, 0xAC100000u, 12) ||
        in_cidr(a, 0xC0A80000u, 16)) return IPC_PRIVATE;      /* RFC1918 */
    if (in_cidr(a, 0xA9FE0000u, 16)) return IPC_LINKLOCAL;    /* 169.254/16 */
    if (in_cidr(a, 0x64400000u, 10)) return IPC_CGNAT;        /* 100.64/10 */
    if (in_cidr(a, 0xE0000000u, 4))  return IPC_MULTICAST;    /* 224/4 */
    /* bogons / martians that should never be a routable destination */
    if (in_cidr(a, 0x00000000u, 8)  ||  /* 0/8 */
        in_cidr(a, 0xC0000200u, 24) ||  /* 192.0.2/24 TEST-NET */
        in_cidr(a, 0xC6120000u, 15) ||  /* 198.18/15 benchmark */
        in_cidr(a, 0xF0000000u, 4)) {   /* 240/4 reserved */
        *is_bogon = 1;
        return IPC_PUBLIC;
    }
    return IPC_PUBLIC;
}

static const char *ipc_name(ip_class_t c) {
    switch (c) {
        case IPC_LOOPBACK:  return "LOOPBACK";
        case IPC_PRIVATE:   return "PRIVATE";
        case IPC_LINKLOCAL: return "LINKLOCAL";
        case IPC_CGNAT:     return "CGNAT";
        case IPC_MULTICAST: return "MULTICAST";
        case IPC_PUBLIC:    return "PUBLIC";
        default:            return "UNKNOWN";
    }
}

static int is_well_known_good_port(uint16_t p) {
    switch (p) {
        case 80: case 443: case 53: case 123: case 22:
        case 853: case 993: case 995: case 587: case 465:
            return 1;
        default: return 0;
    }
}

static int is_known_bad_port(uint16_t p) {
    switch (p) {
        case 4444: case 1337: case 31337: case 6667: case 6697:
        case 12345: case 54321: case 9001: case 8888:
            return 1;
        default: return 0;
    }
}

static int is_resolver_port(uint16_t p) {
    return (p == 53 || p == 853 || p == 5353);
}

/* ── Reputation lookup ──────────────────────────────────────────────────── */
static const char *reputation_hit_v4(uint32_t a) {
    for (size_t i = 0; i < s_rep_count; i++)
        if ((a & s_rep[i].mask) == (s_rep[i].net & s_rep[i].mask))
            return s_rep[i].tag;
    return NULL;
}

/* ── Beaconing: coefficient of variation of inter-arrival times ─────────── */
static int compute_beaconing(const np_endpoint_t *e, double *interval_s, double *cv) {
    *interval_s = 0.0; *cv = 0.0;
    if (e->ts_count < NP_BEACON_MIN_SAMPLES) return 0;

    /* reconstruct chronological order from the ring */
    uint64_t ordered[NP_MAX_TS];
    int n = e->ts_count;
    int start = (e->ts_count < NP_MAX_TS) ? 0 : e->ts_head;
    for (int i = 0; i < n; i++)
        ordered[i] = e->ts[(start + i) % NP_MAX_TS];

    double deltas[NP_MAX_TS];
    int dn = 0;
    for (int i = 1; i < n; i++) {
        double d = (double)(ordered[i] - ordered[i - 1]) / 1e9; /* seconds */
        if (d <= 0) continue;
        deltas[dn++] = d;
    }
    if (dn < NP_BEACON_MIN_SAMPLES - 1) return 0;

    double sum = 0.0;
    for (int i = 0; i < dn; i++) sum += deltas[i];
    double mean = sum / dn;
    if (mean <= 0) return 0;

    double var = 0.0;
    for (int i = 0; i < dn; i++) {
        double diff = deltas[i] - mean;
        var += diff * diff;
    }
    var /= dn;
    double stddev = sqrt(var);

    *interval_s = mean;
    *cv = stddev / mean;
    return (*cv < NP_BEACON_CV_WEAK) ? 1 : 0;
}

/* ── Shannon entropy over a domain label (DGA) ──────────────────────────── */
double net_policy_domain_entropy(const char *domain) {
    if (!domain || !*domain) return 0.0;
    int counts[256] = {0};
    size_t n = 0;
    for (const char *p = domain; *p; p++) {
        if (*p == '.') continue;         /* score the label chars only */
        counts[(unsigned char)*p]++;
        n++;
    }
    if (n == 0) return 0.0;
    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (!counts[i]) continue;
        double p = (double)counts[i] / (double)n;
        h -= p * log2(p);
    }
    return h;
}

/* ── Record into the recent ring (for the TUI) ──────────────────────────── */
static void push_recent(const net_assessment_t *a) {
    s_recent[s_recent_head] = *a;
    s_recent_head = (s_recent_head + 1) % NP_MAX_RECENT;
    if (s_recent_count < NP_MAX_RECENT) s_recent_count++;
}

/* ── Lifecycle ──────────────────────────────────────────────────────────── */
void net_policy_init(net_mode_t mode, pid_t root_pid) {
    pthread_mutex_lock(&s_lock);
    s_mode = mode;
    s_root_pid = root_pid;
    memset(s_eps, 0, sizeof(s_eps));       s_ep_count = 0;
    memset(s_procs, 0, sizeof(s_procs));   s_proc_count = 0;
    memset(s_recent, 0, sizeof(s_recent)); s_recent_head = 0; s_recent_count = 0;
    pthread_mutex_unlock(&s_lock);
}

void net_policy_set_mode_str(const char *m) {
    if (!m) return;
    pthread_mutex_lock(&s_lock);
    if      (strcmp(m, "none") == 0)    s_mode = NET_MODE_NONE;
    else if (strcmp(m, "full") == 0)    s_mode = NET_MODE_FULL;
    else                                s_mode = NET_MODE_MONITOR;
    pthread_mutex_unlock(&s_lock);
}

net_mode_t  net_policy_get_mode(void) { return s_mode; }

const char *net_policy_mode_str(void) {
    switch (s_mode) {
        case NET_MODE_NONE: return "none";
        case NET_MODE_FULL: return "full";
        default:            return "monitor";
    }
}

void net_policy_cleanup(void) {
    /* state is static; nothing to free. Kept for API symmetry. */
}

int net_policy_load_reputation(const char *path) {
    if (!path) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[256];
    int loaded = 0;
    pthread_mutex_lock(&s_lock);
    while (fgets(line, sizeof(line), f) && s_rep_count < NP_MAX_REP) {
        char ipbuf[64], tag[48] = "known-bad";
        int prefix = 32;
        if (line[0] == '#' || line[0] == '\n') continue;
        /* formats: "1.2.3.4", "1.2.3.0/24", "1.2.3.0/24 tag words" */
        if (sscanf(line, "%63[^/ \t\n]/%d %47[^\n]", ipbuf, &prefix, tag) >= 2 ||
            sscanf(line, "%63[^/ \t\n] %47[^\n]", ipbuf, tag) >= 1) {
            struct in_addr ina;
            if (inet_pton(AF_INET, ipbuf, &ina) == 1) {
                uint32_t a = ntohl(ina.s_addr);
                uint32_t mask = (prefix >= 32) ? 0xFFFFFFFFu
                              : (prefix <= 0) ? 0u
                              : ~((1u << (32 - prefix)) - 1);
                s_rep[s_rep_count].net = a;
                s_rep[s_rep_count].mask = mask;
                snprintf(s_rep[s_rep_count].tag, sizeof(s_rep[s_rep_count].tag), "%s", tag);
                s_rep_count++;
                loaded++;
            }
        }
    }
    pthread_mutex_unlock(&s_lock);
    fclose(f);
    return loaded;
}

/* ── Volume & DNS context ───────────────────────────────────────────────── */
void net_policy_on_send(pid_t pid, size_t bytes) {
    if (s_mode == NET_MODE_NONE) return;
    pthread_mutex_lock(&s_lock);
    np_proc_t *p = proc_get(pid);
    if (p) p->bytes_out += bytes;
    pthread_mutex_unlock(&s_lock);
}

void net_policy_on_recv(pid_t pid, size_t bytes) {
    if (s_mode == NET_MODE_NONE) return;
    pthread_mutex_lock(&s_lock);
    np_proc_t *p = proc_get(pid);
    if (p) p->bytes_in += bytes;
    pthread_mutex_unlock(&s_lock);
}

void net_policy_note_domain(pid_t pid, const char *domain) {
    if (s_mode == NET_MODE_NONE || !domain) return;
    pthread_mutex_lock(&s_lock);
    np_proc_t *p = proc_get(pid);
    if (p) {
        p->used_dns = 1;
        double h = net_policy_domain_entropy(domain);
        if (strlen(domain) >= NP_DGA_MIN_LEN && h >= NP_DGA_ENTROPY)
            p->high_entropy_domains++;
    }
    pthread_mutex_unlock(&s_lock);
}

/* ── The core assessment ────────────────────────────────────────────────── */
int net_policy_assess_connect(pid_t pid, const struct user_regs_struct *regs,
                              net_assessment_t *out) {
    if (!regs || !out) return 0;
    if (s_mode == NET_MODE_NONE) return 0;
    if (regs->orig_rax != (unsigned long long)__NR_connect) return 0;

    uintptr_t sa_ptr = (uintptr_t)regs->rsi;
    socklen_t salen  = (socklen_t)regs->rdx;
    if (sa_ptr == 0 || salen < sizeof(struct sockaddr_in)) return 0;

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    if (mem_read(pid, sa_ptr, &sin, sizeof(sin)) <= 0) return 0;

    memset(out, 0, sizeof(*out));

    uint16_t port = 0;
    uint32_t v4 = 0;
    int is_bogon = 0;

    if (sin.sin_family == AF_INET) {
        if (!inet_ntop(AF_INET, &sin.sin_addr, out->ip, sizeof(out->ip))) return 0;
        port = ntohs(sin.sin_port);
        v4 = ntohl(sin.sin_addr.s_addr);
        out->family = AF_INET;
        out->ip_class = classify_v4(v4, &is_bogon);
    } else if (sin.sin_family == AF_INET6 && salen >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        if (mem_read(pid, sa_ptr, &sin6, sizeof(sin6)) <= 0) return 0;
        char ip6[INET6_ADDRSTRLEN];
        if (!inet_ntop(AF_INET6, &sin6.sin6_addr, ip6, sizeof(ip6))) return 0;
        snprintf(out->ip, sizeof(out->ip), "%s", ip6);
        port = ntohs(sin6.sin6_port);
        out->family = AF_INET6;
        /* conservative v6 classification */
        if (IN6_IS_ADDR_LOOPBACK(&sin6.sin6_addr))        out->ip_class = IPC_LOOPBACK;
        else if (IN6_IS_ADDR_LINKLOCAL(&sin6.sin6_addr))  out->ip_class = IPC_LINKLOCAL;
        else if (IN6_IS_ADDR_MULTICAST(&sin6.sin6_addr))  out->ip_class = IPC_MULTICAST;
        else if ((sin6.sin6_addr.s6_addr[0] & 0xFE) == 0xFC) out->ip_class = IPC_PRIVATE; /* fc00::/7 */
        else                                              out->ip_class = IPC_PUBLIC;
    } else {
        return 0; /* AF_UNIX or unsupported */
    }

    out->valid = 1;
    out->port = port;
    snprintf(out->ip_class_str, sizeof(out->ip_class_str), "%s", ipc_name(out->ip_class));
    out->well_known_port = is_well_known_good_port(port);

    pthread_mutex_lock(&s_lock);

    np_proc_t *proc = proc_get(pid);
    int used_dns = proc ? proc->used_dns : 0;

    /* a connection to a resolver gives this process DNS context afterwards */
    if (is_resolver_port(port) && proc) proc->used_dns = 1;

    np_endpoint_t *ep = endpoint_get(pid, out->ip, port, out->family);
    if (ep) {
        ep->cls = out->ip_class;
        ep->dns_context = used_dns;
        if (ep->ts_count < NP_MAX_TS) {
            ep->ts[(ep->ts_head + ep->ts_count) % NP_MAX_TS] = systrap_get_time_ns();
            ep->ts_count++;
        } else {
            ep->ts[ep->ts_head] = systrap_get_time_ns();
            ep->ts_head = (ep->ts_head + 1) % NP_MAX_TS;
        }
        ep->count++;
        out->connect_count = ep->count;
    }

    /* ---- scoring ---- */
    int legit = 50, suspicion = 0;
    char reason[256]; reason[0] = '\0';
    size_t rlen = 0;
    /* snprintf returns the would-be length, which can exceed the space written;
     * clamp rlen so a later RADD can never compute a wrapped size or write past
     * reason[] (attacker-sized %llu byte counts + a long reputation tag could
     * otherwise push the concatenation past 256). */
    #define RADD(...) do {                                                        \
        if (rlen < sizeof(reason) - 1) {                                          \
            int rc_ = snprintf(reason + rlen, sizeof(reason) - rlen, __VA_ARGS__);\
            if (rc_ > 0) rlen += (size_t)rc_;                                     \
            if (rlen >= sizeof(reason)) rlen = sizeof(reason) - 1;                \
        }                                                                         \
    } while (0)

    const char *mitre = "";
    const char *tech = "";

    switch (out->ip_class) {
        case IPC_LOOPBACK:
            legit = 100; RADD("loopback (local IPC)"); break;
        case IPC_PRIVATE:
            legit += 30; RADD("private/internal network"); break;
        case IPC_LINKLOCAL:
            legit += 20; RADD("link-local"); break;
        case IPC_CGNAT:
            legit += 10; RADD("carrier-grade NAT"); break;
        case IPC_MULTICAST:
            legit += 25; RADD("multicast (service discovery)"); break;
        case IPC_PUBLIC:
        default:
            RADD("public internet");
            break;
    }

    double interval = 0.0, cv = 0.0;

    if (out->ip_class == IPC_PUBLIC) {
        /* reputation */
        const char *rep = (out->family == AF_INET) ? reputation_hit_v4(v4) : NULL;
        if (rep) {
            suspicion += 80;
            RADD("; reputation hit [%s]", rep);
            mitre = MITRE_T1071_001; tech = "C2: Known-Bad Infrastructure";
        }
        if (is_bogon) {
            suspicion += 25;
            RADD("; bogon/martian destination");
        }
        /* port reputation */
        if (out->well_known_port) {
            legit += 25; RADD("; well-known service port %u", port);
        } else if (is_known_bad_port(port)) {
            suspicion += 35; RADD("; suspicious C2 port %u", port);
            if (!mitre[0]) { mitre = MITRE_T1071_001; tech = "C2: Non-Standard Port"; }
        } else {
            suspicion += 8; RADD("; non-standard port %u", port);
        }
        /* DNS context */
        if (used_dns) {
            legit += 20; out->dns_resolved = 1; RADD("; resolved via DNS");
        } else {
            suspicion += 25; out->raw_ip_literal = 1;
            RADD("; raw IP literal (no prior DNS)");
            if (!mitre[0]) { mitre = MITRE_T1071_001; tech = "C2: Hardcoded Address"; }
        }
        /* beaconing */
        if (ep && compute_beaconing(ep, &interval, &cv)) {
            out->is_beaconing = 1;
            out->beacon_interval_s = interval;
            out->beacon_jitter = cv;
            int strong = (cv < NP_BEACON_CV_STRONG);
            suspicion += strong ? 55 : 35;
            RADD("; BEACONING ~%.1fs CV=%.2f%s", interval, cv, strong ? " (metronomic)" : "");
            mitre = MITRE_T1071_001; tech = "C2: Periodic Beaconing";
        }
        /* exfiltration asymmetry */
        if (proc && proc->bytes_out > NP_EXFIL_MIN_BYTES &&
            (proc->bytes_in == 0 ||
             (double)proc->bytes_out / (double)(proc->bytes_in + 1) >= NP_EXFIL_RATIO)) {
            suspicion += 40;
            RADD("; exfil pattern out=%lluB in=%lluB",
                 (unsigned long long)proc->bytes_out, (unsigned long long)proc->bytes_in);
            mitre = MITRE_T1041; tech = "Exfiltration Over C2 Channel";
        }
        /* DGA context from this process */
        if (proc && proc->high_entropy_domains > 0) {
            suspicion += 20;
            RADD("; %d high-entropy (DGA-like) domains", proc->high_entropy_domains);
            if (!mitre[0]) { mitre = MITRE_T1568_002; tech = "Dynamic Resolution: DGA"; }
        }
    }

    if (legit > 100) legit = 100;
    if (legit < 0)   legit = 0;
    if (suspicion > 100) suspicion = 100;
    if (suspicion < 0)   suspicion = 0;

    out->legitimacy = legit;
    out->suspicion  = suspicion;

    if (suspicion >= 60) {
        out->verdict = NET_VERDICT_MALICIOUS;
        snprintf(out->severity, sizeof(out->severity), "%s", SEV_CRITICAL);
        if (!mitre[0]) { mitre = MITRE_T1071_001; tech = "C2 Network Communication"; }
    } else if (suspicion >= 30) {
        out->verdict = NET_VERDICT_SUSPICIOUS;
        snprintf(out->severity, sizeof(out->severity), "%s", SEV_SUSPICIOUS);
        if (!mitre[0]) { mitre = MITRE_T1071_001; tech = "Suspicious Network Connection"; }
    } else if (legit >= 70 && suspicion < 15) {
        out->verdict = NET_VERDICT_BENIGN;
        snprintf(out->severity, sizeof(out->severity), "%s", SEV_INFO);
    } else {
        out->verdict = NET_VERDICT_INFO;
        snprintf(out->severity, sizeof(out->severity), "%s", SEV_NOTICE);
    }

    snprintf(out->mitre_id, sizeof(out->mitre_id), "%s", mitre);
    snprintf(out->technique, sizeof(out->technique), "%s", tech);
    snprintf(out->reason, sizeof(out->reason), "%s", reason);

    if (ep) ep->last_verdict = out->verdict;
    push_recent(out);

    pthread_mutex_unlock(&s_lock);
    #undef RADD
    return 1;
}

/* ── Snapshots ──────────────────────────────────────────────────────────── */
void net_policy_get_summary(net_summary_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&s_lock);
    for (size_t i = 0; i < s_proc_count; i++) {
        out->bytes_out += s_procs[i].bytes_out;
        out->bytes_in  += s_procs[i].bytes_in;
    }
    /* distinct public dests + beaconing endpoints from endpoint table */
    for (size_t i = 0; i < s_ep_count; i++) {
        if (!s_eps[i].used) continue;
        if (s_eps[i].cls == IPC_PUBLIC) out->distinct_public_dests++;
        double iv, cv;
        if (compute_beaconing(&s_eps[i], &iv, &cv)) out->beaconing_endpoints++;
    }
    /* verdict tallies from the recent ring (deduplicated by last verdict) */
    for (int i = 0; i < s_recent_count; i++) {
        out->total_connections++;
        switch (s_recent[i].verdict) {
            case NET_VERDICT_BENIGN:     out->benign++; break;
            case NET_VERDICT_INFO:       out->info++; break;
            case NET_VERDICT_SUSPICIOUS: out->suspicious++; break;
            case NET_VERDICT_MALICIOUS:  out->malicious++; break;
        }
    }
    pthread_mutex_unlock(&s_lock);
}

size_t net_policy_get_recent(net_assessment_t *out, size_t max) {
    if (!out || max == 0) return 0;
    pthread_mutex_lock(&s_lock);
    size_t n = (size_t)s_recent_count < max ? (size_t)s_recent_count : max;
    /* newest first */
    for (size_t i = 0; i < n; i++) {
        int idx = (s_recent_head - 1 - (int)i + NP_MAX_RECENT * 2) % NP_MAX_RECENT;
        out[i] = s_recent[idx];
    }
    pthread_mutex_unlock(&s_lock);
    return n;
}
